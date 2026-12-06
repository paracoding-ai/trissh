"""Classic McEliece mceliece348864 and mceliece348864f in pure Python.

Written from the specification, not from any implementation:
  Classic McEliece: conservative code-based cryptography: cryptosystem
  specification, 23 October 2022 (classic.mceliece.org), and the same
  algorithms as given in draft-josefsson-mceliece.
Section numbers in comments refer to draft-josefsson-mceliece-05.

trissh uses it only to check its C code (PQClean's): the NIST known-answer
tests and trissh's own test vectors must come out identical. It is not
constant-time and far too slow for real use.

Placed in the Public Domain.
"""

import hashlib

# ---- parameters (spec section 7.1, 7.2 of the 2022 specification) ----
M = 12                      # q = 2^m
Q = 1 << M
N = 3488                    # code length n
T = 64                      # errors t
MT = M * T                  # 768
K = N - MT                  # 2720
FPOLY = (1 << 12) | (1 << 3) | 1     # f(z) = z^12 + z^3 + 1
# F(y) = y^64 + y^3 + y + z
SIGMA1, SIGMA2 = 16, 32
HASHLEN = 32                # bytes
TAU = 2 * T                 # q/2 <= n < q  (section 8.4)

N_BYTES = N // 8            # 436
MT_BYTES = MT // 8          # 96
K_BYTES = K // 8            # 340
COND_BYTES = ((2 * M - 1) << (M - 1)) // 8   # 5888


def shake256(data, n):
    return hashlib.shake_256(data).digest(n)


# ---- the field F_q = F_2[z]/f(z): element = integer, bit i <-> z^i ----

def _mul_slow(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & Q:
            a ^= FPOLY
    return r


def _primitive():
    for g in range(2, Q):
        x, order = g, 1
        while x != 1:
            x = _mul_slow(x, g)
            order += 1
        if order == Q - 1:
            return g
    raise AssertionError("no primitive element")


EXP = [0] * (2 * Q)
LOG = [0] * Q
_g = _primitive()
_x = 1
for _i in range(Q - 1):
    EXP[_i] = _x
    LOG[_x] = _i
    _x = _mul_slow(_x, _g)
for _i in range(Q - 1, 2 * Q):
    EXP[_i] = EXP[_i - (Q - 1)]


def gmul(a, b):
    if a == 0 or b == 0:
        return 0
    return EXP[LOG[a] + LOG[b]]


def ginv(a):
    assert a != 0
    return EXP[(Q - 1) - LOG[a]]


def bitrev(x):
    """reverse the m bits of x"""
    return int(format(x, "012b")[::-1], 2)


# ---- F_q^t = F_q[y]/F(y): list of t coefficients ----

def qt_mul(a, b):
    p = [0] * (2 * T - 1)
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        la = LOG[ai]
        for j, bj in enumerate(b):
            if bj:
                p[i + j] ^= EXP[la + LOG[bj]]
    for i in range(2 * T - 2, T - 1, -1):    # y^t = y^3 + y + z
        c = p[i]
        if c:
            p[i - T + 3] ^= c
            p[i - T + 1] ^= c
            p[i - T] ^= gmul(c, 2)
    return p[:T]


# ---- section 8.1: Irreducible ----

def irreducible(d):
    """d: Sigma_1 t bits (bytes). Returns g_0..g_{t-1} of the monic g, or None."""
    beta = [(d[2 * j] | (d[2 * j + 1] << 8)) & (Q - 1) for j in range(T)]
    powers = [[1] + [0] * (T - 1), beta]
    for _ in range(2, T + 1):
        powers.append(qt_mul(powers[-1], beta))
    # g_0 + g_1 beta + ... + g_{t-1} beta^{t-1} = beta^t (characteristic 2)
    a = [[powers[i][r] for i in range(T)] + [powers[T][r]] for r in range(T)]
    for col in range(T):
        piv = next((r for r in range(col, T) if a[r][col]), None)
        if piv is None:
            return None          # minimal polynomial has degree < t
        a[col], a[piv] = a[piv], a[col]
        inv = ginv(a[col][col])
        a[col] = [gmul(x, inv) for x in a[col]]
        for r in range(T):
            if r != col and a[r][col]:
                f = a[r][col]
                a[r] = [x ^ gmul(f, y) for x, y in zip(a[r], a[col])]
    return [a[r][T] for r in range(T)]


def g_eval(g, x):
    r = 1                       # monic
    for c in reversed(g):
        r = gmul(r, x) ^ c
    return r


# ---- section 8.2: FieldOrdering ----

def field_ordering(b):
    """b: Sigma_2 q bits (bytes). Returns alpha_0..alpha_{q-1}, or None."""
    a = [int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(Q)]
    if len(set(a)) != Q:
        return None
    pi = sorted(range(Q), key=lambda i: (a[i], i))
    return [bitrev(pi[i]) for i in range(Q)]


# ---- section 7.2: MatGen, systematic and (u,v)-semi-systematic ----

def matgen(g, alpha, u, v):
    """Returns (T rows as k-bit ints, c list, alpha' list) or None."""
    rows = [0] * MT
    for j in range(N):
        h = ginv(g_eval(g, alpha[j]))
        bit = 1 << j
        for i in range(T):
            for k in range(M):
                if (h >> k) & 1:
                    rows[i * M + k] |= bit
            h = gmul(h, alpha[j])
    # reduced row-echelon form (section 7.1.1)
    pivots, r = [], 0
    limit = MT - u + v           # semi-systematic pivots stay below this
    for col in range(N):
        if r == MT or col >= limit:
            break
        bit = 1 << col
        p = next((i for i in range(r, MT) if rows[i] & bit), None)
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        pr = rows[r]
        for i in range(MT):
            if i != r and rows[i] & bit:
                rows[i] ^= pr
        pivots.append(col)
        r += 1
    if r < MT:
        return None
    for i in range(MT):
        if i < MT - u and pivots[i] != i:
            return None
        if pivots[i] > i - u + v:
            return None
    alpha_p = list(alpha)
    for i in range(MT - u, MT):     # step 5: swap column i with column c_i
        c = pivots[i]
        if c != i:
            bi, bc = 1 << i, 1 << c
            for rr in range(MT):
                x = rows[rr]
                if bool(x & bi) != bool(x & bc):
                    rows[rr] = x ^ bi ^ bc
            alpha_p[i], alpha_p[c] = alpha_p[c], alpha_p[i]
    mask = (1 << MT) - 1
    for i in range(MT):
        assert rows[i] & mask == 1 << i, "not systematic after the swaps"
    return [row >> MT for row in rows], pivots[MT - u:], alpha_p


# ---- section 9.2.10: control bits (the specification's own Python) ----

def _composeinv(c, pi):
    return [y for x, y in sorted(zip(pi, c))]


def controlbits(pi):
    n = len(pi)
    m = 1
    while 1 << m < n:
        m += 1
    assert 1 << m == n
    if m == 1:
        return [pi[0]]
    p = [pi[x ^ 1] for x in range(n)]
    q = [pi[x] ^ 1 for x in range(n)]
    piinv = _composeinv(range(n), pi)
    p, q = _composeinv(p, q), _composeinv(q, p)
    c = [min(x, p[x]) for x in range(n)]
    p, q = _composeinv(p, q), _composeinv(q, p)
    for _ in range(1, m - 1):
        cp, p, q = _composeinv(c, q), _composeinv(p, q), _composeinv(q, p)
        c = [min(c[x], cp[x]) for x in range(n)]
    f = [c[2 * j] % 2 for j in range(n // 2)]
    F = [x ^ f[x // 2] for x in range(n)]
    Fpi = _composeinv(F, piinv)
    l = [Fpi[2 * k] % 2 for k in range(n // 2)]
    L = [y ^ l[y // 2] for y in range(n)]
    Mm = _composeinv(Fpi, L)
    subM = [[Mm[2 * j + e] // 2 for j in range(n // 2)] for e in range(2)]
    subz = map(controlbits, subM)
    z = [s for s0s1 in zip(*subz) for s in s0s1]
    return f + z + l


def benes(a, bits):
    """the in-place Benes network of section 9.2.10, applied to list a"""
    a = list(a)
    n = len(a)
    m = n.bit_length() - 1
    dists = [1 << s for s in range(m)] + [1 << s for s in range(m - 2, -1, -1)]
    pos = 0
    for d in dists:
        for start in range(0, n, 2 * d):
            for j in range(start, start + d):
                if bits[pos]:
                    a[j], a[j + d] = a[j + d], a[j]
                pos += 1
    return a


def pack_bits(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def unpack_bits(b, n):
    return [(b[i // 8] >> (i % 8)) & 1 for i in range(n)]


# Which way round the network maps: decided once from the specification's
# own controlbits(), so decapsulation reads the ordering back correctly.
def _benes_direction():
    import random
    rnd = random.Random(1)
    pi = list(range(64))
    rnd.shuffle(pi)
    out = benes(range(64), controlbits(pi))
    if out == pi:
        return "forward"
    inv = [0] * 64
    for i, x in enumerate(pi):
        inv[x] = i
    assert out == inv, "Benes network does not realize pi"
    return "inverse"


BENES_DIRECTION = _benes_direction()


def ordering_from_controlbits(cb):
    out = benes(range(Q), unpack_bits(cb, (2 * M - 1) * (Q // 2)))
    if BENES_DIRECTION == "forward":
        pi = out
    else:
        pi = [0] * Q
        for i, x in enumerate(out):
            pi[x] = i
    return [bitrev(p) for p in pi]


# ---- section 8.3: key generation ----

def seeded_keygen(delta, f_variant):
    u, v = (32, 64) if f_variant else (0, 0)
    while True:
        E = shake256(bytes([64]) + delta,
                     N_BYTES + SIGMA2 * Q // 8 + SIGMA1 * T // 8 + HASHLEN)
        delta_next = E[-HASHLEN:]
        s = E[:N_BYTES]
        alpha = field_ordering(E[N_BYTES:N_BYTES + SIGMA2 * Q // 8])
        if alpha is None:
            delta = delta_next
            continue
        off = N_BYTES + SIGMA2 * Q // 8
        g = irreducible(E[off:off + SIGMA1 * T // 8])
        if g is None:
            delta = delta_next
            continue
        res = matgen(g, alpha[:N], u, v)
        if res is None:
            delta = delta_next
            continue
        trows, c, alpha_p = res
        alpha_full = alpha_p + alpha[N:]
        pk = b"".join(row.to_bytes(K_BYTES, "little") for row in trows)
        if u == 0:
            cbytes = (2 ** 32 - 1).to_bytes(8, "little")
        else:
            cbytes = sum(1 << (ci - (MT - u)) for ci in c).to_bytes((v + 7) // 8, "little")
        gbytes = b"".join(x.to_bytes(2, "little") for x in g)
        cb = pack_bits(controlbits([bitrev(a) for a in alpha_full]))
        sk = delta + cbytes + gbytes + cb + s
        assert len(sk) == 32 + 8 + 2 * T + COND_BYTES + N_BYTES
        return pk, sk


def keygen(randombytes, f_variant):
    return seeded_keygen(randombytes(HASHLEN), f_variant)


# ---- sections 7.3, 8.4, 8.5: encoding, FixedWeight, encapsulation ----

def encode(e, pk):
    """e: n-bit int. Returns C as an mt-bit int."""
    tail = e >> MT
    c = 0
    for i in range(MT):
        row = int.from_bytes(pk[i * K_BYTES:(i + 1) * K_BYTES], "little")
        bit = ((e >> i) & 1) ^ (bin(row & tail).count("1") & 1)
        c |= bit << i
    return c


def fixed_weight(randombytes):
    while True:
        b = randombytes(SIGMA1 * TAU // 8)
        d = [int.from_bytes(b[2 * j:2 * j + 2], "little") & (Q - 1) for j in range(TAU)]
        a = [x for x in d if x < N][:T]
        if len(a) < T or len(set(a)) < T:
            continue
        e = 0
        for x in a:
            e |= 1 << x
        return e


def kem_hash(b, e, c_bytes):
    return shake256(bytes([b]) + e.to_bytes(N_BYTES, "little") + c_bytes, HASHLEN)


def encap(pk, randombytes):
    e = fixed_weight(randombytes)
    c = encode(e, pk).to_bytes(MT_BYTES, "little")
    return c, kem_hash(1, e, c)


# ---- sections 7.4, 8.6: decoding and decapsulation ----

def _goppa_syndrome(word_positions, g, alpha, count, square):
    """sum over positions i of alpha_i^j / g(alpha_i)^(1 or 2), j < count"""
    s = [0] * count
    for i in word_positions:
        a = alpha[i]
        w = ginv(g_eval(g, a))
        if square:
            w = gmul(w, w)
        p = w
        for j in range(count):
            s[j] ^= p
            p = gmul(p, a)
    return s


def _berlekamp_massey(s):
    """shortest LFSR for s over F_q: returns (connection polynomial, length)"""
    C, B = [1], [1]
    L, mm, b = 0, 1, 1
    for n_ in range(len(s)):
        d = s[n_]
        for i in range(1, L + 1):
            if i < len(C):
                d ^= gmul(C[i], s[n_ - i])
        if d == 0:
            mm += 1
            continue
        coef = gmul(d, ginv(b))
        Tt = list(C)
        need = len(B) + mm
        if len(C) < need:
            C = C + [0] * (need - len(C))
        for i, bi in enumerate(B):
            C[i + mm] ^= gmul(coef, bi)
        if 2 * L <= n_:
            L, B, b, mm = n_ + 1 - L, Tt, d, 1
        else:
            mm += 1
    return C + [0] * (L + 1 - len(C)), L


def decode(c_int, g, alpha):
    v_positions = [i for i in range(MT) if (c_int >> i) & 1]
    s = _goppa_syndrome(v_positions, g, alpha, 2 * T, True)
    lam, L = _berlekamp_massey(s)
    loc = [lam[L - k] for k in range(L + 1)]       # x^L Lambda(1/x)
    e = 0
    weight = 0
    for i in range(N):
        a = alpha[i]
        r = 0
        for coef in reversed(loc):
            r = gmul(r, a) ^ coef
        if r == 0:
            e |= 1 << i
            weight += 1
    if weight != T:
        return None
    e_positions = [i for i in range(N) if (e >> i) & 1]
    # C = He for H = (I|T)  <=>  e and v have the same Goppa syndrome
    if _goppa_syndrome(e_positions, g, alpha, T, False) != \
            _goppa_syndrome(v_positions, g, alpha, T, False):
        return None
    return e


def decap(c_bytes, sk):
    off = 32 + 8
    g = [int.from_bytes(sk[off + 2 * i:off + 2 * i + 2], "little") for i in range(T)]
    off += 2 * T
    alpha = ordering_from_controlbits(sk[off:off + COND_BYTES])
    off += COND_BYTES
    s = int.from_bytes(sk[off:off + N_BYTES], "little")
    e = decode(int.from_bytes(c_bytes, "little"), g, alpha[:N])
    if e is None:
        return kem_hash(0, s, c_bytes)
    return kem_hash(1, e, c_bytes)
