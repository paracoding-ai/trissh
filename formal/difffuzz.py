#!/usr/bin/env python3
"""Differential fuzzing: the Lean model of the trissh server receive path vs a real sshd.

Each iteration sends a random sequence of key-exchange messages (key pieces, INIT and other types,
boundary and random sizes, honest, lying and missing length prefixes, normal and strict KEX,
valid and invalid ML-KEM public keys) to a real sshd, classifies what the server did (reply,
closed, open), asks the Lean model (trissh_model, built from formal/) what it predicts for the
same sequence, and reports every disagreement.

Usage: difffuzz.py MODEL_BIN HOST PORT ITERATIONS [SEED]
"""
import os, random, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "regress"))
import importlib.util
spec = importlib.util.spec_from_file_location("malformed", os.path.join(HERE, "..", "regress", "trissh-kex-malformed.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

PART, SMALL = m.PART, m.SMALL
Q = 3329

def mlkem_pk(valid, rng):
    """1184-byte ML-KEM-768 encapsulation key: 768 12-bit coefficients + 32-byte rho.
    valid=True keeps every coefficient below q, so the FIPS 203 modulus check passes."""
    out = bytearray()
    for _ in range(384):
        a = rng.randrange(Q) if valid else rng.randrange(4096)
        b = rng.randrange(Q) if valid else rng.randrange(4096)
        out += bytes([a & 0xff, (a >> 8) | ((b & 0xf) << 4), b >> 4])
    if not valid and all(int.from_bytes(out[i:i+3], "little") & 0xfff < Q and
                         int.from_bytes(out[i:i+3], "little") >> 12 < Q for i in range(0, 1152, 3)):
        out[1] |= 0x0f; out[0] = 0xff      # force one coefficient >= q
    return bytes(out) + os.urandom(32)

def mlkem_ok(pk):
    for i in range(0, 1152, 3):
        v = int.from_bytes(pk[i:i+3], "little")
        if (v & 0xfff) >= Q or (v >> 12) >= Q:
            return False
    return True

SIZES = [0, 1, 3, 4, 5, SMALL - 1, SMALL, SMALL + 1, PART - 1, PART, PART + 1, m.BIG_PART, 8 * PART + SMALL]
TYPES = [30, 30, 32, 32, 32, 32, 33, 31, 34]
NEED = {32: PART, 30: SMALL}

def make_body(t, rng, mlkem_valid):
    r = rng.random()
    if r < 0.55 and t in NEED:                       # exactly right
        n = NEED[t]
        data = (mlkem_pk(mlkem_valid, rng) + os.urandom(32)) if t == 30 else os.urandom(n)
        return m.sshstr(data)
    n = rng.choice(SIZES) if rng.random() < 0.8 else rng.randrange(0, 4096)
    data = os.urandom(n)
    if r < 0.8:
        return m.sshstr(data)                         # honest prefix, wrong size
    if r < 0.93:                                      # lying prefix
        return struct.pack(">I", rng.choice([0, n + 1, max(0, n - 1), PART, SMALL, 0x7fffffff])) + data
    return data                                       # no prefix at all

def describe(t, body):
    """One model token. An exactly-sized INIT whose ML-KEM key fails the FIPS 203 check gets ':0':
    the flag belongs to each INIT, not to the connection (an earlier per-connection flag was wrong
    for a non-strict sequence with an ignored early INIT; found by this fuzzer, 6 Dec 2026)."""
    d = str(int.from_bytes(body[:4], "big")) if len(body) >= 4 else "-"
    k = ""
    if t == 30 and len(body) == 4 + SMALL and int.from_bytes(body[:4], "big") == SMALL and not mlkem_ok(body[4:4 + 1184]):
        k = ":0"
    return "%d:%d:%s%s" % (t, len(body), d, k)

def real(host, port, strict, packets, wait):
    s = m.connect(host, port, strict)
    try:
        for p in packets:
            s.sendall(p)
    except (BrokenPipeError, ConnectionResetError):
        pass
    seen = m.outcome(s, wait=wait)
    s.close()
    if m.MSG_REPLY in seen:
        return "reply", seen
    if "closed" in seen or m.MSG_DISCONNECT in seen:
        return "closed", seen
    return "open", seen

def main():
    model, host, port, n = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    seed = int(sys.argv[5]) if len(sys.argv) > 5 else int(time.time())
    rng = random.Random(seed)
    print("seed", seed, flush=True)
    cases = []
    for _ in range(n):
        strict = rng.random() < 0.5
        mv = rng.random() < 0.7
        if rng.random() < 0.5:
            seq = [(t, make_body(t, rng, mv)) for t in (rng.choice(TYPES) for _ in range(rng.randint(1, 12)))]
        else:
            # start from the valid sequence (eight key pieces, then INIT) and mutate it
            seq = [(32, m.sshstr(os.urandom(PART))) for _ in range(8)] + [
                   (30, m.sshstr(mlkem_pk(mv, rng) + os.urandom(32)))]
            for _ in range(rng.choice([0, 0, 1, 1, 2])):
                op = rng.random()
                if op < 0.25 and len(seq) > 1:
                    i, j = rng.sample(range(len(seq)), 2); seq[i], seq[j] = seq[j], seq[i]
                elif op < 0.5:
                    t = rng.choice(TYPES); seq.insert(rng.randrange(len(seq) + 1), (t, make_body(t, rng, mv)))
                elif op < 0.65 and len(seq) > 1:
                    seq.pop(rng.randrange(len(seq)))
                else:
                    i = rng.randrange(len(seq)); t = seq[i][0]; seq[i] = (t, make_body(t, rng, mv))
        line = "%d %s" % (strict, " ".join(describe(t, b) for t, b in seq))
        cases.append((strict, seq, line))
    p = subprocess.run([model], input="\n".join(c[2] for c in cases) + "\n",
                       capture_output=True, text=True, check=True)
    preds = p.stdout.split()
    assert len(preds) == len(cases), (len(preds), len(cases))
    tally = {}; mism = 0; errors = 0
    for i, ((strict, seq, line), pred) in enumerate(zip(cases, preds), 1):
        try:
            got, seen = real(host, port, strict, [m.msg(t, b) for t, b in seq], 1.0)
        except Exception as e:  # noqa: BLE001
            errors += 1
            print("note case %d: %r" % (i, e), flush=True)
            continue
        tally[(pred, got)] = tally.get((pred, got), 0) + 1
        if got != pred:
            mism += 1
            if mism <= 20:
                print("MISMATCH case %d: model=%s server=%s seen=%r\n  %s" % (i, pred, got, seen[:6], line), flush=True)
    print("cases %d, mismatches %d, harness errors %d" % (n, mism, errors))
    for k in sorted(tally):
        print("  model=%-6s server=%-6s %d" % (k[0], k[1], tally[k]))
    return 1 if mism else 0

if __name__ == "__main__":
    sys.exit(main())
