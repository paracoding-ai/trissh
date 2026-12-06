#!/usr/bin/env python3
"""Checks trissh test vectors (vectors.json) without trissh's code.

Uses only the Python standard library and pyca/cryptography: X25519, SHA-512, the
key-exchange combiner and encoding, the eight-piece split, the composite message M',
the signature and public-key wire layouts, the P-384 key, and the ECDSA P-384/SHA-384
component (including the low-S rule). ML-KEM, ML-DSA, SLH-DSA and Classic McEliece
are not checked here; the generator checks them against trissh's own code.

Usage: crosscheck.py vectors.json      Placed in the Public Domain.
"""
import hashlib, json, struct, sys
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

H = bytes.fromhex
P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
             "581a0db248b0a77aecec196accc52973", 16)
fails = 0

def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += 0 if cond else 1

def sha256(b): return hashlib.sha256(b).hexdigest()

def sshstr(b, off):
    (n,) = struct.unpack(">I", b[off:off + 4])
    return b[off + 4:off + 4 + n], off + 4 + n

def x25519_pub(priv):
    return x25519.X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)

v = json.load(open(sys.argv[1]))
k = v["kex"]
pk_m = H(k["mceliece_public_key"])
ok(len(pk_m) == 261120, "McEliece public key is 261,120 bytes")
ok(sha256(pk_m) == k["mceliece_public_key_sha256"], "McEliece public key hash")
for i in range(8):
    piece = pk_m[i * 32640:(i + 1) * 32640]
    ok(sha256(piece) == k["piece_%d_sha256" % (i + 1)], "piece %d of 32,640 bytes" % (i + 1))
    ok(1 + 4 + len(piece) <= 32768, "piece %d message payload fits RFC 4253" % (i + 1))
init = H(k["ecdh_init_value"])
ok(len(init) == 1184 + 32, "ECDH_INIT value is 1,216 bytes")
ok(init[:1184] == H(k["mlkem768_public_key"]), "ECDH_INIT starts with the ML-KEM key")
ok(init[1184:] == H(k["x25519_client_public"]), "ECDH_INIT ends with Q_C")
ok(x25519_pub(H(k["x25519_client_private"])) == H(k["x25519_client_public"]), "Q_C from its scalar")
reply = H(k["ecdh_reply_value"])
ok(len(reply) == 96 + 1088 + 32, "ECDH_REPLY value is 1,216 bytes")
ok(reply[:96] == H(k["mceliece_ciphertext"]), "REPLY: McEliece ciphertext first")
ok(reply[96:1184] == H(k["mlkem768_ciphertext"]), "REPLY: ML-KEM ciphertext second")
ok(reply[1184:] == H(k["x25519_server_public"]), "REPLY: Q_S last")
ok(x25519_pub(H(k["x25519_server_private"])) == H(k["x25519_server_public"]), "Q_S from its scalar")
kx_c = x25519.X25519PrivateKey.from_private_bytes(H(k["x25519_client_private"])).exchange(
    x25519.X25519PublicKey.from_public_bytes(H(k["x25519_server_public"])))
kx_s = x25519.X25519PrivateKey.from_private_bytes(H(k["x25519_server_private"])).exchange(
    x25519.X25519PublicKey.from_public_bytes(H(k["x25519_client_public"])))
ok(kx_c == kx_s == H(k["K_X"]), "K_X: both X25519 directions agree with the vector")
kk = hashlib.sha512(H(k["K_M"]) + H(k["K_L"]) + H(k["K_X"])).digest()
ok(kk.hex() == k["K_hash"], "K = SHA-512(K_M || K_L || K_X)")
ok(H(k["K_encoded"]) == struct.pack(">I", 64) + kk, "K encoded as an SSH string")

t = v["tripod"]
label = t["label"].encode()
msg = H(t["message"])
mp = b"CompositeAlgorithmSignatures2025" + label + b"\x00" + hashlib.sha512(msg).digest()
ok(mp.hex() == t["m_prime"], "M' = Prefix || Label || 0x00 || SHA-512(M)")
blob = H(t["public_key_blob"])
name, off = sshstr(blob, 0)
ok(name == t["key_type"].encode(), "public key blob: algorithm name")
inner, off = sshstr(blob, off)
ok(off == len(blob), "public key blob: nothing after the key")
ok(inner[:2592] == H(t["mldsa87_public_key"]), "public key: ML-DSA-87 key (2,592 bytes)")
ok(inner[2592:2624] == H(t["slhdsa_sha2_128f_public_key"]), "public key: SLH-DSA key (32 bytes)")
ec_pt, rest = sshstr(inner, 2624)
ok(rest == len(inner) and ec_pt == H(t["p384_public_point"]), "public key: P-384 point last")
d = int(t["p384_private_d"], 16)
pub = ec.derive_private_key(d, ec.SECP384R1()).public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
ok(pub == ec_pt, "P-384 public point from d")

def check_sig(sigblob, want_valid, what):
    name, off = sshstr(sigblob, 0)
    body, off = sshstr(sigblob, off)
    ok(name == t["key_type"].encode() and off == len(sigblob), what + ": layout")
    ok(body[:4627] == H(t["mldsa87_signature"]), what + ": ML-DSA-87 signature first (4,627 bytes)")
    ok(body[4627:4627 + 17088] == H(t["slhdsa_signature"]), what + ": SLH-DSA signature next (17,088 bytes)")
    r_b, o = sshstr(body, 4627 + 17088)
    s_b, o = sshstr(body, o)
    ok(o == len(body), what + ": r and s are the last fields")
    minimal = all(len(x) > 0 and not (x[0] == 0 and (len(x) == 1 or x[1] < 0x80)) and x[0] < 0x80
                  for x in (r_b, s_b))
    ok(minimal, what + ": r and s are minimal positive mpints")
    r, s = int.from_bytes(r_b, "big"), int.from_bytes(s_b, "big")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ec_pt) \
            .verify(encode_dss_signature(r, s), mp, ec.ECDSA(hashes.SHA384()))
        ecdsa_ok = True
    except InvalidSignature:
        ecdsa_ok = False
    ok(ecdsa_ok, what + ": ECDSA P-384/SHA-384 over M' verifies")
    low = s <= P384_N // 2
    ok(low == want_valid, what + (": s is low" if want_valid else ": s is high, so the signature is invalid"))
    return r, s

r, s = check_sig(H(t["signature_blob"]), True, "signature")
ok(int(t["ecdsa_r"], 16) == r and int(t["ecdsa_s"], 16) == s, "signature: r and s match the vector")
ok(sha256(H(t["signature_blob"])) == t["signature_blob_sha256"], "signature blob hash")
r2, s2 = check_sig(H(t["high_s_signature_blob"]), False, "high-S signature")
ok(r2 == r and s2 == P384_N - s, "high-S signature is (r, n - s)")
ok(t["valid"] is True and t["high_s_valid"] is False, "validity flags")

print("%d check(s) failed" % fails if fails else "all checks passed")
sys.exit(1 if fails else 0)
