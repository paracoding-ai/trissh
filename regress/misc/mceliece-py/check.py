#!/usr/bin/env python3
"""Checks trissh's Classic McEliece against an independent implementation.

1. NIST known-answer tests for mceliece348864f (the variant trissh uses) and
   mceliece348864, produced by mceliece.py, must have the official digests
   published with PQClean (META.yml, nistkat-sha256). trissh's C code is held
   to the same 348864f digest by regress/unittests/tripod/test_mceliece_kat.c.
2. trissh's key-exchange test vector (regress/misc/trissh-vectors/vectors.json),
   which trissh's C code produced: key generation from the published seed must
   give the same public and private key, and decapsulating the published
   ciphertext must give the same K_M.

Usage: check.py [vectors.json]       Placed in the Public Domain.
"""
import hashlib, json, os, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mceliece as mc

KAT = {
    True: "9b17b21becc1d3acf9df0a6d87875790259c075abeb50f97ea254c8d29395a41",   # 348864f
    False: "6f0f50626df15ce403c0c1d5f91648245282afebcac90e5db3595ce9b20b1817",  # 348864
}
fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    fails += 0 if cond else 1


class NistDrbg:
    """NIST's AES-256 CTR DRBG from the KAT generator (rng.c)."""
    def __init__(self, entropy):
        self.key, self.v = bytes(32), bytes(16)
        self._update(entropy)

    def _aes(self, block):
        e = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        return e.update(block) + e.finalize()

    def _inc(self):
        self.v = ((int.from_bytes(self.v, "big") + 1) % (1 << 128)).to_bytes(16, "big")

    def _update(self, provided):
        temp = b""
        for _ in range(3):
            self._inc()
            temp += self._aes(self.v)
        if provided is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided))
        self.key, self.v = temp[:32], temp[32:]

    def randombytes(self, n):
        out = b""
        while len(out) < n:
            self._inc()
            out += self._aes(self.v)
        self._update(None)
        return out[:n]


def kat(f_variant):
    d = NistDrbg(bytes(range(48)))
    seed = d.randombytes(48)
    d = NistDrbg(seed)
    pk, sk = mc.keygen(d.randombytes, f_variant)
    ct, ss = mc.encap(pk, d.randombytes)
    if mc.decap(ct, sk) != ss:
        return None
    text = "count = 0\n"
    for label, val in (("seed", seed), ("pk", pk), ("sk", sk), ("ct", ct), ("ss", ss)):
        text += "%s = %s\n" % (label, val.hex().upper())
    return hashlib.sha256(text.encode()).hexdigest()


for f in (True, False):
    name = "mceliece348864" + ("f" if f else "")
    got = kat(f)
    ok(got == KAT[f], "%s NIST known-answer test (%s)" % (name, got))

path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "trissh-vectors", "vectors.json")
k = json.load(open(path))["kex"]
pk, sk = mc.seeded_keygen(bytes.fromhex(k["mceliece_keygen_seed"]), True)
ok(hashlib.sha256(pk).hexdigest() == k["mceliece_public_key_sha256"],
   "trissh vector: public key from the published seed")
ok(pk.hex() == k["mceliece_public_key"], "trissh vector: public key, every byte")
ok(sk.hex() == k["mceliece_secret_key"], "trissh vector: private key, every byte")
ok(mc.decap(bytes.fromhex(k["mceliece_ciphertext"]), sk).hex() == k["K_M"],
   "trissh vector: decapsulating ct_M gives K_M")
bad = bytearray.fromhex(k["mceliece_ciphertext"])
bad[0] ^= 1
ok(mc.decap(bytes(bad), sk).hex() != k["K_M"], "trissh vector: an altered ct_M does not give K_M")

print("%d check(s) failed" % fails if fails else "all checks passed")
sys.exit(1 if fails else 0)
