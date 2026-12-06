# Independent Classic McEliece in Python

`mceliece.py` implements mceliece348864 and mceliece348864f (key generation,
encapsulation, decapsulation) in pure Python, written from the Classic McEliece
specification (23 October 2022, classic.mceliece.org; the same algorithms appear
in draft-josefsson-mceliece) rather than from any other implementation. Its
decoder is a Berlekamp-Massey syndrome decoder, a different method from the one
in the C code.

It exists to check trissh's C implementation, which comes from PQClean, and
never runs inside ssh or sshd: it is not constant-time and is much slower.

    python3 check.py ../trissh-vectors/vectors.json

checks that:

1. NIST's known-answer tests for mceliece348864f and mceliece348864 have the
   official digests published with PQClean. trissh's C code is held to the
   same mceliece348864f digest by `regress/unittests/tripod/test_mceliece_kat.c`.
2. trissh's key-exchange test vector, produced by the C code, is reproduced:
   the same public and private key from the published seed, and the same K_M
   from the published ciphertext.

Both checks run in trissh's CI on every build.

The control-bit routine in `mceliece.py` is the Python given in the
specification itself (section 9.2.10 of draft-josefsson-mceliece).

Requires Python 3 and pyca/cryptography (for the AES in NIST's DRBG).
