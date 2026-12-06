# trissh test vectors

`vectors.json` holds one complete run of each of trissh's two new algorithms:

- **`kex`**: the three-family key exchange `mceliece348864-mlkem768-x25519-sha512`.
  Every key-generation and encapsulation input is published (Classic McEliece key
  seed, ML-KEM `d || z` and `m`, both X25519 scalars), together with every public
  value, the SHA-256 of each of the eight 32,640-byte pieces, the ECDH_INIT and
  ECDH_REPLY values, the three component secrets and the combined secret `K`.
  The Classic McEliece key pair comes from mceliece348864f key generation; its
  public keys, ciphertexts and decapsulation are those of mceliece348864.
- **`tripod`**: the composite signature ML-DSA-87 + SLH-DSA-SHA2-128f + ECDSA
  P-384. Component keys, the public-key blob, the message, `M'`, each component
  signature, and the full signature blob, which must verify; and a high-S variant
  `(r, n - s)` of the same signature, which must not.

## Generating

From the top of a configured and built tree:

    make -f Makefile -f regress/misc/trissh-vectors/vectors.mk trissh-vectors
    regress/misc/trissh-vectors/trissh-vectors > vectors.json

The generator runs trissh's own key-exchange and signing code with a recorded,
deterministic random stream, recomputes each component on its own, and refuses
to print anything that does not check. Everything except the P-384 key and the
ECDSA half of the signature (which take randomness from OpenSSL) is the same on
every run.

## Checking without trissh

    python3 crosscheck.py vectors.json

uses only Python's standard library and pyca/cryptography to check X25519, the
combiner and its encoding, the piece split, the wire layouts, `M'`, the P-384 key,
and the ECDSA P-384/SHA-384 component with its low-S rule. The ML-KEM, ML-DSA,
SLH-DSA and Classic McEliece components are checked by the generator against
trissh's code.
