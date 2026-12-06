# Review of the vendored Classic McEliece (mceliece348864f)

Scope: the PQClean code in this directory (commit in UPSTREAM-COMMIT) as built
into trissh, and its use by `kexmceliecemlkem768x25519.c`. Reviewed against the
Classic McEliece specification of 23 October 2022 (classic.mceliece.org) and the
same algorithms in draft-josefsson-mceliece. December 2026.

## How it is checked

| Check | Where | Runs |
|---|---|---|
| Diff against PQClean at the pinned commit: only the changes in UPSTREAM-COMMIT | by hand, this review | once |
| NIST known-answer test, official mceliece348864f digest | `regress/unittests/tripod/test_mceliece_kat.c` | CI, every build |
| Independent implementation from the specification (Python) reproduces both NIST digests (348864 and 348864f) and trissh's KEX vector byte for byte | `regress/misc/mceliece-py/` | CI, every build |
| Constant-time: secrets marked for Valgrind through key generation, encapsulation, and decapsulation of valid and altered ciphertexts | `regress/unittests/tripod/test_mceliece_ct.c` | CI, every build |
| Memory errors | AddressSanitizer and Valgrind runs of the whole of trissh (TEST-LOG) | per release |

## Findings

1. **Shifts by a secret amount in key generation** (`pk_gen.c`, `mov_columns`).
   The 348864f semi-systematic step shifted 64-bit words by the pivot positions,
   which are part of the private key. Constant-time on common 64-bit CPUs, not on
   all (a 64-bit shift on a 32-bit CPU is often compiled with a branch). Found by
   the constant-time check. **Fixed**: `1 << s` is built by mask arithmetic
   (`onehot_ct`); the NIST digest is unchanged. A candidate fix for PQClean.
2. **Secrets left in stack arrays.** Key generation, encapsulation and
   decapsulation returned without clearing the seed and its expansion, the Goppa
   polynomial and support, the error vector and the decoding state. **Fixed**
   with `explicit_bzero()`. trissh's key-exchange code already cleared its own
   copies, and the private key buffer is cleared after decapsulation (`kexgen.c`).
3. **`1 << (ind[j] & 7)` in `encrypt.c`** shifts a 32-bit value by bits of a
   secret error position. 32-bit variable shifts are constant-time on the CPUs
   OpenSSH targets, including 32-bit ones, and the constant-time check does not
   flag it. Noted, not changed.
4. **Values the algorithm makes public on purpose.** Rejection sampling in key
   generation (irreducibility, field ordering, systematic form) and in
   encapsulation (FixedWeight) reveals only how many attempts were needed. These
   pass through `crypto_declassify()` and are allowed by the specification.
5. **Decapsulation matches section 8.6.** On decoding failure the session key is
   `Hash(0, s, C)` (implicit rejection), selected without branching. Decoding
   accepts only a weight-t error vector whose syndrome equals the ciphertext's;
   with a squarefree Goppa polynomial g, equal syndromes with respect to g^2 are
   equivalent to C = He as section 7.4 requires.
6. **Input sizes are fixed.** The ciphertext (96 bytes) and keys have fixed
   sizes and no padding bits (mt and n are multiples of 8), and the key-exchange
   code checks every length before calling in (`kexmceliecemlkem768x25519.c`,
   modeled and proved in `formal/`).
7. **trissh's earlier changes** (SHAKE256 from `slhdsa.c`, arc4random_buf for
   randomness, word-wise masked row XOR in `pk_gen.c`) are behavior-neutral: the
   NIST digest is unchanged and the row XOR does the same work for every input.
