# trissh formal model (Lean 4)

A Lean 4 model of the parts of trissh where a mistake would matter most, checked by Lean's kernel
on every pipeline run, plus an executable form of the model that is fuzzed against the real sshd.

| File | What it models | What is proved |
|---|---|---|
| `TrisshFormal/Sizes.lean` | the fixed sizes in kex.h | the eight pieces cover the key; the key alone exceeds RFC 4253's 32,768-byte payload minimum; each piece and INIT fit within it; padding bounds |
| `TrisshFormal/KexServer.lean` | the server receive path: packet-size check, `input_kex_trissh_part`, `input_kex_gen_init`, `kex_protocol_error` | the buffer never exceeds one McEliece key and is exactly one key when INIT is armed; under strict KEX the server replies **if and only if** the first nine messages are exactly eight valid key pieces and a valid INIT; unexpected messages change nothing (normal) or end the connection (strict); a well-formed message never trips the packet limit |
| `TrisshFormal/Wire.lean` | OpenSSH's mpint reader used for ECDSA `r` and `s` | the reader accepts many encodings of one value (signature-encoding malleability, inherited from upstream); a strict reader accepts exactly one |
| `TrisshFormal/Combiner.lean` | K = SHA-512(mce_ss ‖ mlkem_ss ‖ x25519) | fixed-length concatenation is injective |
| `Main.lean` | `trissh_model`, the executable model | used by `difffuzz.py` |

Build and check: `PATH="$(./setup-lean.sh):$PATH" lake build && lake exe trissh_model --selftest`.
Differential fuzzing against a staged build: `./difffuzz-ci.sh <trissh tarball> .lake/build/bin/trissh_model`.

What is NOT modeled: the cryptographic primitives themselves (ML-DSA, SLH-DSA, ECDSA, ML-KEM,
Classic McEliece, X25519), their implementations, constant-time behavior, and everything upstream
OpenSSH does outside the new code.
