# trissh

*Pronounced "Trish". As in: `trissh to server xyz`.*

trissh is a fork of [OpenSSH portable](https://github.com/openssh/openssh-portable)
that adds one new key and signature type, **tripod**. A tripod signature is three
signatures over the same message, each resting on a different family of mathematics:

| Leg | Algorithm | Rests on | Standard |
|---|---|---|---|
| 1 | ECDSA P-384 | Elliptic-curve discrete logarithm | FIPS 186-5 |
| 2 | ML-DSA-87 | Module lattices | FIPS 204 |
| 3 | SLH-DSA-SHA2-128f | Hash functions only (SHA-256) | FIPS 205 |

A verifier accepts only if **all three** verify, so forging a tripod signature
requires breaking curves, lattices *and* SHA-256 at the same time.

Everything else is upstream OpenSSH, unchanged: trissh speaks every normal key type,
stock OpenSSH clients connect to a trissh server as usual, and key exchange is
upstream's hybrid post-quantum `mlkem768x25519-sha256`.

## Why

In December 2026 the NSA told national security systems to accelerate their move
to post-quantum cryptography after private disclosures about discoveries affecting
cryptography in use today. The common reading is that 256-bit elliptic curves may
be weaker than thought. A few days earlier, new research had lowered long-term
confidence in structured lattices, the basis of ML-KEM and ML-DSA.

OpenSSH's own answer is a two-legged composite: a curve plus a lattice
(`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`). Tripod adds a third leg that needs
no algebraic hardness assumption at all. If curves and lattices both fall, the
hash-based signature still holds the door.

## Using it

```sh
# generate keys (host and user)
ssh-keygen -t tripod -f /etc/ssh/ssh_host_tripod_key -N ''
ssh-keygen -t tripod                         # writes ~/.ssh/id_tripod

# sshd_config: serve it alongside your existing host keys
HostKey /etc/ssh/ssh_host_tripod_key
HostKey /etc/ssh/ssh_host_ed25519_key

# log in
trissh_prefix/bin/ssh -i ~/.ssh/id_tripod user@server-xyz
```

Tripod is first in trissh's default host-key and public-key preference lists, so two
trissh endpoints that both have tripod keys use it automatically. Peers that do not
know tripod simply negotiate something else, so it is safe to add a tripod host key
next to your existing ones. Certificates work too: a tripod key can be a certificate
authority, and tripod is in the default `CASignatureAlgorithms` list.

## Construction

Tripod follows the composite construction of
[draft-ietf-sshm-composite-sigs-01](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01),
the same one OpenSSH uses for `ssh-mldsa87-p384`, with a third component and its
own label.

```
Prefix = "CompositeAlgorithmSignatures2025"
Label  = "TRIPSIG-MLDSA87-SLHDSA-SHA2-128F-ECDSA-P384-SHA512"
M'     = Prefix || Label || 0x00 || SHA-512(M)          (SSH context is empty)

sig1 = ML-DSA-87.Sign(sk1, M', ctx = Label)              hedged (randomised)
sig2 = SLH-DSA-SHA2-128f.Sign(sk2, M', ctx = Label)      hedged, fresh 16-byte addrnd
sig3 = ECDSA-P384.Sign(sk3, M') with SHA-384
```

The prefix gives weak non-separability: a component signature cannot be lifted out
and presented as a standalone signature without the verifier seeing the composite
prefix and label. Passing the label as the ML-DSA and SLH-DSA context string binds
those two components to this specific composite.

### Wire formats

| Field | Encoding | Size |
|---|---|---|
| Algorithm name | `ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai` | |
| Certificate name | `ssh-tripod-p384-mldsa87-slhdsa128f-cert@paracoding.ai` | |
| Public key blob | `string name`, `string( byte[2592] mldsa_pk ‖ byte[32] slhdsa_pk ‖ string Q )` | 2,781 bytes |
| Signature blob | `string name`, `string( byte[4627] mldsa_sig ‖ byte[17088] slhdsa_sig ‖ mpint r ‖ mpint s )` | ≈21,876 bytes |
| Private key | `string( byte[32] mldsa_seed ‖ byte[64] slhdsa_sk ‖ mpint d )` | |

`Q` is the uncompressed P-384 point. `slhdsa_sk` is FIPS 205's
`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`.

### Why SLH-DSA-SHA2-128f and not the smaller "s" variant

A host key signs once for every incoming connection, before the client has
authenticated. Measured on this build:

| Parameter set | Sign | Verify | Signature |
|---|---|---|---|
| SLH-DSA-SHA2-128s | 700 ms | 0.7 ms | 7,856 bytes |
| SLH-DSA-SHA2-128f | 27 ms | 1.6 ms | 17,088 bytes |

At 700 ms of server CPU per unauthenticated connection, the "s" variant would turn
every host into a denial-of-service target. The "f" variant costs 10 KB more per
signature, which SSH's 256 KB packet limit absorbs easily. Category 1 (128-bit
post-quantum) is the right level for a fallback leg whose hardness rests on
SHA-256 alone.

### Key consistency

Loading a tripod private key re-derives all three public keys (ML-DSA-87 from its
seed, SLH-DSA from its seeds, P-384 from its scalar) and refuses the key if any
half does not match. Upstream's composite types skip this check, so a corrupted or
tampered key file produces bad signatures instead of a load error.

## What changed versus upstream

| File | Change |
|---|---|
| `ssh-tripod.c` | New: the tripod key type (≈720 lines) |
| `slhdsa.c`, `slhdsa/` | Vendored [slhdsa-c](https://github.com/pq-code-package/slhdsa-c) (FIPS 205, ISC licence), built as one translation unit with every symbol prefixed `tripssh_` |
| `sshkey.[ch]`, `authfd.c`, `authfile.c`, `ssh.c`, `ssh-add.c`, `ssh-keygen.c`, `ssh-keyscan.c`, `ssh-keysign.c`, `sshconnect.c`, `sshd.c`, `sshd-auth.c`, `sshd-session.c`, `readconf.c`, `servconf.c`, `pathnames.h` | Register the type, default paths (`id_tripod`, `ssh_host_tripod_key`) and `ssh-keygen -t tripod` |
| `myproposal.h` | Tripod first in default preferences; added to default CA algorithms |
| `regress/keytype.sh` | Tripod added to upstream's key-type login test |
| `regress/unittests/tripod/test_tripod.c` | New: 27 tamper and consistency tests |
| `regress/trissh-e2e.sh` | New: real `sshd` + `ssh` end-to-end test |

The integration follows the exact file list of upstream's ML-DSA-87/P-384 commit
(`fc6f26530`), so it rebases on future upstream changes the same way.

## Building

```sh
autoreconf -i
./configure --prefix=/opt/trissh --sysconfdir=/opt/trissh/etc \
            --with-privsep-path=/opt/trissh/empty
make -j && sudo make install
```

Needs OpenSSL (tripod is not available in `--without-openssl` builds). Install to
its own prefix so it does not replace the system's ssh. Portable's Makefile does not
track every header dependency: after changing `sshkey.h`, run `make clean` first.

## Tests

On Ubuntu 24.04, x86-64, OpenSSL 3.0.13, against upstream `ad8bbb130`
(5 December 2026):

- **SLH-DSA:** all 1,248 NIST ACVP test vectors pass in the vendored library.
- **Tripod unit tests** (`regress/unittests/tripod/test_tripod.c`): 27/27. One flipped
  byte in *each* component (ML-DSA, SLH-DSA randomiser, SLH-DSA hypertree, ECDSA r,
  ECDSA s) is rejected, as are truncation, trailing bytes, wrong key, wrong message
  and keys assembled from mismatched halves. Signing is randomised.
- **Upstream unit tests** (`make unit`): every suite passes, including 332 key-exchange
  tests that now see tripod in the default lists.
- **Upstream login test** (`make tests LTESTS=keytype`): passes for every key type,
  including tripod and FIDO security keys.
- **End to end** (`regress/trissh-e2e.sh`): 9/9. Tripod host and user keys, hybrid
  ML-KEM key exchange, login through `ssh-agent`, refusal of an unauthorised key
  and of a wrong host key, `ssh-keyscan`, tripod CA host and user certificates, and a
  stock OpenSSH 9.6 client connecting to a trissh server.

Login time over loopback, averaged over 20 logins: Ed25519 127 ms,
ML-DSA-87/P-384 136 ms, tripod 191 ms.

## Found along the way (upstream)

- `SSH_ALLOWED_CA_SIGALGS` in `myproposal.h` does not include `ssh-mldsa87-p384`,
  so an ML-DSA-87/P-384 certificate authority is rejected under the default
  `CASignatureAlgorithms`. (It may be deliberate while the type is not enabled by
  default; tripod hit the same wall until it was added.)
- `ssh-mldsa87-p384` host keys are generated by `ssh-keygen -A` but not offered by
  `sshd` unless added to `HostKeyAlgorithms`.

## Status and caveats

- **Experimental and unaudited.** All three components are NIST standards and the
  composite construction follows the IETF draft, but this particular combination,
  its label and its encoding are new. Do not rely on it as your only way into a
  machine.
- **The algorithm names are vendor names** (`@paracoding.ai`); only trissh peers
  understand them.
- Tripod keys cannot live on FIDO tokens or PKCS#11 devices.
- Constant-time behaviour of the vendored SLH-DSA has not been independently
  reviewed here.

## Licence

OpenSSH's licence for everything from upstream. `ssh-tripod.c` is under the same
ISC-style licence as OpenSSH's own composite code. The vendored SLH-DSA is
Apache-2.0 OR ISC OR MIT, used here under ISC; see `slhdsa/LICENSE`.
