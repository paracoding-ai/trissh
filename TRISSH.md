# trissh

*Pronounced "Trish".* trissh is the name of the fork; there is no `trissh` command. It builds the usual
OpenSSH programs (`ssh`, `sshd`, `ssh-keygen` and the rest), so you still type `ssh you@server`.

trissh is a fork of [OpenSSH portable](https://github.com/openssh/openssh-portable)
that makes both halves of SSH depend on **three unrelated families of mathematics**
instead of one or two:

| | What it protects | Curve leg | Lattice leg | Third leg |
|---|---|---|---|---|
| **Tripod** keys and signatures | Who you are: host keys, user keys, certificates | ECDSA P-384 | ML-DSA-87 | SLH-DSA-SHA2-128f (hash functions only) |
| **Three-family key exchange** | What you say: session secrecy | X25519 | ML-KEM-768 | Classic McEliece 348864 (error-correcting codes) |

A tripod signature is accepted only if all three signatures verify. A session key is
derived from all three shared secrets. In both cases an attacker has to break all
three families at once.

Everything else is upstream OpenSSH, unchanged. trissh still speaks every normal key
type and key exchange, and stock OpenSSH clients and servers interoperate with it
as usual; the new algorithms are only used between two trissh endpoints.

**Since 1.1 the defaults put the NSA's CNSA 2.0 algorithms first** (ML-KEM-1024, ML-DSA-87,
AES-256-GCM; see [CNSA 2.0 mode](#cnsa-20-mode)), and the three-family algorithms above are
the fallback: what a trissh 1.0 peer negotiates, and what you get first again with one
setting. `CNSAMode yes` is the strict form, with no fallback at all.

| Peer | Key exchange by default | Host key by default |
|---|---|---|
| trissh 1.1, with an `ssh-mldsa-87` host key | `mlkem1024-sha384` | `ssh-mldsa-87` |
| trissh 1.1, with a tripod host key only | `mlkem1024-sha384` | tripod |
| trissh 1.0 | three-family | tripod |
| stock OpenSSH | upstream's (`mlkem768x25519-sha256`, ...) | upstream's |

The CNSA 2.0 algorithms rest on lattices alone, with no elliptic curve beside them. To put
the three-family exchange first again, on either side:

```
KexAlgorithms ^mceliece348864-mlkem768-x25519-sha512@paracoding.ai
HostKeyAlgorithms ^ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai
```

## Why

In December 2026 the NSA told national security systems to accelerate their move
to post-quantum cryptography after private disclosures about discoveries affecting
cryptography in use today. The common reading is that 256-bit elliptic curves may
be weaker than thought. A few days earlier, new research had lowered long-term
confidence in structured lattices, the basis of ML-KEM and ML-DSA.

OpenSSH's own answer is two-legged: a curve plus a lattice, for signatures
(`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) and for key exchange
(`mlkem768x25519-sha256`). trissh adds a third leg to each, chosen to share no
mathematics with the other two: hash-based signatures, which need no algebraic
hardness assumption at all, and code-based key exchange, unbroken since 1978.

## Using it

```sh
# generate keys (host and user)
ssh-keygen -t tripod -f /etc/ssh/ssh_host_tripod_key -N ''
ssh-keygen -t tripod                         # writes ~/.ssh/id_tripod

# sshd_config: serve it alongside your existing host keys
HostKey /etc/ssh/ssh_host_tripod_key
HostKey /etc/ssh/ssh_host_ed25519_key

# log in
/opt/trissh/bin/ssh -i ~/.ssh/id_tripod user@server-xyz
```

Both algorithms are on by default. In 1.0 they were first in the preference lists; since
1.1 they come second, after the CNSA 2.0 algorithms (see the table above). Peers that do
not know them negotiate something else, so it is safe to add a tripod host key next to
your existing ones.
Certificates work too: a tripod key can be a certificate authority, and tripod is in
the default `CASignatureAlgorithms` list.

The three-family key exchange costs an extra 261 KB of upload per connection (see
[Costs](#costs)). To turn it off on a slow link:

```
KexAlgorithms -mceliece348864-mlkem768-x25519-sha512@paracoding.ai
```

## Tripod signatures

Tripod follows the composite construction of
[draft-ietf-sshm-composite-sigs-01](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01),
the same one OpenSSH uses for `ssh-mldsa87-p384`, with a third component and its
own label.

```
Prefix = "CompositeAlgorithmSignatures2025"
Label  = "TRIPSIG-MLDSA87-SLHDSA-SHA2-128F-ECDSA-P384-SHA512"
M'     = Prefix || Label || 0x00 || SHA-512(M)          (SSH context is empty)

sig1 = ML-DSA-87.Sign(sk1, M', ctx = Label)              hedged (randomized)
sig2 = SLH-DSA-SHA2-128f.Sign(sk2, M', ctx = Label)      hedged, fresh 16-byte addrnd
sig3 = ECDSA-P384.Sign(sk3, M') with SHA-384
```

The prefix gives weak non-separability: a component signature cannot be lifted out
and presented as a standalone signature without the verifier seeing the composite
prefix and label. Passing the label as the ML-DSA and SLH-DSA context string binds
those two components to this specific composite.

| Field | Encoding | Size |
|---|---|---|
| Algorithm name | `ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai` | |
| Certificate name | `ssh-tripod-p384-mldsa87-slhdsa128f-cert@paracoding.ai` | |
| Public key blob | `string name`, `string( byte[2592] mldsa_pk ‖ byte[32] slhdsa_pk ‖ string Q )` | 2,781 bytes |
| Signature blob | `string name`, `string( byte[4627] mldsa_sig ‖ byte[17088] slhdsa_sig ‖ mpint r ‖ mpint s )` | ≈21,876 bytes |
| Private key | `string( byte[32] mldsa_seed ‖ byte[64] slhdsa_sk ‖ mpint d )` | |

`Q` is the uncompressed P-384 point. `slhdsa_sk` is FIPS 205's
`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`.

**Why SLH-DSA-SHA2-128f and not the smaller "s" variant.** A host key signs once for
every incoming connection, before the client has authenticated. The "s" variant
takes 700 ms to sign; "f" takes 27 ms and costs 10 KB more per signature. At 700 ms
of server CPU per unauthenticated connection, "s" would make every host easy to
overload.

**Key consistency.** Loading a tripod private key re-derives all three public keys
and refuses the key if any of them does not match. Upstream's composite types skip this
check, so a damaged key file produces bad signatures instead of a load error.

**One accepted encoding.** ECDSA's `r` and `s` must be minimal RFC 4251 mpints, and `s`
must be in low-S form (`s <= n/2`); signing always emits that form. OpenSSH's mpint
reader also accepts redundant leading zero bytes, and ECDSA accepts `(r, n - s)` as
well as `(r, s)`, so without these rules one tripod signature had many byte-different
valid forms. Found by the Lean model (`formal/`), checked by the unit tests.

**Signing checks its own work.** The finished signature, all three components and the
encoding, is verified before it is released, so a fault during signing (which can leak
key material) never produces a signature. This adds about 2 ms per signature.

## Three-family key exchange

Name: `mceliece348864-mlkem768-x25519-sha512@paracoding.ai`

It has the same shape as OpenSSH's `mlkem768x25519-sha256`, with one more KEM:

```
client blob C = mceliece_pk[261120] ‖ mlkem768_pk[1184] ‖ x25519_pk[32]
server blob S = mceliece_ct[96]     ‖ mlkem768_ct[1088] ‖ x25519_pk[32]
K = SHA-512( mceliece_ss[32] ‖ mlkem768_ss[32] ‖ x25519_shared[32] )
```

`K` is encoded as a string, as upstream does. `C` and `S` are both covered by the
exchange hash that the server's host key signs, so every public key and ciphertext
is authenticated.

### The client key is sent in eight pieces

`C` is 262,336 bytes, but RFC 4253 only requires an SSH implementation to accept
message payloads of up to 32,768 bytes. So the McEliece public key travels as eight
fixed-size pieces, each inside that limit, ahead of the usual message:

| Message | Number | Contents | Size |
|---|---|---|---|
| `SSH2_MSG_KEX_MCELIECE_PK_PART` | 32 | one eighth of the McEliece public key, sent eight times in order | exactly 32,640 bytes each |
| `SSH2_MSG_KEX_ECDH_INIT` | 30 | ML-KEM-768 and X25519 public keys | exactly 1,216 bytes |
| `SSH2_MSG_KEX_ECDH_REPLY` | 31 | host key, `S`, signature (server) | `S` is 1,216 bytes |

Numbers 30 to 49 are reserved for each key exchange method to define (RFC 4250 4.1.2), so
no registration is needed. There is no count, offset or length negotiation on the wire:
the number, sizes and order of the pieces are fixed by the algorithm name. The server
accepts the nine client messages in exactly that order, each at exactly its size. At
every step only the next expected message has a handler: the piece handler until the
eighth piece, then INIT. A malformed expected message ends the key exchange; any other
message is treated like any unexpected key exchange message (ignored, or fatal under
strict KEX). This is also the format we intend to propose for standardization.

### The server never does the expensive operation

Classic McEliece key generation is slow and encapsulation is very fast. Only the
client generates a key pair; the server only encapsulates. Measured in this build:

| Operation | Who | Time |
|---|---|---|
| Generate McEliece key pair | client | 78 ms |
| Encapsulate | **server** | 0.1 ms |
| Decapsulate | client | 16 ms |

So an unauthenticated peer cannot make the server burn CPU with this exchange. What
the server does have to do is receive and hold the key pieces and the large packets
that carry them. Measured on a 1 GB e2-micro with 120 simultaneous connection
attempts, peak sshd memory (PSS) was 135 MB with the three-family exchange against
42 MB with upstream's `mlkem768x25519-sha256` (tripod host key) and 17 MB with
upstream's exchange and an Ed25519 host key: roughly 2 MB per in-flight three-family
exchange. `MaxStartups` (default 10:30:100) bounds how many there can be.

### Costs

Measured over loopback with tripod host and user keys, average of 30 logins:

| | Three-family | Upstream `mlkem768x25519-sha256` |
|---|---|---|
| Login time | 244 ms | 189 ms |
| Bytes sent by the client per login | 294,756 | 33,572 |

The upload repeats on every rekey (by default after 1 to 4 GB of data, depending
on the cipher). On a
10 Mbit/s uplink it adds roughly 0.2 s per connection; on a slow mobile link it can
add seconds. `ssh-keyscan` does not offer the three-family exchange, because it
only wants the host key and discards the session.

### The McEliece code

Classic McEliece 348864 is vendored from [PQClean](https://github.com/PQClean/PQClean)
(public domain), the portable C implementation, in `mceliece/`. It differs from PQClean
in these ways (the exact list is in `mceliece/UPSTREAM-COMMIT`, the review in
[mceliece/AUDIT.md](mceliece/AUDIT.md)):

- **Key generation uses the "f" variant** (`mceliece348864f`). Its public keys and
  ciphertexts are interchangeable with the plain parameter set, and encapsulation
  and decapsulation are the same code, but key generation almost never has to
  retry. The plain variant usually has to retry, often several times.
- **Gaussian elimination works eight bytes at a time** (`row_xor_masked` in
  `mceliece/pk_gen.c`). The original byte-at-a-time loops are only fast when the
  compiler vectorizes them, which GCC does not do at OpenSSH's `-O2`. Together with
  the "f" variant this took key generation from about 930 ms to 78 ms in this build.
- SHAKE256 comes from the SLH-DSA import, not a second copy of Keccak.
- Randomness comes from `arc4random_buf()`.
- **No shift by a secret amount.** Key generation shifted by the pivot positions, which
  are part of the private key; it now uses mask arithmetic. Found by the constant-time
  check.
- **Secrets are erased.** Key generation, encapsulation and decapsulation clear their
  temporary secrets before returning.
- It is valid C89, like the rest of OpenSSH.

The modified code reproduces PQClean's official NIST known-answer digest for
`mceliece348864f`, and matches unmodified PQClean byte for byte under a second,
deterministic test (`regress/unittests/tripod/test_mceliece.c`).

`mceliece348864` public keys have no padding bits, so every 261,120-byte string is
a well-formed key and the server has nothing to validate before encapsulating.

## CNSA 2.0 mode

trissh's defaults already prefer the algorithms of the
[CNSA 2.0 profile for SSH](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/)
(draft-becker-cnsa2-ssh-profile-08, written by NSA authors) and fall back when the other
side does not have them. `CNSAMode yes` in `ssh_config` or `sshd_config` is the strict
form: that side uses the profile's algorithms and settings and nothing else. The switch is
off by default, because strict mode cannot talk to anything that is not CNSA 2.0.

```sh
# server: a host key of the one allowed type, then the switch
ssh-keygen -t mldsa-87 -f /etc/ssh/ssh_host_mldsa87_key -N ''
echo 'CNSAMode yes' >> /etc/ssh/sshd_config

# user: a key of the same type
ssh-keygen -t mldsa-87                       # writes ~/.ssh/id_mldsa87

# client: the server's host key must already be in known_hosts
ssh -o CNSAMode=yes user@server
```

**What the mode sets.** These win over anything else in the configuration, the command
line, and `Match` blocks:

| | CNSAMode value | Where it is defined |
|---|---|---|
| Key exchange | `mlkem1024-sha384`: ML-KEM-1024 alone, SHA-384 exchange hash | draft-harrison-sshm-mlkem-03, FIPS 203 |
| Host keys, user keys, CA signatures | `ssh-mldsa-87`: ML-DSA-87 alone | draft-sfluhrer-ssh-mldsa-08, FIPS 204 |
| Cipher | `aes256-gcm@openssh.com` | OpenSSH `PROTOCOL` |
| MAC list | empty (AES-GCM carries its own integrity check) | the profile, section 5.4 |
| Login methods | public key or password; host-based, keyboard-interactive, GSSAPI and empty passwords are off | the profile, section 6 |
| Unknown host keys (client) | always refused: `StrictHostKeyChecking yes`, `UpdateHostKeys no` | the profile, section 5.3 |

`sshd` refuses to start in this mode without an `ssh-mldsa-87` host key. A rekey uses
the same algorithms, because no others are on offer. In a build that cannot provide all
three algorithms (no OpenSSL, so no AES-GCM; or a C89-only compiler, so no ML-KEM or
ML-DSA) the option is refused with a message that says what is missing.

**What it is not.**

- **Not three families.** This mode rests on lattices alone for both the key exchange and
  the signatures. That is what the profile asks for. The three-family algorithms
  are trissh's more conservative design; strict mode switches them off. Use it when you
  have to follow the CNSA 2.0 list.
- **Not a certification.** It implements the profile's algorithms and settings. Whether a
  product is CNSA 2.0 compliant is decided by government validation, not by a setting.
- **Not a final standard.** The profile and the two drafts it builds on are Internet-Drafts.
  The names and encodings follow the current versions and may change with them.

**Without the switch,** `mlkem1024-sha384`, `ssh-mldsa-87` and `aes256-gcm@openssh.com` are
first in the default lists, so two trissh 1.1 endpoints use them, and a default trissh talks
to a strict CNSA peer. What the default does not do is refuse: if the other side lacks them,
the next algorithms in the lists are used, and unknown host keys are handled as OpenSSH
always handles them. Use the switch when nothing else may be negotiated.

**Details.**

- *ML-KEM-1024 code.* libcrux's portable C extraction, generated by `mlkem1024.sh` from the
  same libcrux revision as OpenSSH's own ML-KEM-768 and ML-DSA code
  (`libcrux_mlkem1024_internal.h`). That revision's combined extraction does not include
  ML-KEM-1024, so this is the per-algorithm extraction of the same verified Rust source, in
  its own translation unit. Its constant-time behavior rests on libcrux's verification, as it
  does for OpenSSH's ML-KEM-768; trissh has not checked it separately.
- *Input checks (FIPS 203 section 7).* The server refuses a client key of the wrong length or
  one that fails the modulus check. The client refuses a ciphertext of the wrong length. A
  ciphertext that was tampered with gives a different shared secret, not an error, as ML-KEM
  specifies. Since 1.1.1, either side that refuses sends SSH_MSG_DISCONNECT with reason
  KEY_EXCHANGE_FAILED first, as draft-becker-cnsa2-ssh-profile-08 requires; other key
  exchanges still just close the connection, as upstream does.
- *The shared secret* is the 32-byte ML-KEM secret encoded as an SSH string, as
  draft-harrison-sshm-mlkem-03 says and the Open Quantum Safe fork does. Version -07 of the
  profile said "mpint" in one sentence and "string" in the hash definition next to it; -08
  says "string" in both places, which is what trissh has always done. Logins between trissh
  and the Open Quantum Safe fork work in both directions with it.
- *ML-DSA-87 signatures* are pure ML-DSA with an empty context string, randomized, and the
  finished signature is verified before it is released, as tripod's are. The private key is
  stored as its 32-byte seed, and a key file whose public key does not match its seed is
  refused.
- *Certificates.* `ssh-mldsa-87-cert@paracoding.ai` is an OpenSSH-style certificate for
  this key type. The profile's list has only `ssh-mldsa-87`, so the certificate type is not
  offered in CNSAMode; host keys there are trusted through `known_hosts`.
- *Size.* A CNSAMode login sends about 15 KB and receives about 19 KB, against about
  295 KB and 37 KB for the three-family exchange. Public keys are 2,592 bytes and signatures
  4,627 bytes.

## What changed versus upstream

| File | Change |
|---|---|
| `ssh-tripod.c` | New: the tripod key type |
| `slhdsa.c`, `slhdsa/` | Vendored [slhdsa-c](https://github.com/pq-code-package/slhdsa-c) (FIPS 205, ISC license), one translation unit, symbols prefixed `tripssh_` |
| `kexmceliecemlkem768x25519.c` | New: the three-family key exchange |
| `mceliece.c`, `mceliece-cbits.c`, `mceliece/` | Vendored Classic McEliece 348864f (PQClean, public domain), two translation units |
| `kexgen.c`, `ssh2.h`, `kex.h`, `kex.c`, `kex-names.c` | Eight-piece send, strict nine-step receive, registration of the new exchange |
| `sshkey.[ch]`, `authfd.c`, `authfile.c`, `ssh.c`, `ssh-add.c`, `ssh-keygen.c`, `ssh-keyscan.c`, `ssh-keysign.c`, `sshconnect.c`, `sshconnect2.c`, `sshd.c`, `sshd-auth.c`, `sshd-session.c`, `monitor.c`, `ssh_api.c`, `readconf.c`, `servconf.c`, `pathnames.h` | Register both algorithms, default paths (`id_tripod`, `ssh_host_tripod_key`), `ssh-keygen -t tripod` |
| `myproposal.h` | Default order since 1.1: the CNSA 2.0 algorithms, then the three-family exchange and tripod, then upstream's lists; tripod and `ssh-mldsa-87` in the default CA algorithms |
| `ssh-mldsa87.c`, `kexmlkem1024.c`, `libcrux-mlkem1024.c`, `libcrux_mlkem1024_internal.h`, `mlkem1024.sh` | New in 1.1: the `ssh-mldsa-87` key type and the `mlkem1024-sha384` key exchange for [CNSA 2.0 mode](#cnsa-20-mode); ML-KEM-1024 generated from libcrux |
| `readconf.[ch]`, `servconf.[ch]`, `sshd.c`, `kex-names.c` | New in 1.1: the `CNSAMode` option |
| `regress/` | Tripod and the new exchange added to upstream's `keytype.sh` and kex unit test; new trissh tests (below) |
| Man pages, `LICENCE`, `.depend`, sample `sshd_config` | Tripod and the new exchange documented in `ssh-keygen.1`, `ssh_config.5`, `sshd_config.5`, `ssh.1`, `sshd.8`, `ssh-add.1`, `ssh-keysign.8` and `ssh-keyscan.1`; licenses of the additions and the vendored code; build dependencies for the new sources |

The tripod integration follows the exact file list of upstream's ML-DSA-87/P-384
commit (`fc6f26530`), and the key exchange follows `kexmlkem768x25519.c`, so both
rebase on future upstream changes the same way.

## Building

```sh
autoreconf -i
./configure --prefix=/opt/trissh --sysconfdir=/opt/trissh/etc \
            --with-privsep-path=/opt/trissh/empty
make -j && sudo make install
```

Needs OpenSSL (tripod is not available in `--without-openssl` builds). Install to
its own prefix so it does not replace the system's ssh. Portable's Makefile does not
track every header dependency: after changing `sshkey.h` or `kex.h`, run
`make clean` first.

## Tests

The complete list, with how to run each test, is in [TESTING.md](TESTING.md).

On Ubuntu 24.04, x86-64, GCC 13, OpenSSL 3.0.13, against upstream `ad8bbb130`
(December 5, 2026). `regress/trissh-tests.sh` runs all the trissh-specific ones.

- **SLH-DSA:** all 1,248 NIST ACVP test vectors pass in the vendored library.
- **Classic McEliece:** NIST's known-answer test (official digest) and a pin test; a
  constant-time check under Valgrind with every secret byte marked; and an independent
  Python implementation written from the specification, which reproduces NIST's answers for
  mceliece348864 and mceliece348864f and our test vectors byte for byte
  ([regress/misc/mceliece-py](regress/misc/mceliece-py)). Review:
  [mceliece/AUDIT.md](mceliece/AUDIT.md).
- **Test vectors** ([regress/misc/trissh-vectors](regress/misc/trissh-vectors)): a complete
  key exchange and a tripod signature, checked again by a separate program.
- **Tripod unit tests:** 32/32. One flipped byte in *each* component is rejected, as
  are truncation, trailing bytes, wrong key, wrong message and keys assembled from
  mismatched halves. Signing is randomized. The ECDSA leg has exactly one accepted
  encoding: a canonical re-encoding verifies, while `r` or `s` with a redundant zero
  byte and the high-S twin `(r, n - s)` are rejected. Fresh signatures are always low-S.
- **Hostile client** (`regress/trissh-kex-malformed.py`): 18/18 and a positive control. A raw client sends
  the key pieces out of order, repeated, one byte short or long, empty, with
  trailing data, with a lying length field, as one oversized packet, and at the
  right sizes with garbage keys. The server never completes the exchange, never
  crashes, and accepts a normal login afterwards.
- **End to end** (`regress/trissh-e2e.sh`): 13/13. Tripod host and user keys,
  `mlkem1024-sha384` and AES-256-GCM negotiated by default, the three-family exchange when
  asked for and as the fallback, data intact across repeated rekeys,
  fallback to upstream's exchange, login through `ssh-agent`, refusal of an
  unauthorized key and of a wrong host key, `ssh-keyscan`, tripod CA host and user
  certificates, and a stock OpenSSH 9.6 client connecting to an `sshd` built from trissh.
- **CNSA 2.0 mode:** NIST's ACVP sample vectors for ML-KEM-1024 (key generation,
  encapsulation, decapsulation and both key checks) and ML-DSA-87 signature verification,
  110 checks ([regress/misc/cnsa-vectors](regress/misc/cnsa-vectors)); 52 unit checks of the
  `ssh-mldsa-87` and `mlkem1024-sha384` framing (`regress/unittests/tripod/test_cnsa.c`);
  and 35 end-to-end checks (`regress/trissh-cnsa.sh`): the negotiated algorithms, refusal of
  every other key exchange, host key type, cipher and user key type in both directions,
  no acceptance of an unknown host key under any setting, the mode winning over weaker
  settings and `Match` blocks, `sshd` refusing to start without the right host key, repeated
  rekeys on one connection, and hostile peers on both sides
  (`regress/trissh-cnsa-malformed.py`: 25 cases against the server, 10 against the client).
- **CNSA 2.0 mode against another implementation** (`regress/lab/interop-oqs.sh`): 13/13
  against the Open Quantum Safe OpenSSH fork (branch OQS-v10 at `4c308ef`, liboqs `95d8709`), built on a test VM. Both tools print the same fingerprints for each other's
  public keys; logins work in both directions, so each side verified the other's host and
  user signatures; 64 MiB went each way through 16 to 19 key exchanges intact; 20 of 20
  logins each way. The two tools' private key files are not interchangeable (trissh stores
  the seed), which is outside the protocol.
- **Upstream unit tests** (`make unit`): every suite passes. The key exchange suite
  grows from 332 to 365 tests with the new exchange included.
- **Upstream regress tests** (`make tests`, the whole suite): pass on every build, with the
  new exchange and tripod included in every loop over key types and key exchanges.
- **AddressSanitizer + UndefinedBehaviorSanitizer:** every test above, with leak
  detection on for the trissh tests, runs clean. Upstream's unit tests run with
  `detect_leaks=0`, as upstream's own sanitizer CI does, because one of them leaks in
  test code.
- **Valgrind memcheck:** `sshd` and every child process it starts, plus `ssh` and
  `sftp`, through tripod logins, the three-family exchange, a 64 MiB transfer with
  4 MiB rekeys and an sftp round trip. No invalid reads or writes and no use of
  uninitialized memory. The only "definitely lost" blocks are one-time startup
  allocations in unmodified upstream code (`setproctitle`, the privilege-separation
  state buffers). It is built the way upstream's Valgrind CI builds it: without the
  sandbox, which stops Valgrind from running the pre-authentication child.

### Formal model and differential fuzzing (Lean 4)

`formal/` is a Lean 4 model of the server's receive path for the three-family exchange,
the wire encoding of the ECDSA leg, the session-key combiner and the fixed sizes. Lean's
kernel re-checks every theorem on every pipeline run. Among them: the server never
buffers more than one McEliece key; under strict KEX it replies if and only if the first
nine messages are exactly eight valid key pieces and a valid INIT; unexpected messages
change nothing (or, under strict KEX, end the connection); each piece fits RFC 4253's
32,768-byte payload minimum; a well-formed message never trips the packet limit; the
combiner input is unambiguous. The executable model is fuzzed against the real
sshd from the same build (`formal/difffuzz.py`): random message sequences, the model's
prediction (reply, closed, open) compared with what the server did. Every pipeline runs
300 cases, and any disagreement fails it.

The model found the ECDSA-encoding problem (`Wire.lean`, `mpint_not_canonical`). The
fuzzer in turn found a mistake in the model. The model treated "the ML-KEM key is
valid" as a property of the connection. In a non-strict sequence of key pieces, a junk
INIT, the remaining pieces and a good INIT, the server correctly ignores the junk INIT
and replies to the good one, but the model predicted a closed connection. The check now belongs to each INIT
message, every proof was re-checked, and the sequence is a regression case. Since the
fix: 600 cases, 0 disagreements.

### Lab stress testing (December 5-6, 2026)

Three Spot e2-micro VMs and the production server, all running trissh on port 22: 2 GiB
transfers, client and server processes killed mid-transfer and resumed (`sftp reput`,
`rsync --partial`), reboots with transfers in flight, rekey storms (67 three-family
exchanges in one session), bursts of 120 parallel logins, 300 sequential logins (no
listener growth), hostile and fuzzed key-exchange input, and a stock OpenSSH client
against trissh. Every step passed on the final build, including the reboots: each
machine came back with trissh on port 22. In parallel bursts on a 1 GB e2-micro, about
half of 120 simultaneous logins are refused by OpenSSH's `MaxStartups` early drop
(10:30:100), as designed. The others log in. Re-run in full on 2a08cb4 (December 6).
The tools are in [regress/lab](regress/lab) and every run is in
[regress/lab/TEST-LOG.md](regress/lab/TEST-LOG.md); [TESTING.md](TESTING.md) describes them all.

## Found along the way (upstream)

- `SSH_ALLOWED_CA_SIGALGS` in `myproposal.h` does not include `ssh-mldsa87-p384`,
  so an ML-DSA-87/P-384 certificate authority is rejected under the default
  `CASignatureAlgorithms`. (It may be deliberate while the type is not enabled by
  default; tripod hit the same wall until it was added.)
- `ssh-mldsa87-p384` host keys are generated by `ssh-keygen -A` but not offered by
  `sshd` unless added to `HostKeyAlgorithms`.
- The security contact link in upstream's `README.md` is `mailto:openssh.openssh.com`
  (missing the `@`).
- The default algorithm lists in `ssh_config.5` and `sshd_config.5` no longer match
  `myproposal.h` after its December 4 reordering (for example, the code now puts
  `ssh-mldsa44-ed25519-cert` and `ecdsa-sha2-nistp384-cert-v01@openssh.com` ahead of Ed25519),
  and the `mldsa87-p384` default identity and host key files are not in the man pages.
  trissh's man page changes add only its own entries and leave upstream's text as it is.

## Status and caveats

- **Our own review, not an independent audit.** trissh 1.0 (tag `10.6p2-t1.0`) is the
  first release ([release notes](releases/10.6p2-t1.0.md)). The components are published, long-studied
  schemes and the constructions follow existing OpenSSH and IETF patterns, but
  these particular combinations, labels and encodings are new. Do not rely on
  trissh as your only way into a machine.
- **Classic McEliece is not a NIST standard.** It reached the fourth round of
  NIST's process and was not selected. It is here as the conservative third leg,
  not as the only protection.
- **The algorithm names are vendor names** (`@paracoding.ai`), and the key-piece
  message is specific to this exchange; only trissh peers understand them.
- **The default key exchange since 1.1 is ML-KEM-1024 alone.** That is what CNSA 2.0 asks for,
  and it has no elliptic curve or second family beside it; stock OpenSSH's default keeps a
  curve next to ML-KEM. The three-family exchange is the conservative choice and is one
  setting away (see the top of this file).
- **CNSA 2.0 mode follows Internet-Drafts.** Its primitives pass NIST's ACVP sample vectors
  and it interoperates with the Open Quantum Safe OpenSSH fork in both directions (key
  exchange, host and user signatures, rekeys), which is one other implementation, not a
  standard. It is one family of mathematics, by the profile's design.
- The new key-exchange receive path runs before authentication. It is small and
  strict, and tested against hostile input, but it is new code in the most exposed
  part of an SSH server.
- Tripod keys cannot live on FIDO tokens or PKCS#11 devices.
- Constant-time behavior of the vendored Classic McEliece is checked under Valgrind on
  every build; neither it nor the vendored SLH-DSA has had an independent review.
- Timings are from one x86-64 machine with GCC; the McEliece numbers depend on the
  compiler.

## License

OpenSSH's license for everything from upstream. `ssh-tripod.c` and
`kexmceliecemlkem768x25519.c` are under the same ISC-style license as OpenSSH's own
composite code. The vendored SLH-DSA is Apache-2.0 OR ISC OR MIT, used here under
ISC (`slhdsa/LICENSE`). The vendored Classic McEliece is public domain
(`mceliece/LICENSE`).
