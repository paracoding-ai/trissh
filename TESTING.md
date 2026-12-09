# Testing trissh

Everything trissh is tested with: what each test checks, the tool that runs it, how to run
it yourself, and what it has found. Results of every run are in
[regress/lab/TEST-LOG.md](regress/lab/TEST-LOG.md). This is our own testing, not an
independent audit.

## On every build (CI)

Every commit is built and tested before it is deployed or published; any failure stops it.

| Test | Checks | Tool |
|---|---|---|
| OpenSSH's own tests | `make unit` and the complete regression suite (`make tests`), with tripod keys and the three-family exchange in every loop that covers key types and key exchanges | upstream's `regress/` |
| Tripod unit tests (32) | one flipped byte in each component, truncation, trailing data, wrong key or message, mixed key halves, exactly one accepted ECDSA encoding, low-S signing | `regress/unittests/tripod/test_tripod.c` |
| Classic McEliece known answers | NIST's known-answer test for mceliece348864f must give the official digest `9b17b21b...` | `regress/unittests/tripod/test_mceliece_kat.c` |
| Classic McEliece pin | the same code under a second deterministic generator | `regress/unittests/tripod/test_mceliece.c` |
| Classic McEliece timing | key generation, encapsulation and decapsulation (valid and altered ciphertexts) under Valgrind with every secret byte marked: any branch, address or shift that depends on a secret fails | `regress/unittests/tripod/test_mceliece_ct.c` |
| Independent Classic McEliece | a Python implementation written from the specification must reproduce NIST's answers for mceliece348864 and mceliece348864f and our key-exchange vector byte for byte | `regress/misc/mceliece-py/` |
| Test vectors | a complete key exchange and a tripod signature from trissh's own code; 55 checks by a separate program (X25519, the combiner, the piece split, encodings, M', ECDSA, low-S) | `regress/misc/trissh-vectors/` |
| End to end (13) | real sshd and ssh: tripod host and user keys, the CNSA 2.0 exchange and cipher by default, the three-family exchange when asked for and as the fallback, rekeys, fallback to upstream's, ssh-agent, refusals, ssh-keyscan, certificates, a stock OpenSSH client | `regress/trissh-e2e.sh` |
| Hostile client (18 + control) | key pieces out of order, repeated, short, long, empty, oversized, with lying lengths, with garbage keys; never a completed exchange, never a crash, a normal login afterwards | `regress/trissh-kex-malformed.py` |
| CNSA 2.0 mode: NIST vectors (110) | ML-KEM-1024 key generation, encapsulation, decapsulation and both key checks, and ML-DSA-87 signature verification, against NIST's ACVP sample vectors; the `ssh-mldsa-87` framing accepts only the empty context string | `regress/misc/cnsa-vectors/` |
| CNSA 2.0 mode: unit (52) | `ssh-mldsa-87` signatures and keys (flipped bytes, lengths, trailing data, context string, cross-type, mismatched seed) and the `mlkem1024-sha384` exchange (sizes, same K on both sides, bad keys and ciphertexts refused) | `regress/unittests/tripod/test_cnsa.c` |
| 1.1 against 1.0 (5) | default lists on both sides, both directions: a 1.0 peer gets the three-family exchange and tripod; two 1.1 ends get `mlkem1024-sha384`, and `ssh-mldsa-87` when the server has that host key. Needs a 1.0 build, so it is run by hand | `regress/trissh-compat.sh` |
| CNSA 2.0 mode: end to end (35) | real sshd and ssh with `CNSAMode yes`: only the profile's algorithms are negotiated, everything else is refused in both directions, unknown host keys are never accepted, the mode wins over other settings and `Match` blocks, rekeys keep the same algorithms | `regress/trissh-cnsa.sh` |
| CNSA 2.0 mode: hostile peers (25 + 10) | a raw client sends short, long, empty, lying, out-of-range and NIST-invalid ML-KEM keys and offers only other algorithms; a fake server sends bad ciphertexts, a signature it cannot make, and only other algorithms. Since 1.1.1, every refused key or ciphertext must also get SSH_MSG_DISCONNECT with reason KEY_EXCHANGE_FAILED (profile -08) | `regress/trissh-cnsa-malformed.py` |
| Formal model | Lean 4 re-checks every theorem about the receive path, the ECDSA encoding, the combiner and the sizes | `formal/` |
| Model vs server | 300 random message sequences: the Lean model's prediction must match what the real sshd from the same build does | `formal/difffuzz.py` |

`regress/trissh-tests.sh` runs the trissh tests against an installed build. The CI
configuration is `.gitlab-ci.yml`; upstream's GitHub workflows run the same OpenSSH suite on
Linux, macOS, Windows (Cygwin), the BSDs and Solaris with OpenSSL and LibreSSL.

## Before a release

| Test | Checks | Tool |
|---|---|---|
| Lab campaign | three VMs and a production server, all on trissh: every pair, a stock client, 2 GiB transfers, client and server processes killed mid-transfer and resumed, rekey storms, parallel and sequential logins with memory tracking, the hostile client and a 3,000-iteration fuzzer, reboots in the middle of transfers and of everything at once, a crash scan | `regress/lab/campaign.sh` |
| CNSA 2.0 mode against another implementation (13) | trissh and the Open Quantum Safe OpenSSH fork on one test VM: fingerprints of each other's keys, logins in both directions, 64 MiB each way with rekeys, 20 logins each way | `regress/lab/interop-oqs.sh` |
| AddressSanitizer + UndefinedBehaviorSanitizer | every trissh test and upstream's unit tests, leak detection on | `regress/lab/asan.sh` |
| Valgrind memcheck | sshd and every child, ssh and sftp, through logins, a transfer with rekeys and an sftp round trip; then logins and a rekeying transfer in CNSAMode | `regress/lab/plain-build.sh`, `regress/lab/valgrind.sh` |
| Speed and memory | handshake time; peak sshd memory while 120 handshakes are started at once | `regress/lab/kexmem.sh` |
| Code review | the vendored Classic McEliece against its specification | `mceliece/AUDIT.md` |

How to run them: [regress/lab/README.md](regress/lab/README.md).

## What testing found

Each of these was found by a test above and is fixed; details in the test log.

- Tripod's ECDSA leg had more than one valid encoding (the Lean model).
- No protection against fault attacks on the post-quantum signatures (review): every signature,
  all three components, is now verified before it is released.
- Classic McEliece key generation shifted by secret values (the timing check), and left secrets
  in memory (review).
- trissh broke four of OpenSSH's own tests and the LibreSSL build (upstream's CI).
- A failing tripod test did not fail the build (CI itself), and our Lean model kept one
  ML-KEM flag per connection where the server keeps one per message (model-vs-server fuzzing).
- The hostile-client step could not fail the build either: its exit status came from `tail`
  (the release review). It passed on every run, but a failure would not have stopped the build.
- In the new CNSA 2.0 mode, before its release: a crash on the error path of a build that
  cannot provide the mode (the C89 and no-OpenSSL builds), a non-portable call in the generated
  ML-KEM-1024 code (reading it), and a one-byte over-read in a new unit test (ASan).
- Running trissh as the system sshd on Google Cloud: the guest agent displaced it at boot,
  and the first boot stayed on stock OpenSSH (lab reboots).
- Two of our own kill-and-resume steps finished before the kill (lab), and now use larger files.

## Last full run

Build 2a08cb4, December 6, 2026: CI all green including the whole OpenSSH suite; every lab step
passed; ASan/UBSan 0 reports; Valgrind no memory errors; handshake 168 ms; sshd memory peaked
at 9.8 MB while 120 handshakes were started at once on the 2-vCPU server. Handshakes that fast
do not all overlap: with 120 logins truly in flight on a 1 GB VM the peak was 135 MB, about
2 MB per connection (test log, row 13).

Release 1.1 adds the optional CNSA 2.0 mode. On its tree (69ff096), December 8, 2026: CI all
green including the whole OpenSSH suite; 110 of 110 NIST vectors; ASan/UBSan no reports in
product code; Valgrind no memory errors; 13 of 13 against the Open Quantum Safe fork; and the
lab campaign repeated on three VMs, with a CNSAMode step added, every step passed (test log,
rows 51 to 64), including the step against the production server once it ran 1.1.

The 1.0 release build, 86ec57c, differs from that one in test scripts, documents, the check of the
whole signature before release and the version string. On it: CI all green including the whole
OpenSSH suite; ASan/UBSan 0 reports; Valgrind no memory errors. The lab campaign was not
repeated for it. The release review is at the end of the test log.
