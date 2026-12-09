# trissh test log

Every test run during the security review of December 5-6, 2026, with its result and what it
led to. Rows are in the order they were run; commit hashes refer to this repository. Times are
UTC. The tools are in this directory and are described in [TESTING.md](../../TESTING.md).

Setup: three Spot e2-micro VMs (2 shared vCPU, 1 GB, Ubuntu 24.04, no external IP) and a
production server (2 vCPU, 14 GB), all running trissh as the system sshd on port 22 through the
`switch/` files. The orchestrator is the production server; it reaches the lab VMs through Google's
IAP, and the lab reaches it through an `ssh -R` reverse tunnel into a temporary key-only account.

## Deployment and lab, first build (d611a487)

| # | Test | Result |
|---|---|---|
| 1 | Production config on a side port; stock OpenSSH 9.6 client and trissh client | both log in; the stock client sees the same Ed25519 host key; the trissh client gets the three-family exchange and the tripod host key |
| 2 | Flip the `sshd-impl` metadata switch trissh -> openssh -> trissh | applied in about 1 s each way |
| 3 | First real reboot of the production server | FAIL-SAFE: stayed on stock OpenSSH because the config test needed /run/sshd before it existed. Fixed in the switch files, re-verified |
| 4 | Ubuntu restarts its own ssh.service (as an apt update would) | trissh stopped through Conflicts=; the enforce timer restarted it |
| 5 | Key exchange between all six lab pairs, trissh clients | every pair: three-family exchange, tripod host key, login OK |
| 6 | Stock Ubuntu OpenSSH 9.6 client -> trissh server, login and 200 MiB scp | OK (it negotiates upstream's sntrup761x25519), intact |
| 7 | 2 GiB scp lab1 -> lab2, RekeyLimit 256M | 21.1 s (about 100 MB/s), intact |
| 8 | sftp client SIGKILLed mid-upload, then `reput` | resumed intact |
| 9 | Server sshd-session SIGKILL mid-rsync | NOT EXERCISED: the transfer finished before the kill (fixed in row 16) |
| 10 | Rekey storm: 512 MiB with RekeyLimit 8M | 67 three-family key exchanges in one session, intact |
| 11 | 40 and 120 parallel logins against an e2-micro | some refused by OpenSSH's MaxStartups early drop, in every configuration; the listener never restarted |
| 12 | 300 sequential logins | 0 failed; listener RSS 7,268 -> 7,272 KiB (no leak) |
| 13 | Memory, 120 parallel logins: trissh default vs upstream exchange vs upstream exchange + Ed25519 | peak sshd PSS 135 MB vs 42 MB vs 17 MB. FINDING: about 2 MB per in-flight trissh connection, more than TRISSH.md implied; documented |
| 14 | Hostile client (17 cases) + 3,000-iteration mutation fuzzer | listener answering afterwards; 0 crash markers |
| 15 | First reboot of all lab VMs | FINDING: two came up on Ubuntu's sshd. Google's guest agent restarts ssh.service at every boot, which (through Conflicts=) stopped trissh for about 2 minutes. Fixed: ssh.service and ssh.socket are masked while trissh is selected |
| 16 | Kills at 5 s: sftp client, then the server's sshd-session (both privilege-separation processes) | sftp: 509 MB across, `reput` intact. Server kill: first rsync failed with 614 MB across, resumed intact |
| 17 | Reboot of all lab VMs after the fix, plus a real preemption of the production server | trissh started at boot every time; the guest agent's restart was refused (masked) |
| 18 | Reboot the receiver, then the sender, mid-transfer (boot ids checked) | both came back on trissh and resumed intact |

## Formal model and the review fixes

| # | Test | Result |
|---|---|---|
| 19 | Lean 4 model (`formal/`) | every theorem checked by Lean's kernel |
| 20 | Differential fuzzing, model vs real sshd, 160 cases | 0 disagreements, 0 crashes |
| 21 | New tripod checks against the unfixed code (78796c6) | FINDING in our harness: CI printed "28/32 passed" and stayed green, because `tail` supplied the exit status. Fixed (54e4806); the same checks then failed as they should |
| 22 | The ECDSA-encoding fix (2744e21): minimal mpints, low-S, verify-before-release | tripod 32/32, end to end 11/11, Lean proofs pass |
| 23 | Differential fuzzing, 300 cases | FINDING in the MODEL: for a junk INIT followed by a good one (non-strict), the server correctly ignored the first and replied; the model predicted a close because it kept one ML-KEM flag per connection. Flag moved onto each INIT, proofs re-checked, regression cases added (635f375) |
| 24 | Full CI on 6384ad0 | all green; 300 fuzzing cases, 0 disagreements |
| 25 | ASan/UBSan, leak detection on for every trissh test | 0 reports. Harness fixes on the way: no seccomp sandbox under ASan (its sigaltstack call is correctly refused), and upstream's unit tests run with detect_leaks=0 as upstream's CI does |
| 26 | Valgrind memcheck, built like upstream's Valgrind CI | no invalid access or uninitialized use in any process; transfers intact; the only "definite" leaks are one-time startup allocations in unmodified upstream code |
| 27 | Full lab campaign on 6384ad0 | every step passed (as rows 5-18, with kills at 540 MB and 613 MB, 67/67 rekeys, flat listener memory, reboots) |
| 28 | Parallel-login bursts, clean re-run | 120 at once: 57 ok, 63 dropped by MaxStartups (10:30:100), 0 errors. Earlier variance came from PerSourcePenalties state carried between steps. Tripod signing 28.5 -> 30 ms with verify-before-release |

## Eight-piece key transport (f65fbe9)

| # | Test | Result |
|---|---|---|
| 29 | The McEliece key sent as eight 32,640-byte pieces (message 32), so every message fits RFC 4253's 32,768-byte payload minimum | code, Lean model, hostile client, fuzzers, docs and man pages changed together |
| 30 | Lean model re-proved | reply iff eight valid pieces then a valid INIT; bounded buffer; size theorems against RFC 4253; only Lean's standard axioms |
| 31 | Full CI | hostile client 19/19 (18 cases and a positive control); 600 fuzzing cases, 0 disagreements, 0 crashes |
| 32 | Hostile client + 3,000-iteration fuzzer against the deployed server | 19/19; 0 replies to fuzzed input; listener alive |
| 33 | ASan/UBSan and Valgrind | 0 reports; no memory errors |
| 34 | Speed and memory (`kexmem.sh`) | handshake 163-164 ms; peak sshd PSS with 120 simultaneous handshakes 6.6-8.6 MB |

## OpenSSH's full test suite, Classic McEliece review, re-test (2a08cb4)

| # | Test | Result |
|---|---|---|
| 35 | Upstream's GitHub CI matrix (about 100 jobs) | FINDING: our CI had run only 4 of OpenSSH's regression tests. Failures: tripod key names unknown to three upstream test scripts; integrity.sh corrupting bytes inside the 22 KB tripod host-key signature instead of after key exchange; an OpenSSL-only function that broke LibreSSL and OpenBSD builds; McEliece code that was not valid C89 |
| 36 | Fixes (95e2389..a45387c, fac2f1b, 3788967) | LibreSSL-compatible call; test scripts know tripod keys; integrity.sh uses an Ed25519 host key; C89-clean McEliece; CI now runs `make tests` (the whole suite) on every build, and deploy waits for it |
| 37 | Classic McEliece review (mceliece/AUDIT.md) | diff against PQClean: only the listed changes. NIST known-answer test added to CI |
| 38 | Constant-time check, secrets marked for Valgrind | FINDING: key generation shifted by the secret pivot positions. Replaced by mask arithmetic (d792827); NIST answer unchanged; the check now runs in CI |
| 39 | Secrets in stack arrays | cleared with explicit_bzero (45e041b) |
| 40 | Independent Python Classic McEliece from the specification (`regress/misc/mceliece-py`) | reproduces NIST's answers for mceliece348864 and mceliece348864f and our key-exchange vector byte for byte; in CI |
| 41 | Test vectors (`regress/misc/trissh-vectors`) | generated by trissh's code; 55 independent checks pass; in CI |
| 42 | Full CI on 2a08cb4 | all green, including the whole OpenSSH suite |
| 43 | Full lab campaign on 2a08cb4 | every step passed: all six pairs (again after rebooting everything); stock client; 2 GiB; sftp kill at 510 MB and server kill at 622 MB, both resumed intact; 67/67 rekeys; 300 logins, listener 7,264 -> 7,268 KiB; hostile 19/19 and 3,000 fuzz iterations, 0 replies, 0 crash markers; reboots mid-transfer resumed intact |
| 44 | Lab -> production through the reverse tunnel | FINDING in our harness: 128 MiB finished before the kill, so the interruption was never exercised (also true of row 27). Now 1 GiB killed at 3 s: 247 MB across, resumed intact |
| 45 | ASan/UBSan | 0 reports |
| 46 | Valgrind | 5/5 runs, transfers intact, no memory errors; leaks only at the same upstream startup sites |
| 47 | Speed and memory | handshake 168 ms; peak PSS 9.8 MB with 120 simultaneous handshakes; no meaningful change |

## Release review (a35295e and later)

| # | Test | Result |
|---|---|---|
| 48 | Upstream's GitHub CI on d78ea86 | FINDING in a test: `integrity.sh` failed in the C89 and tcmalloc jobs. Those builds have only curve25519, and with the Ed25519 host key from row 36 the whole session was shorter than the 6,100-byte offset the test corrupts, so nothing was corrupted. Fixed (a35295e): the test session sends 8 KB, and passes the allocator setting to sshd as the other tests do. Both jobs then passed |
| 49 | Review of all code, test scripts and documents before the first release | FINDING in our harness: the hostile-client step in `regress/trissh-tests.sh` took its exit status from `tail`, the flaw of row 21 again, so a failure would not have failed the build (it passed on every run). Fixed. Also: a source comment and two fuzzer comments described the piece layout wrongly; a compiled Python file had been committed; the memory figure of rows 34 and 47 was described wrongly (see the note below) |
| 50 | Release build 86ec57c: signing verifies the finished signature, all three components, before release (the ECDSA component was not checked before); `ssh -V` prints `OpenSSH_10.6p2-t1.0` | full CI green, including the whole OpenSSH suite; ASan/UBSan 0 reports; Valgrind 5/5 runs, no memory errors, leaks only at the same upstream startup sites; handshake 138 ms. The lab campaign was not repeated for this change |

Note on rows 34 and 47: `kexmem.sh` starts 120 handshakes at once and samples memory four times a
second. On the 2-vCPU server each handshake takes about 165 ms, so only some overlap; the 6.6 to
9.8 MB figures are a build-to-build comparison on that machine, not the cost of 120 exchanges in
flight. Row 13 is that cost: about 2 MB per in-flight connection.

## CNSA 2.0 mode (1.1)

| # | Test | Result |
|---|---|---|
| 51 | ML-KEM-1024 and ML-DSA-87 against NIST's ACVP sample vectors (`regress/misc/cnsa-vectors`): 25 key generations, 25 encapsulations, 10 decapsulations, 10 + 10 key checks, 15 signature verifications, and the `ssh-mldsa-87` framing on the same signatures | 110 of 110 on the first run |
| 52 | `ssh-mldsa-87` and `mlkem1024-sha384` unit checks (`regress/unittests/tripod/test_cnsa.c`) | 52 of 52 |
| 53 | CNSAMode end to end (`regress/trissh-cnsa.sh`), with a hostile client (25 cases) and a hostile server (10 cases) | 35 of 35 (36 with a stock OpenSSH client, which is refused); the server never completed an exchange it should not have, the client never accepted a bad reply, no crash |
| 54 | Builds that cannot provide the mode: without OpenSSL (no AES-GCM) and with a C89-only compiler (no ML-KEM, no ML-DSA) | both build. FINDING in new code: with `CNSAMode yes` the client crashed with a double free on its way out (the error path freed lists that had not been set yet). Fixed: the option is refused with a message naming what is missing |
| 55 | AddressSanitizer + UndefinedBehaviorSanitizer on the CNSA tree | FINDING in a new test: `test_cnsa.c` read one byte past a 2,592-byte key while building an over-long key on purpose. The test was fixed; the product code had no report |
| 56 | Valgrind on the CNSA tree: the usual runs, then an sshd with `CNSAMode yes`, two logins and a 64 MiB transfer with 4 MiB rekeys | 8 of 8 client runs, both transfers intact, no invalid reads or writes, no use of uninitialized memory. One new leak: the 1-byte empty MAC list, allocated once at start-up in each sshd child |
| 57 | Reading the generated ML-KEM-1024 code for portability | FINDING: it called `htobe32()`, which only some systems have. `mlkem1024.sh` now replaces it with the byte-order helper, as upstream's script does for its own extraction |
| 58 | Comparing the wire format with the drafts and with the Open Quantum Safe fork's source | FINDING in the profile (draft-becker-cnsa2-ssh-profile-07, appendix A.1.3): one sentence encodes the shared secret as an mpint, the hash definition beside it as a string. draft-harrison-sshm-mlkem-03 and the Open Quantum Safe fork use a string; so does trissh. Row 60 confirms it against that fork |
| 59 | CNSA tree (1.1): full CI | green, including OpenSSH's whole suite with the new key type and key exchange in every loop |
| 60 | CNSAMode against another implementation (`regress/lab/interop-oqs.sh`): the Open Quantum Safe OpenSSH fork, branch OQS-v10 at `4c308ef` with liboqs `95d8709`, built on a test VM beside trissh 69ff096 | 13 of 13. Each tool prints the same fingerprint for the other's public keys. OQS client to trissh sshd in CNSAMode and trissh client in CNSAMode to OQS sshd both log in, so each side verified the other's ML-DSA-87 host and user signatures and derived the same keys from ML-KEM-1024. 64 MiB each way through 16 to 19 key exchanges, intact; 20 of 20 logins each way. The two tools' private key files are not interchangeable (trissh stores the 32-byte seed), which is outside the protocol |
| 61 | Lab campaign repeated on 69ff096: three e2-micro VMs with trissh 1.1 as the system sshd, every step of rows 7 to 34; the production-server step is row 64 | every step passed. Six pairs on the three-family exchange and tripod; stock Ubuntu client; 2 GiB scp with rekeys in 62 s; sftp client killed and resumed; server process killed and rsync resumed; 67 rekeys in 512 MiB; 300 sequential logins, listener memory flat; hostile client 19 of 19 and 3,000 fuzz iterations with no reply and no crash; transfer over IAP from the orchestrator (trissh 1.0 client to 1.1 server) killed and resumed; receiver and sender rebooted mid-transfer and resumed; all three rebooted together and back on trissh. Parallel bursts: 27 of 40 and 54 of 120 accepted, the rest dropped by MaxStartups as in row 28 |
| 62 | New campaign step `t_cnsa`: a second sshd with `CNSAMode yes` on each VM, ssh-mldsa-87 host and user keys, host keys distributed beforehand | six pairs logged in with mlkem1024-sha384, ssh-mldsa-87 and aes256-gcm; a three-family-only client, a tripod user key and the stock client were refused by the CNSA sshd, and a CNSA client was refused by the ordinary sshd; 2 GiB scp with rekeys in 20.5 s, intact; 40 of 40 and 120 of 120 parallel logins (1.3 s and 3.6 s). FINDING in the new step: its sshd config had no sftp subsystem, so the first scp failed at once; fixed and re-run |
| 63 | Second Valgrind run on the same host | FINDING in `regress/lab/valgrind.sh`: it stopped the shell that had started Valgrind, not the sshd inside it, so the first run's listeners were still there and every client of the second run failed. Fixed (the sshd is stopped by its pid file); re-run: 8 of 8, no memory errors |
| 64 | Production-server step on 1.1 (681b8cd deployed as the system sshd of the production server): lab1 logs in through a reverse tunnel to a temporary key-only account, 1 GiB, client killed at 3 s, rsync resume | three-family exchange and tripod host key negotiated; killed with 239,009,792 bytes there; resumed, intact. The account was created for the step and deleted after it |
| 65 | Upstream's GitHub CI on 681b8cd (1.1): 98 jobs on Linux, macOS and Windows, 20 on the BSDs, Solaris and OmniOS | no test failed twice. NetBSD 10.1 failed once in `knownhosts-command.sh` at the `ssh-mldsa-87` step (the job keeps no detailed log); NetBSD 9.4, 10.0 and 11.0 and every other system passed that test, and the same job passed when re-run. Five macOS jobs were cancelled by GitHub before they started (no runner available) and were re-run |
| 66 | GitLab pipeline on the documentation commit 996ba74 | FINDING in `regress/trissh-cnsa.sh`: the rekey check failed once ("1 exchanges"); it started sending before the forwarded port was up. Test fixed: it waits for the login, retries the connection and checks the byte count. Product code not involved. |
| 67 | Defaults changed for 1.1: `mlkem1024-sha384`, `ssh-mldsa-87` and `aes256-gcm@openssh.com` first in the default lists, the three-family exchange and tripod next. `regress/trissh-e2e.sh` (13, was 11) and `regress/trissh-cnsa.sh` (36 with a stock client) on the new build | 13 of 13 and 36 of 36. Default login: mlkem1024-sha384 with aes256-gcm; three-family when asked for and when mlkem1024-sha384 is removed; stock OpenSSH 9.6 client still logs in. |
| 68 | 1.1 against 1.0 (`regress/trissh-compat.sh`, the 1.0 build 2a08cb4), default lists on both sides, both directions | 5 of 5. 1.0 with 1.1 in either direction: three-family exchange and tripod host key. 1.1 with 1.1: mlkem1024-sha384, and the ssh-mldsa-87 host key when the server has one. |
| 69 | Memory checkers on b9be71b0 (new defaults): ASan + UBSan on `make unit` and every trissh test; Valgrind on a plain build, 8 client runs incl. CNSAMode and rekeys | 0 sanitizer reports; Valgrind 8 of 8, no memory errors; only the exit-time leaks in upstream code seen on every earlier run. |
| 70 | Upstream's GitHub CI on b9be71b0: 98 jobs on Linux, macOS and Windows, 20 on the BSDs, Solaris and OmniOS | CI VM 20 of 20 (FreeBSD 12.4's VM did not boot on the first attempt; passed on re-run). Main CI 89 passed; 6 macOS arm64 jobs cancelled for runner capacity and 1 macOS Intel runner lost its connection, so none of those ran; 1 failure, row 71. |
| 71 | `ubuntu-24.04 tcmalloc` failed in upstream's `agent.sh` ("agent fwd failed", exit 255). Reproduced on a test VM with the same build (`--with-ldflags=-ltcmalloc`): 20 of 20 runs failed | FINDING in the CI configuration, not in trissh. The CI sets `TCMALLOC_STACKTRACE_METHOD=generic_fp` (upstream's own workaround: tcmalloc's default unwinder opens pipes that ssh's `closefrom()` clobbers), but sshd starts sessions with a clean environment, so the `ssh` that `agent.sh` runs inside a session lost it. strace showed tcmalloc writing to that client's pipe while it read the agent's key list; the client then hung or exited 255. Fixed in `.github/configs` by passing the setting into sessions (`AcceptEnv`/`SendEnv`): agent.sh 8 of 8, and 33 other t-exec tests passed. Why it started with the new defaults is not proven: the client now handles larger keys and lists, which plausibly triggers tcmalloc's sampling unwinder. Test VM, NAT and router deleted afterwards. |
| 72 | GitLab pipeline on f5b9e13 (the CI fix for row 71) | FINDING in the CI configuration: build:test failed because its test port is derived from the job number, and job 60202 got port 20202, which the logging agent on the CI host listens on. Every check that used that port failed; the CNSA tests on the next port passed 36 of 36. Fixed with `regress/free-port.sh`, which moves the tests to the next free range. No trissh code involved. |
| 73 | The drafts trissh follows, checked against their latest versions on Dec 9: draft-becker-cnsa2-ssh-profile -07 against -08 (Dec 3), draft-sfluhrer-ssh-mldsa -07 against -08 (Aug 28), draft-harrison-sshm-mlkem -03 (current) | FINDING: -08 of the profile requires both sides to abort a failed ML-KEM length or FIPS 203 check with SSH_MSG_DISCONNECT, reason KEY_EXCHANGE_FAILED; trissh 1.1 refused the input but closed without the message. Everything else in -08 (shared secret as "string", key and signature sizes, signature length check, name typo) already matched trissh. mldsa -08 adds only a recommendation to keep the seed, which trissh does. |
| 74 | 2.0 (first prepared as 1.1.1): `kexgen.c` sends the disconnect for `mlkem1024-sha384`; `regress/trissh-cnsa-malformed.py` now requires reason 3 for every refused key (13 server cases) and ciphertext (4 client cases). `regress/trissh-cnsa.sh` on the new build and on the released 1.1 build (CI artifact of 99d1672) | New build 36 of 36. Released 1.1 build fails exactly the 17 key and ciphertext cases ("closed" with no disconnect), so the test catches the old behavior. |
| 75 | `regress/trissh-e2e.sh` and `regress/trissh-compat.sh` (against the 1.0 build) on the new build | 13 of 13 and 5 of 5. |

## Findings and fixes

| Where | Finding | Status |
|---|---|---|
| tripod (Lean model) | the ECDSA leg had several valid encodings: redundant mpint zeros and (r, n - s) | fixed: minimal mpints and low-S required, always signed that way |
| tripod (review) | no protection against fault attacks on the post-quantum components | fixed: ML-DSA-87 and SLH-DSA verified before release (about 1.5 ms) |
| Classic McEliece | shifts by secret pivot positions in key generation | fixed, constant-time check in CI |
| Classic McEliece | secrets left in stack arrays | fixed |
| build | OpenSSL-only call broke LibreSSL and OpenBSD | fixed |
| upstream tests | trissh broke four OpenSSH tests our CI never ran | fixed; CI runs the whole suite |
| CI | a failing tripod test did not fail the build | fixed |
| Lean model | one ML-KEM flag per connection instead of per INIT | fixed, proofs re-checked |
| deployment | guest agent restarts Ubuntu's sshd at boot, displacing trissh | fixed in the switch files |
| deployment | first boot stayed on stock OpenSSH (config test before /run/sshd existed) | fixed in the switch files |
| documentation | per-connection memory under pre-auth load understated | documented |
| lab harness | two kill-and-resume steps finished before the kill | fixed: larger files, earlier kills |
| upstream tests | `integrity.sh` corrupted nothing in builds with only curve25519 | fixed: longer test session |
| CI | the hostile-client step could not fail the build | fixed |
| tripod (review) | the ECDSA component was not verified before release | fixed: the whole signature is verified |
| CNSA mode | `CNSAMode yes` crashed (double free) in a build without the needed algorithms | fixed before release: refused with a message |
| CNSA mode | generated ML-KEM-1024 code used `htobe32()` | fixed in the generator |
| CNSA mode tests | a unit test read one byte past a key | fixed |
| NSA SSH profile draft | "mpint" in one sentence, "string" in the definition, for the shared secret | we follow the definition; to report |
| lab harness | `valgrind.sh` left its sshd running, so a second run on the same host failed | fixed |
| lab harness | the new CNSA campaign step had no sftp subsystem | fixed |
| CNSA mode tests | the rekey check in `regress/trissh-cnsa.sh` could start before the tunnel was up | fixed |
| CI | the tcmalloc job did not pass its unwinder setting into ssh sessions, so agent.sh failed | fixed in `.github/configs` |
| CI | GitLab test ports could collide with a service on the CI host | fixed: `regress/free-port.sh` |
| CNSA mode (profile -08) | a refused ML-KEM-1024 key or ciphertext closed the connection without SSH_MSG_DISCONNECT and reason KEY_EXCHANGE_FAILED | fixed in 2.0 |
