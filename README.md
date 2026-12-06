# trissh

*Pronounced "Trish".* **trissh is OpenSSH portable with a third, unrelated kind of
mathematics behind both halves of SSH:**

- **`tripod` keys:** three signatures (ECDSA P-384, ML-DSA-87 and SLH-DSA-SHA2-128f)
  over every message, resting on elliptic curves, lattices and hash functions.
- **A three-family key exchange:** X25519, ML-KEM-768 and Classic McEliece, resting
  on elliptic curves, lattices and error-correcting codes.

In each case an attacker has to break all three families at once. Both are on by
default between trissh endpoints; everything else still interoperates with stock
OpenSSH.

```sh
ssh-keygen -t tripod          # ~/.ssh/id_tripod
ssh you@server                # same programs, same commands
```

There is no `trissh` command: the fork builds the usual OpenSSH programs (`ssh`, `sshd`,
`ssh-keygen` and the rest).

## How trissh has been tested

Every change goes through the same pipeline before it is deployed: build, the tests
below, the Lean proofs, and model-versus-server fuzzing. Any failure stops it.

- **Unit tests:** tripod signatures 32/32. A corrupted byte in each of the three
  components is rejected, as are truncation, trailing data, a wrong key, a wrong
  message, mixed-up key halves and any second encoding of the ECDSA leg. Classic McEliece
  is pinned to the official NIST known-answer digest. The vendored SLH-DSA passes all
  1,248 NIST ACVP vectors. Upstream's `make unit` and its kextype, rekey, keytype and
  keyscan regress tests pass with the new algorithms in every loop.
- **End to end:** 11/11 with a real `sshd` and client: tripod host and user keys,
  the three-family exchange negotiated by default, data intact across rekeys,
  fallback to upstream's exchange, `ssh-agent`, refusal of unauthorized and wrong
  host keys, `ssh-keyscan`, tripod certificates, and a stock OpenSSH 9.6 client.
- **Hostile input:** a raw client sends the key-exchange pieces out of order,
  repeated, short, long, oversized and with lying length fields (17/17 refused).
  A 3,000-iteration mutation fuzzer follows. No crashes, and the server keeps serving.
- **Formal model, Lean 4 ([formal/](formal/)):** the server's receive path for the new
  exchange, the wire encoding of the ECDSA leg, the session-key combiner and the
  fixed sizes. Lean's kernel re-checks every proof on every pipeline run. For
  example, the server never holds more than one McEliece key in memory. Under strict
  KEX it replies if and only if the first three messages are exactly PART1, PART2
  and INIT.
- **Differential fuzzing:** the executable Lean model and the real `sshd` from the same
  build get the same random message sequences. Any disagreement fails the pipeline.
  600 cases, 0 disagreements on the current code.
- **Memory checkers:** AddressSanitizer and UndefinedBehaviorSanitizer, with leak
  detection on, over every trissh test. Valgrind memcheck over `sshd` and each of its
  child processes, `ssh` and `sftp`, during logins, a 64 MiB transfer with rekeys and an
  sftp round trip. No errors.
- **Lab stress test:** three cloud VMs plus a production server, all running trissh
  on port 22. 2 GiB transfers. Client and server processes killed mid-transfer, then
  resumed intact. Machines rebooted mid-transfer, also resumed intact. 67 rekeys in
  one session. Bursts of up to 120 parallel logins. 300 sequential logins with no
  memory growth.

## Fixed during the security review

- **One accepted encoding for tripod's ECDSA leg.** The Lean model showed that
  OpenSSH's integer reader accepts redundant leading zero bytes. ECDSA also accepts
  (r, n−s) as well as (r, s), so one tripod signature had several valid byte forms.
  trissh now requires minimal encoding and low-S, and always signs that way. The new
  tests were committed first and failed against the old code.
- **Signing checks its own work.** Every ML-DSA-87 and SLH-DSA signature is verified
  before it leaves the signer, so a faulty signature (a fault attack) is never
  released. This costs about 1.5 ms per signature.
- **A test script that hid failures.** A failing tripod unit test did not fail the
  build. It does now.
- **A wrong assumption in our own model.** Differential fuzzing found one sequence
  where the model and the server disagreed: an early INIT with a bad ML-KEM key, which
  the server ignores, followed by a good one. The server was right. The model now
  checks the key in each INIT, and every proof was re-checked.
- **The distribution's sshd taking over at boot.** On Google Cloud the guest agent
  restarted Ubuntu's sshd at every boot and displaced trissh for about two minutes.
  Our deployment now keeps Ubuntu's sshd from starting while trissh is selected.

**Read [TRISSH.md](TRISSH.md)** for the constructions, wire formats, costs, full test
results and caveats. This is our own review, not an independent audit: trissh is still
experimental. Everything below this section is upstream OpenSSH's own README.

**Reporting trissh issues:** [open an issue here](../../issues). For security
problems in trissh's additions, use this repository's
[private vulnerability reporting](../../security/advisories/new).
Please do not send trissh or tripod issues to the OpenSSH developers.

---

# Portable OpenSSH


OpenSSH is a complete implementation of the SSH protocol (version 2) for secure remote login, command execution and file transfer. It includes a client ``ssh`` and server ``sshd``, file transfer utilities ``scp`` and ``sftp`` as well as tools for key generation (``ssh-keygen``), run-time key storage (``ssh-agent``) and a number of supporting programs.

This is a port of OpenBSD's [OpenSSH](https://openssh.com) to most Unix-like operating systems, including Linux, OS X and Cygwin. Portable OpenSSH polyfills OpenBSD APIs that are not available elsewhere, adds sshd sandboxing for more operating systems and includes support for OS-native authentication and auditing (e.g. using PAM).

## Documentation

The official documentation for OpenSSH are the man pages for each tool:

* [ssh(1)](https://man.openbsd.org/ssh.1)
* [sshd(8)](https://man.openbsd.org/sshd.8)
* [ssh-keygen(1)](https://man.openbsd.org/ssh-keygen.1)
* [ssh-agent(1)](https://man.openbsd.org/ssh-agent.1)
* [scp(1)](https://man.openbsd.org/scp.1)
* [sftp(1)](https://man.openbsd.org/sftp.1)
* [ssh-keyscan(8)](https://man.openbsd.org/ssh-keyscan.8)
* [sftp-server(8)](https://man.openbsd.org/sftp-server.8)

## Stable Releases

Stable release tarballs are available from a number of [download mirrors](https://www.openssh.com/portable.html#downloads). We recommend the use of a stable release for most users. Please read the [release notes](https://www.openssh.com/releasenotes.html) for details of recent changes and potential incompatibilities.

## Building Portable OpenSSH

### Dependencies

Portable OpenSSH is built using autoconf and make. It requires a working C compiler, standard library and headers.

``libcrypto`` from one of [LibreSSL](https://www.libressl.org/), [OpenSSL](https://www.openssl.org), [AWS-LC](https://github.com/aws/aws-lc) or [BoringSSL](https://github.com/google/boringssl) may also be used.  OpenSSH may be built without any of these, but the resulting binaries will have only a subset of the cryptographic algorithms normally available.

[zlib](https://www.zlib.net/) is optional; without it transport compression is not supported.

FIDO security token support needs [libfido2](https://github.com/Yubico/libfido2) and its dependencies and will be enabled automatically if they are found.

In addition, certain platforms and build-time options may require additional dependencies; see README.platform for details about your platform.

### Building a release

Release tarballs and release branches in git include a pre-built copy of the ``configure`` script and may be built using:

```
tar zxvf openssh-X.YpZ.tar.gz
cd openssh
./configure # [options]
make && make tests
```

See the [Build-time Customization](#build-time-customization) section below for configure options. If you plan on installing OpenSSH to your system, then you will usually want to specify destination paths.

### Building from git

If building from the git master branch, you'll need [autoconf](https://www.gnu.org/software/autoconf/) installed to build the ``configure`` script. The following commands will check out and build portable OpenSSH from git:

```
git clone https://github.com/openssh/openssh-portable # or https://anongit.mindrot.org/openssh.git
cd openssh-portable
autoreconf
./configure
make && make tests
```

### Build-time Customization

There are many build-time customization options available. All Autoconf destination path flags (e.g. ``--prefix``) are supported (and are usually required if you want to install OpenSSH).

For a full list of available flags, run ``./configure --help`` but a few of the more frequently-used ones are described below. Some of these flags will require additional libraries and/or headers be installed.

Flag | Meaning
--- | ---
``--with-pam`` | Enable [PAM](https://en.wikipedia.org/wiki/Pluggable_authentication_module) support. [OpenPAM](https://www.openpam.org/), [Linux PAM](http://www.linux-pam.org/) and Solaris PAM are supported.
``--with-libedit`` | Enable [libedit](https://www.thrysoee.dk/editline/) support for sftp.
``--with-kerberos5`` | Enable Kerberos/GSSAPI support. Both [Heimdal](https://www.h5l.org/) and [MIT](https://web.mit.edu/kerberos/) Kerberos implementations are supported.
``--with-selinux`` | Enable [SELinux](https://en.wikipedia.org/wiki/Security-Enhanced_Linux) support.

## Reporting issues

Problems with trissh or tripod: [open an issue here](../../issues), or report
security problems privately through
[vulnerability reporting](../../security/advisories/new). For bugs in OpenSSH
itself that have nothing to do with tripod, see
[openssh.org](https://www.openssh.org/report.html).
