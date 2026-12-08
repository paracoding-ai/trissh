# Security Policy

trissh is a fork of OpenSSH portable. It adds a post-quantum
key exchange (`mceliece348864-mlkem768-x25519-sha512@paracoding.ai`) and the
tripod composite signature (`ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai`),
and an optional CNSA 2.0 mode.
It has had our own review and testing ([TESTING.md](TESTING.md)), not an
independent audit.

## Reporting a vulnerability in trissh

Please report security problems privately through this repository's
[private vulnerability reporting](../../security/advisories/new)
(the **Report a vulnerability** button on this page). Do not open a public
issue for a security problem.

This covers anything trissh added or changed, including:

- the McEliece + ML-KEM + X25519 key exchange
- tripod keys, signatures and certificates
- CNSA 2.0 mode (`CNSAMode`), the `mlkem1024-sha384` key exchange and `ssh-mldsa-87` keys
- the vendored Classic McEliece code in `mceliece/` and SLH-DSA in `slhdsa/`
- trissh's changes to OpenSSH, its build files, and the test and lab tools

Please include the trissh commit you tested, how to reproduce the problem,
and what you think the impact is. We will acknowledge your report
and keep you informed until it is fixed.

Please do not send trissh or tripod problems to the OpenSSH developers.

## Vulnerabilities in OpenSSH itself

If a problem is in upstream OpenSSH code and has nothing to do with trissh's
additions, report it to the OpenSSH developers as described at
[OpenSSH Security](https://www.openssh.com/security.html). If you are not
sure which side it belongs to, report it here and we will pass it on with
your permission.

## Supported versions

The current release is trissh 1.1 (tag `10.6p2-t1.1`). Security fixes land on
`master` first and go out in the next release. Only the latest release and
`master` are supported.
