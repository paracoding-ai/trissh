# NIST vectors for the CNSA 2.0 mode algorithms

`acvp-mlkem1024-mldsa87.json` holds NIST's ACVP sample vectors for the two
public-key algorithms that `CNSAMode` uses:

- ML-KEM-1024 (FIPS 203): 25 key generations, 25 encapsulations, 10
  decapsulations, 10 encapsulation key checks, 10 decapsulation key checks
- ML-DSA-87 (FIPS 204): the 15 "external, pure" signature verifications

They come from <https://github.com/usnistgov/ACVP-Server>
(`gen-val/json-files/*/internalProjection.json`), cut down by `trim.py` to
these two parameter sets and to the fields the checks read. Nothing else is
changed.

`cnsa-vectors.c` runs trissh's own functions on inputs given on stdin, and
`check.py` feeds it the vectors and compares:

    cc ... -o cnsa-vectors regress/misc/cnsa-vectors/cnsa-vectors.c ... -lssh ...
    python3 regress/misc/cnsa-vectors/check.py ./cnsa-vectors \
        regress/misc/cnsa-vectors/acvp-mlkem1024-mldsa87.json

`regress/trissh-tests.sh` does both. Every one of the 110 checks must pass.

One block checks the SSH framing instead of the primitive: `ssh-mldsa-87`
fixes the ML-DSA context string to empty. All of NIST's valid signatures in
this set were made with a non-empty context, so each of them must verify
through the plain FIPS 204 call and be refused as an `ssh-mldsa-87`
signature.
