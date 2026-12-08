#!/usr/bin/env python3
"""Cut NIST's ACVP sample vectors down to the two algorithms CNSAMode uses.

Usage: trim.py <dir with the four NIST files> > acvp-mlkem1024-mldsa87.json

The inputs are the internalProjection.json files from
https://github.com/usnistgov/ACVP-Server (gen-val/json-files), saved as
ML-KEM-keyGen-FIPS203.json, ML-KEM-encapDecap-FIPS203.json and
ML-DSA-sigVer-FIPS204.json. Every ML-KEM-1024 test and every ML-DSA-87
"external, pure" signature verification test is kept; fields the checks
do not read are dropped.
"""
import json
import sys

src = sys.argv[1]


def load(name):
    with open("%s/%s.json" % (src, name)) as f:
        return json.load(f)


out = {"source": "usnistgov/ACVP-Server gen-val/json-files (internalProjection)",
       "mlkem1024_keygen": [], "mlkem1024_encap": [], "mlkem1024_decap": [],
       "mlkem1024_ekcheck": [], "mlkem1024_dkcheck": [], "mldsa87_sigver": []}

for g in load("ML-KEM-keyGen-FIPS203")["testGroups"]:
    if g["parameterSet"] != "ML-KEM-1024":
        continue
    for t in g["tests"]:
        out["mlkem1024_keygen"].append(
            {k: t[k] for k in ("tcId", "d", "z", "ek", "dk")})

for g in load("ML-KEM-encapDecap-FIPS203")["testGroups"]:
    if g["parameterSet"] != "ML-KEM-1024":
        continue
    fn = g["function"]
    for t in g["tests"]:
        if fn == "encapsulation":
            out["mlkem1024_encap"].append(
                {k: t[k] for k in ("tcId", "ek", "m", "c", "k")})
        elif fn == "decapsulation":
            out["mlkem1024_decap"].append(
                {k: t[k] for k in ("tcId", "dk", "c", "k")})
        elif fn == "encapsulationKeyCheck":
            out["mlkem1024_ekcheck"].append(
                {k: t[k] for k in ("tcId", "ek", "testPassed", "reason")})
        elif fn == "decapsulationKeyCheck":
            out["mlkem1024_dkcheck"].append(
                {k: t[k] for k in ("tcId", "dk", "testPassed", "reason")})

for g in load("ML-DSA-sigVer-FIPS204")["testGroups"]:
    if (g["parameterSet"] != "ML-DSA-87" or
            g.get("signatureInterface") != "external" or
            g.get("preHash") != "pure"):
        continue
    for t in g["tests"]:
        out["mldsa87_sigver"].append(
            {k: t[k] for k in ("tcId", "pk", "message", "context",
                               "signature", "testPassed", "reason")})

json.dump(out, sys.stdout, indent=0, sort_keys=True)
sys.stdout.write("\n")
