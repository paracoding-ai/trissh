#!/usr/bin/env python3
"""Check the CNSAMode primitives against NIST's ACVP sample vectors.

Usage: check.py <cnsa-vectors binary> <acvp-mlkem1024-mldsa87.json>

ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation and
the two key checks. ML-DSA-87 (FIPS 204): signature verification. The
last block checks the ssh-mldsa-87 framing, which fixes the context
string to empty: NIST's valid signatures all carry a context, so every
one of them must be refused there.
"""
import json
import subprocess
import sys

helper, path = sys.argv[1], sys.argv[2]
with open(path) as f:
    v = json.load(f)

proc = subprocess.Popen([helper], stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, universal_newlines=True)


def ask(*fields):
    proc.stdin.write(" ".join(x.lower() if x else "-" for x in fields) + "\n")
    proc.stdin.flush()
    return proc.stdout.readline().split()


bad = 0
total = 0


def check(group, tc, ok):
    global bad, total
    total += 1
    if not ok:
        bad += 1
        print("FAIL %s tcId %s" % (group, tc))


for t in v["mlkem1024_keygen"]:
    r = ask("kg", t["d"] + t["z"])
    check("keygen", t["tcId"],
          r == [t["ek"].lower(), t["dk"].lower()])

for t in v["mlkem1024_encap"]:
    r = ask("enc", t["ek"], t["m"])
    check("encap", t["tcId"], r == [t["c"].lower(), t["k"].lower()])

for t in v["mlkem1024_decap"]:
    r = ask("dec", t["dk"], t["c"])
    check("decap", t["tcId"], r == [t["k"].lower()])

zero_m = "00" * 32
for t in v["mlkem1024_ekcheck"]:
    r = ask("enc", t["ek"], zero_m)
    check("ekcheck", t["tcId"], (r != ["FAIL"]) == t["testPassed"])

zero_c = "00" * 1568
for t in v["mlkem1024_dkcheck"]:
    r = ask("dec", t["dk"], zero_c)
    check("dkcheck", t["tcId"], (r != ["FAIL"]) == t["testPassed"])

valid = 0
for t in v["mldsa87_sigver"]:
    r = ask("sv", t["pk"], t["message"], t["context"], t["signature"])
    check("sigver", t["tcId"], (r == ["OK"]) == t["testPassed"])
    valid += 1 if t["testPassed"] else 0
    # the SSH framing uses an empty context: accept only if NIST's
    # signature is valid AND was made with an empty context
    want = t["testPassed"] and t["context"] == ""
    r = ask("sshv", t["pk"], t["message"], t["signature"])
    check("ssh framing", t["tcId"], (r == ["OK"]) == want)

proc.stdin.close()
proc.wait()
print("%d NIST ACVP checks, %d failed (%d keygen, %d encap, %d decap, "
      "%d+%d key checks, %d sigver of which %d valid)" % (
          total, bad, len(v["mlkem1024_keygen"]), len(v["mlkem1024_encap"]),
          len(v["mlkem1024_decap"]), len(v["mlkem1024_ekcheck"]),
          len(v["mlkem1024_dkcheck"]), len(v["mldsa87_sigver"]), valid))
sys.exit(1 if bad or total == 0 else 0)
