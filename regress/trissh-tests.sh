#!/bin/sh
# trissh: run every trissh-specific test. Run from the top of a tree that has
# been configured, built and installed:
#   regress/trissh-tests.sh [install-prefix] [port]     (default /opt/trissh 2222)
# Optional: STOCK_SSH=/usr/bin/ssh to include the stock-client check.
# Upstream's own suites are separate: make unit, and make tests (the whole regression suite, which
# CI's test:upstream job runs on every build).

P=${1:-/opt/trissh}
PORT=${2:-2222}
W=$(mktemp -d)
rc=0
trap '[ -f $W/pid ] && kill $(cat $W/pid) 2>/dev/null; rm -rf $W' EXIT
INC="-I. -Iopenbsd-compat -D_GNU_SOURCE -DHAVE_CONFIG_H -DOPENSSL_API_COMPAT=0x10100000L"

# TRISSH_TEST_CFLAGS / TRISSH_TEST_LDFLAGS: a sanitizer build (regress/lab/asan.sh) passes its flags
# here so these two test programs link against the instrumented library and run instrumented.
echo "== tripod signature unit tests"
cc ${TRISSH_TEST_CFLAGS:--O1} $INC -o $W/test_tripod regress/unittests/tripod/test_tripod.c \
    ssh-pkcs11-client.o ssh-sk-client.o -L. -Lopenbsd-compat \
    -lssh -lopenbsd-compat -lssh -lopenbsd-compat -lcrypto -lz ${TRISSH_TEST_LDFLAGS:-} \
    && { $W/test_tripod > $W/test_tripod.out; t=$?; tail -1 $W/test_tripod.out; \
         [ $t -eq 0 ] || { grep -E '^(FAIL|not ok)' $W/test_tripod.out; false; }; } || rc=1

echo "== Classic McEliece pin test"
cc ${TRISSH_TEST_CFLAGS:--O2} $INC -DTRISSH_MCELIECE_TEST_RNG -o $W/test_mceliece \
    regress/unittests/tripod/test_mceliece.c mceliece.c mceliece-cbits.c slhdsa.c ${TRISSH_TEST_LDFLAGS:-} \
    && $W/test_mceliece || rc=1

echo "== Classic McEliece NIST known-answer test"
cc ${TRISSH_TEST_CFLAGS:--O2} $INC -DTRISSH_MCELIECE_TEST_RNG -o $W/test_mceliece_kat \
    regress/unittests/tripod/test_mceliece_kat.c mceliece.c mceliece-cbits.c slhdsa.c \
    -lcrypto ${TRISSH_TEST_LDFLAGS:-} \
    && $W/test_mceliece_kat || rc=1

echo "== Classic McEliece constant-time check (Valgrind, secrets marked)"
if command -v valgrind >/dev/null 2>&1 && [ -f /usr/include/valgrind/memcheck.h ]; then
    cc -O2 -g $INC -DTRISSH_MCELIECE_TEST_RNG -DTRISSH_MCELIECE_CT_TEST -o $W/test_mceliece_ct \
        regress/unittests/tripod/test_mceliece_ct.c mceliece.c mceliece-cbits.c slhdsa.c \
        && valgrind -q --error-exitcode=1 --track-origins=yes $W/test_mceliece_ct || rc=1
else
    echo "SKIP: needs valgrind and its headers"
fi

echo "== CNSAMode: ssh-mldsa-87 and mlkem1024-sha384 unit tests"
cc ${TRISSH_TEST_CFLAGS:--O1} $INC -o $W/test_cnsa regress/unittests/tripod/test_cnsa.c \
    ssh-pkcs11-client.o ssh-sk-client.o -L. -Lopenbsd-compat \
    -lssh -lopenbsd-compat -lssh -lopenbsd-compat -lcrypto -lz ${TRISSH_TEST_LDFLAGS:-} \
    && { $W/test_cnsa > $W/test_cnsa.out; t=$?; tail -1 $W/test_cnsa.out; \
         [ $t -eq 0 ] || { grep -E '^FAIL' $W/test_cnsa.out; false; }; } || rc=1

echo "== CNSAMode: ML-KEM-1024 and ML-DSA-87 against NIST's ACVP vectors"
cc ${TRISSH_TEST_CFLAGS:--O1} $INC -o $W/cnsa-vectors regress/misc/cnsa-vectors/cnsa-vectors.c \
    ssh-pkcs11-client.o ssh-sk-client.o -L. -Lopenbsd-compat \
    -lssh -lopenbsd-compat -lssh -lopenbsd-compat -lcrypto -lz ${TRISSH_TEST_LDFLAGS:-} \
    && python3 regress/misc/cnsa-vectors/check.py $W/cnsa-vectors \
        regress/misc/cnsa-vectors/acvp-mlkem1024-mldsa87.json || rc=1

echo "== end to end (real sshd and ssh)"
regress/trissh-e2e.sh "$P" "$PORT" || rc=1

echo "== CNSAMode end to end, with hostile peers on both sides"
sh regress/trissh-cnsa.sh "$P" "$((PORT + 10))" > $W/cnsa.out 2>&1; t=$?
tail -1 $W/cnsa.out
[ $t -eq 0 ] || { grep -E '^(FAIL|MISMATCH)' $W/cnsa.out; rc=1; }

echo "== hostile client against the three-family key exchange"
K=$P/bin/ssh-keygen
$K -q -t tripod -N '' -f $W/hk && $K -q -t ed25519 -N '' -f $W/hk_ed
cat > $W/cfg <<EOC
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/hk
HostKey $W/hk_ed
PasswordAuthentication no
StrictModes no
PidFile $W/pid
SshdSessionPath $P/libexec/sshd-session
SshdAuthPath $P/libexec/sshd-auth
PerSourcePenalties no
MaxStartups 100
LogLevel DEBUG1
EOC
$P/sbin/sshd -f $W/cfg -E $W/sshd.log && sleep 1
# Not through a pipe: the test's own exit status must decide, not tail's.
python3 regress/trissh-kex-malformed.py 127.0.0.1 "$PORT" $W/sshd.log > $W/hostile.out 2>&1; t=$?
tail -3 $W/hostile.out
[ $t -eq 0 ] || { grep -E '^FAIL' $W/hostile.out; rc=1; }
if grep -qiE 'segfault|signal 11|signal 6|stack smashing|core dumped' $W/sshd.log; then
	echo "FAIL server crashed during hostile-client test"; rc=1
fi

echo
[ $rc -eq 0 ] && echo "ALL TRISSH TESTS PASSED" || echo "SOME TRISSH TESTS FAILED"
exit $rc
