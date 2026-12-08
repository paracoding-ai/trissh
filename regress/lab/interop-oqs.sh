#!/bin/bash
# trissh CNSAMode against the Open Quantum Safe OpenSSH fork (OQS-v10), both on this host.
# Usage: interop.sh <trissh prefix> <oqs prefix> [workdir]
# Every login uses mlkem1024-sha384, ssh-mldsa-87 host and user keys and aes256-gcm@openssh.com.
# The fork is built on the test host from https://github.com/open-quantum-safe/openssh with its own
# oqs-scripts (clone_liboqs.sh, build_liboqs.sh, build_openssh.sh).
T=${1:-/opt/trissh}; O=${2:-$HOME/oqs-openssh/oqs-test/tmp}; W=${3:-$HOME/interop}
PT=2301; PO=2302
pass=0; fail=0
ok()  { echo "ok   $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 2
cleanup() { for p in tr.pid oqs.pid; do [ -f $W/$p ] && kill "$(cat $W/$p)" 2>/dev/null; done; }
trap cleanup EXIT

echo "trissh: $($T/bin/ssh -V 2>&1)"
echo "oqs:    $($O/bin/ssh -V 2>&1)"

$T/bin/ssh-keygen -q -t mldsa-87 -N '' -C trissh-host -f tr_host
$T/bin/ssh-keygen -q -t mldsa-87 -N '' -C trissh-user -f tr_user
$O/bin/ssh-keygen -q -t ssh-mldsa-87 -N '' -C oqs-host -f oqs_host || $O/bin/ssh-keygen -q -t mldsa-87 -N '' -C oqs-host -f oqs_host
$O/bin/ssh-keygen -q -t ssh-mldsa-87 -N '' -C oqs-user -f oqs_user || $O/bin/ssh-keygen -q -t mldsa-87 -N '' -C oqs-user -f oqs_user
[ -s oqs_host.pub ] && [ -s oqs_user.pub ] && ok "OQS generated ssh-mldsa-87 keys" || bad "OQS key generation"
head -c 40 oqs_host.pub; echo; head -c 40 tr_host.pub; echo

# each tool reads the other's public keys and prints the same fingerprint
for k in tr_host tr_user oqs_host oqs_user; do
	a=$($T/bin/ssh-keygen -l -f $k.pub 2>&1 | awk '{print $2}')
	b=$($O/bin/ssh-keygen -l -f $k.pub 2>&1 | awk '{print $2}')
	[ -n "$a" ] && [ "$a" = "$b" ] && ok "both tools give the same fingerprint for $k.pub" \
	    || bad "fingerprint of $k.pub: trissh '$a' oqs '$b'"
done

cat tr_user.pub oqs_user.pub > authorized_keys; chmod 600 authorized_keys
{ echo "[127.0.0.1]:$PT $(cut -d' ' -f1,2 tr_host.pub)"; echo "[127.0.0.1]:$PO $(cut -d' ' -f1,2 oqs_host.pub)"; } > kh
head -c 64M /dev/urandom > blob; sum=$(sha256sum blob | cut -d' ' -f1)

# trissh sshd in CNSAMode
cat > tr.cfg <<EOF
CNSAMode yes
Port $PT
ListenAddress 127.0.0.1
HostKey $W/tr_host
AuthorizedKeysFile $W/authorized_keys
PasswordAuthentication no
StrictModes no
PidFile $W/tr.pid
LogLevel DEBUG1
SshdSessionPath $T/libexec/sshd-session
SshdAuthPath $T/libexec/sshd-auth
EOF
$T/sbin/sshd -f tr.cfg -E $W/tr.log || bad "trissh sshd start"

# OQS sshd limited to the same algorithms
cat > oqs.cfg <<EOF
Port $PO
ListenAddress 127.0.0.1
HostKey $W/oqs_host
AuthorizedKeysFile $W/authorized_keys
PasswordAuthentication no
StrictModes no
PidFile $W/oqs.pid
LogLevel DEBUG1
KexAlgorithms mlkem1024-sha384
HostKeyAlgorithms ssh-mldsa-87
PubkeyAcceptedAlgorithms ssh-mldsa-87
Ciphers aes256-gcm@openssh.com
EOF
$O/sbin/sshd -f $W/oqs.cfg -E $W/oqs.log || bad "OQS sshd start"
sleep 2

OQSC="$O/bin/ssh -F none -v -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile=$W/kh -o StrictHostKeyChecking=yes -o KexAlgorithms=mlkem1024-sha384 -o HostKeyAlgorithms=ssh-mldsa-87 -o PubkeyAcceptedAlgorithms=ssh-mldsa-87 -o Ciphers=aes256-gcm@openssh.com"
TRC="$T/bin/ssh -F none -v -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile=$W/kh -o CNSAMode=yes"

neg() {	# the debug log of the last login shows the three algorithms
	grep -q 'kex: algorithm: mlkem1024-sha384' $1 &&
	grep -q 'kex: host key algorithm: ssh-mldsa-87' $1 &&
	grep -q 'cipher: aes256-gcm@openssh.com' $1
}

echo "-- OQS client -> trissh sshd (CNSAMode)"
out=$($OQSC -p $PT -i $W/oqs_user 127.0.0.1 'echo interop-ok' 2>c.log)
[ "$out" = "interop-ok" ] && neg c.log \
    && ok "login: OQS client verified trissh's host signature, trissh verified OQS's user signature" \
    || { bad "OQS client -> trissh sshd"; tail -4 c.log; }
out=$($OQSC -p $PT -i $W/oqs_user -o RekeyLimit=4M 127.0.0.1 'sha256sum | cut -d" " -f1' < blob 2>c.log)
n=$(grep -c 'kex: algorithm: mlkem1024-sha384' c.log)
[ "$out" = "$sum" ] && [ "$n" -ge 3 ] && ok "64 MiB through $n key exchanges, intact" \
    || bad "transfer OQS client -> trissh sshd (exchanges=$n)"
out=$($OQSC -p $PT -i $W/oqs_user -o RekeyLimit=4M 127.0.0.1 "cat $W/blob" 2>c.log | sha256sum | cut -d' ' -f1)
n=$(grep -c 'kex: algorithm: mlkem1024-sha384' c.log)
[ "$out" = "$sum" ] && [ "$n" -ge 3 ] && ok "64 MiB back through $n key exchanges, intact" \
    || bad "transfer trissh sshd -> OQS client (exchanges=$n)"

echo "-- trissh client (CNSAMode) -> OQS sshd"
out=$($TRC -p $PO -i $W/tr_user 127.0.0.1 'echo interop-ok' 2>c.log)
[ "$out" = "interop-ok" ] && neg c.log \
    && ok "login: trissh client verified OQS's host signature, OQS verified trissh's user signature" \
    || { bad "trissh client -> OQS sshd"; tail -4 c.log; }
out=$($TRC -p $PO -i $W/tr_user -o RekeyLimit=4M 127.0.0.1 'sha256sum | cut -d" " -f1' < blob 2>c.log)
n=$(grep -c 'kex: algorithm: mlkem1024-sha384' c.log)
[ "$out" = "$sum" ] && [ "$n" -ge 3 ] && ok "64 MiB through $n key exchanges, intact" \
    || bad "transfer trissh client -> OQS sshd (exchanges=$n)"
out=$($TRC -p $PO -i $W/tr_user -o RekeyLimit=4M 127.0.0.1 "cat $W/blob" 2>c.log | sha256sum | cut -d' ' -f1)
n=$(grep -c 'kex: algorithm: mlkem1024-sha384' c.log)
[ "$out" = "$sum" ] && [ "$n" -ge 3 ] && ok "64 MiB back through $n key exchanges, intact" \
    || bad "transfer OQS sshd -> trissh client (exchanges=$n)"

echo "-- 20 logins each way"
c=0; for i in $(seq 1 20); do [ "$($OQSC -p $PT -i $W/oqs_user 127.0.0.1 'echo x' 2>/dev/null)" = x ] && c=$((c+1)); done
[ $c -eq 20 ] && ok "20 of 20 OQS client -> trissh sshd" || bad "$c of 20 OQS client -> trissh sshd"
c=0; for i in $(seq 1 20); do [ "$($TRC -p $PO -i $W/tr_user 127.0.0.1 'echo x' 2>/dev/null)" = x ] && c=$((c+1)); done
[ $c -eq 20 ] && ok "20 of 20 trissh client -> OQS sshd" || bad "$c of 20 trissh client -> OQS sshd"

# Private key FILES are each tool's own format (trissh keeps the 32-byte seed, OQS the expanded
# key), so they are not interchangeable. That is outside the protocol; this only records it.
$T/bin/ssh-keygen -y -f oqs_user >/dev/null 2>&1 && a="reads" || a="does not read"
$O/bin/ssh-keygen -y -f tr_user >/dev/null 2>&1 && b="reads" || b="does not read"
echo "note: trissh $a OQS's private key file; OQS $b trissh's"

echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
