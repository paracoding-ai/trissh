#!/bin/sh
# trissh 1.1 against trissh 1.0 over loopback, both directions.
# Usage: regress/trissh-compat.sh <1.1-prefix> <1.0-prefix> [port]
# 1.0 does not know the CNSA 2.0 algorithms, so the pair has to fall back to
# the three-family exchange and tripod keys. Also checks that two 1.1 ends
# pick ssh-mldsa-87 when the server has both kinds of host key.

N=${1:?1.1 prefix}; O=${2:?1.0 prefix}; PORT=${3:-2224}
TF=mceliece348864-mlkem768-x25519-sha512@paracoding.ai
TP=ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai
E=$(mktemp -d)
pass=0; fail=0
ok()  { echo "ok   $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
cleanup() { [ -f $E/sshd.pid ] && kill $(cat $E/sshd.pid) 2>/dev/null; rm -rf $E; }
trap cleanup EXIT

$O/bin/ssh-keygen -q -t tripod -N '' -f $E/hostkey
$O/bin/ssh-keygen -q -t tripod -N '' -f $E/id
$N/bin/ssh-keygen -q -t mldsa-87 -N '' -f $E/hostkey_mldsa
cp $E/id.pub $E/authorized_keys

start_sshd() {	# $1 = prefix, $2 = extra config
	[ -f $E/sshd.pid ] && kill $(cat $E/sshd.pid) 2>/dev/null && sleep 0.5
	cat > $E/sshd_config <<EOT
$2
Port $PORT
ListenAddress 127.0.0.1
HostKey $E/hostkey
AuthorizedKeysFile $E/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
PidFile $E/sshd.pid
SshdSessionPath $1/libexec/sshd-session
SshdAuthPath $1/libexec/sshd-auth
EOT
	$1/sbin/sshd -f $E/sshd_config -E $E/sshd.log && sleep 1
}
login() {	# $1 = prefix, $2 = log; default algorithm lists on the client
	$1/bin/ssh -F none -v -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=no \
	    -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i $E/id 127.0.0.1 echo hi 2>$2
}
check() {	# $1 = log, $2 = kex, $3 = host key, $4 = label
	grep -q "kex: algorithm: $2" $1 && grep -q "Server host key: $3 " $1 &&
	    ok "$4" || { bad "$4"; grep 'kex: algorithm\|Server host key' $1; }
}

start_sshd $N ""
[ "$(login $O $E/a.log)" = hi ] && check $E/a.log $TF $TP "1.0 client to 1.1 server: three-family exchange, tripod host key" || bad "1.0 client to 1.1 server"
start_sshd $O ""
[ "$(login $N $E/b.log)" = hi ] && check $E/b.log $TF $TP "1.1 client to 1.0 server: three-family exchange, tripod host key" || bad "1.1 client to 1.0 server"
start_sshd $N ""
[ "$(login $N $E/c.log)" = hi ] && check $E/c.log mlkem1024-sha384 $TP "1.1 to 1.1, tripod host key only: mlkem1024-sha384, tripod host key" || bad "1.1 to 1.1 tripod only"
start_sshd $N "HostKey $E/hostkey_mldsa"
[ "$(login $N $E/d.log)" = hi ] && check $E/d.log mlkem1024-sha384 ssh-mldsa-87 "1.1 to 1.1, both host keys: mlkem1024-sha384, ssh-mldsa-87 host key" || bad "1.1 to 1.1 both host keys"
[ "$(login $O $E/e.log)" = hi ] && check $E/e.log $TF $TP "1.0 client to 1.1 server with both host keys: three-family, tripod" || bad "1.0 client to 1.1 server with both host keys"

echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
