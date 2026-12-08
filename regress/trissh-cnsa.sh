#!/bin/sh
# trissh CNSAMode end-to-end test: real sshd + ssh over loopback.
# Usage: regress/trissh-cnsa.sh [install-prefix] [port]   (default /opt/trissh 2223)
# Run from the top of the source tree (it uses regress/misc/cnsa-vectors).
#
# CNSAMode yes restricts a client or a server to the CNSA 2.0 profile for
# SSH (draft-becker-cnsa2-ssh-profile): mlkem1024-sha384, ssh-mldsa-87,
# aes256-gcm@openssh.com, no trust on first use, publickey or password only.

P=${1:-/opt/trissh}
PORT=${2:-2223}
E=$(mktemp -d)
pass=0; fail=0
ok()  { echo "ok   $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
cleanup() { [ -f $E/sshd.pid ] && kill $(cat $E/sshd.pid) 2>/dev/null; rm -rf $E; }
trap cleanup EXIT

K=$P/bin/ssh-keygen
$K -q -t mldsa-87 -N '' -C host -f $E/hostkey
$K -q -t mldsa-87 -N '' -C user -f $E/id
$K -q -t mldsa-87 -N '' -C stranger -f $E/stranger
$K -q -t tripod -N '' -f $E/host_tripod
$K -q -t ed25519 -N '' -f $E/host_ed25519
$K -q -t tripod -N '' -f $E/id_tripod
$K -q -t ed25519 -N '' -f $E/id_ed25519
cat $E/id.pub $E/id_tripod.pub $E/id_ed25519.pub > $E/authorized_keys
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 $E/hostkey.pub)" > $E/kh
: > $E/kh_empty

start_sshd() {	# $1 = config lines that go first, $2 = host keys (default: all three)
	[ -f $E/sshd.pid ] && kill $(cat $E/sshd.pid) 2>/dev/null && sleep 0.5
	rm -f $E/sshd.pid
	{
	echo "$1"
	echo "Port $PORT"
	echo "ListenAddress 127.0.0.1"
	for k in ${2:-hostkey host_tripod host_ed25519}; do echo "HostKey $E/$k"; done
	cat <<EOC
AuthorizedKeysFile $E/authorized_keys
PasswordAuthentication no
StrictModes no
PidFile $E/sshd.pid
PerSourcePenalties no
MaxStartups 100
LogLevel DEBUG1
SshdSessionPath $P/libexec/sshd-session
SshdAuthPath $P/libexec/sshd-auth
EOC
	} > $E/sshd_config
	$P/sbin/sshd -f $E/sshd_config -E $E/sshd.log 2>$E/sshd.err && sleep 1
}

# login: run ssh with the given options; succeed if it authenticated.
# The debug output goes to $E/c.log for the checks that follow.
login() {
	$P/bin/ssh -F none -v -p $PORT -o BatchMode=yes \
	    -o IdentitiesOnly=yes "$@" 127.0.0.1 true >/dev/null 2>$E/c.log
	grep -q '^Authenticated to 127.0.0.1' $E/c.log
}
C="-o CNSAMode=yes -o UserKnownHostsFile=$E/kh -i $E/id"
negotiated() {	# the algorithms the last login negotiated
	grep -q 'kex: algorithm: mlkem1024-sha384' $E/c.log &&
	grep -q 'kex: host key algorithm: ssh-mldsa-87[^-]*$' $E/c.log &&
	grep -q 'kex: server->client cipher: aes256-gcm@openssh.com MAC: <implicit>' $E/c.log &&
	grep -q 'kex: client->server cipher: aes256-gcm@openssh.com MAC: <implicit>' $E/c.log
}

echo "-- both sides in CNSAMode"
start_sshd "CNSAMode yes" || bad "sshd with CNSAMode starts"
login $C && ok "login" || bad "login"
negotiated && ok "ML-KEM-1024, ML-DSA-87 and AES-256-GCM were negotiated" \
    || bad "negotiated algorithms"
# what the server itself put in its KEXINIT: nothing but the profile's names
$P/bin/ssh -F none -vv -p $PORT -o BatchMode=yes -o IdentitiesOnly=yes $C \
    127.0.0.1 true >/dev/null 2>$E/vv.log
sed -n '/peer server KEXINIT proposal/,/compression ctos/p' $E/vv.log | tr -d '\r' > $E/prop
grep -qx 'debug2: KEX algorithms: mlkem1024-sha384,ext-info-s,kex-strict-s-v00@openssh.com' $E/prop &&
    grep -qx 'debug2: host key algorithms: ssh-mldsa-87' $E/prop &&
    [ "$(grep -c '^debug2: ciphers [a-z]*: aes256-gcm@openssh.com$' $E/prop)" = 2 ] &&
    [ "$(grep -c '^debug2: MACs [a-z]*: $' $E/prop)" = 2 ] \
    && ok "the server offers only the profile's algorithms, and an empty MAC list" \
    || bad "the server offers only the profile's algorithms"
grep -q 'Server accepts key: .* MLDSA-87 ' $E/c.log \
    && ok "user key is ssh-mldsa-87" || bad "user key type"

login -o CNSAMode=yes -o UserKnownHostsFile=$E/kh -i $E/stranger \
    && bad "a key that is not authorized is refused" \
    || ok "a key that is not authorized is refused"
login -o CNSAMode=yes -o UserKnownHostsFile=$E/kh -i $E/id_tripod \
    && bad "CNSA client does not use a tripod user key" \
    || ok "CNSA client does not use a tripod user key"
login -o CNSAMode=yes -o UserKnownHostsFile=$E/kh -i $E/id_ed25519 \
    && bad "CNSA client does not use an Ed25519 user key" \
    || ok "CNSA client does not use an Ed25519 user key"

echo "-- no trust on first use"
login -o CNSAMode=yes -o UserKnownHostsFile=$E/kh_empty -i $E/id \
    && bad "an unknown host key is refused" \
    || ok "an unknown host key is refused"
login -o CNSAMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=$E/kh_empty -i $E/id \
    && bad "refused even with StrictHostKeyChecking=no" \
    || ok "refused even with StrictHostKeyChecking=no"
login -o CNSAMode=yes -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile=$E/kh_empty -i $E/id \
    && bad "refused even with StrictHostKeyChecking=accept-new" \
    || ok "refused even with StrictHostKeyChecking=accept-new"
[ ! -s $E/kh_empty ] && ok "nothing was added to known_hosts" \
    || bad "nothing was added to known_hosts"

echo "-- the mode wins over other settings"
login $C -o KexAlgorithms=curve25519-sha256 -o Ciphers=aes128-ctr \
    -o MACs=hmac-sha1 -o HostKeyAlgorithms=ssh-ed25519 \
    -o PubkeyAcceptedAlgorithms=ssh-ed25519 && negotiated \
    && ok "client: weaker algorithm options are overridden" \
    || bad "client: weaker algorithm options are overridden"
start_sshd "CNSAMode yes
KexAlgorithms curve25519-sha256
Ciphers aes128-ctr
MACs hmac-sha1
HostKeyAlgorithms ssh-ed25519
PubkeyAcceptedAlgorithms ssh-ed25519
CASignatureAlgorithms ssh-ed25519
KbdInteractiveAuthentication yes
HostbasedAuthentication yes
PermitEmptyPasswords yes
Match all
    KbdInteractiveAuthentication yes
    HostbasedAuthentication yes
    PermitEmptyPasswords yes
    PubkeyAcceptedAlgorithms ssh-ed25519"
login $C && negotiated \
    && ok "server: weaker algorithm options are overridden" \
    || bad "server: weaker algorithm options are overridden"
$P/sbin/sshd -T -f $E/sshd_config -C user=x,host=127.0.0.1,addr=127.0.0.1 \
    > $E/T.out 2>/dev/null
want='cnsamode yes
ciphers aes256-gcm@openssh.com
macs
kexalgorithms mlkem1024-sha384
hostkeyalgorithms ssh-mldsa-87
pubkeyacceptedalgorithms ssh-mldsa-87
casignaturealgorithms ssh-mldsa-87
kbdinteractiveauthentication no
hostbasedauthentication no
permitemptypasswords no'
t=0
echo "$want" | while read -r k v; do
	got=$(awk -v k="$k" 'tolower($1)==k {print tolower($1), $2}' $E/T.out | sed 's/ *$//')
	[ "$got" = "$(echo "$k $v" | sed 's/ *$//')" ] || echo "MISMATCH $k: '$got'"
done > $E/T.diff
[ -s $E/T.out ] && [ ! -s $E/T.diff ] \
    && ok "sshd -T shows the profile's settings, also inside a Match block" \
    || { bad "sshd -T shows the profile's settings"; cat $E/T.diff; }
$P/bin/ssh -F none -o CNSAMode=yes -o Ciphers=aes128-ctr -G 127.0.0.1 > $E/G.out 2>/dev/null
grep -qx 'ciphers aes256-gcm@openssh.com' $E/G.out &&
    grep -qx 'kexalgorithms mlkem1024-sha384' $E/G.out &&
    grep -qx 'hostkeyalgorithms ssh-mldsa-87' $E/G.out &&
    grep -qx 'pubkeyacceptedalgorithms ssh-mldsa-87' $E/G.out &&
    grep -qx 'stricthostkeychecking true' $E/G.out &&
    grep -qx 'preferredauthentications publickey,password' $E/G.out &&
    grep -qx 'kbdinteractiveauthentication no' $E/G.out &&
    grep -qx 'hostbasedauthentication no' $E/G.out \
    && ok "ssh -G shows the profile's settings" \
    || bad "ssh -G shows the profile's settings"

echo "-- CNSA server, other clients"
start_sshd "CNSAMode yes"
D="-o UserKnownHostsFile=$E/kh -i $E/id"
login $D && negotiated \
    && ok "a default trissh client connects, with the profile's algorithms only" \
    || bad "a default trissh client connects with the profile's algorithms"
for o in "KexAlgorithms=mceliece348864-mlkem768-x25519-sha512@paracoding.ai" \
    "KexAlgorithms=mlkem768x25519-sha256" "KexAlgorithms=curve25519-sha256" \
    "HostKeyAlgorithms=ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai" \
    "HostKeyAlgorithms=ssh-ed25519" "Ciphers=chacha20-poly1305@openssh.com" \
    "Ciphers=aes128-gcm@openssh.com" "Ciphers=aes256-ctr"; do
	login $D -o "$o" && bad "client limited to $o is refused" \
	    || ok "client limited to $o is refused"
done
login -o UserKnownHostsFile=$E/kh -i $E/id_tripod \
    && bad "server refuses a tripod user key" \
    || ok "server refuses a tripod user key"
login -o UserKnownHostsFile=$E/kh -i $E/id_ed25519 \
    && bad "server refuses an Ed25519 user key" \
    || ok "server refuses an Ed25519 user key"
if [ -n "$STOCK_SSH" ]; then
	$STOCK_SSH -F none -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=no \
	    -o UserKnownHostsFile=/dev/null -i $E/id_ed25519 127.0.0.1 true \
	    2>/dev/null && bad "a stock OpenSSH client is refused" \
	    || ok "a stock OpenSSH client is refused"
fi

echo "-- CNSA client, other servers"
start_sshd ""
login $C && negotiated \
    && ok "connects to a default trissh server, with the profile's algorithms only" \
    || bad "connects to a default trissh server with the profile's algorithms"
start_sshd "" "host_tripod host_ed25519"
login $C && bad "refuses a server with no ssh-mldsa-87 host key" \
    || ok "refuses a server with no ssh-mldsa-87 host key"
start_sshd "KexAlgorithms mceliece348864-mlkem768-x25519-sha512@paracoding.ai,mlkem768x25519-sha256"
login $C && bad "refuses a server without mlkem1024-sha384" \
    || ok "refuses a server without mlkem1024-sha384"
start_sshd "Ciphers chacha20-poly1305@openssh.com,aes256-ctr"
login $C && bad "refuses a server without aes256-gcm" \
    || ok "refuses a server without aes256-gcm"

echo "-- server start-up"
start_sshd "CNSAMode yes" "host_tripod host_ed25519"
[ ! -f $E/sshd.pid ] && grep -q 'CNSAMode needs an ssh-mldsa-87 host key' $E/sshd.log $E/sshd.err \
    && ok "sshd refuses to start in CNSAMode without an ssh-mldsa-87 host key" \
    || bad "sshd refuses to start in CNSAMode without an ssh-mldsa-87 host key"

echo "-- rekeying keeps the same algorithms"
start_sshd "CNSAMode yes"
dd if=/dev/urandom of=$E/blob bs=1024 count=4096 2>/dev/null
$P/bin/ssh -F none -v -p $PORT -o BatchMode=yes -o IdentitiesOnly=yes $C \
    -o RekeyLimit=1M -N -L $((PORT+1)):127.0.0.1:$((PORT+2)) 127.0.0.1 2>$E/c.log &
tun=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
	grep -q '^Authenticated to 127.0.0.1' $E/c.log && break; sleep 1
done
if grep -q '^Authenticated to 127.0.0.1' $E/c.log; then
	# push 4 MB through the tunnel to a local sink; several rekeys follow.
	# The sender waits for the sink to listen, and the tunnel stays up
	# until the sink has read everything.
	python3 - $((PORT+2)) > $E/sink.out 2>&1 <<'EOPY' &
import socket, sys
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("127.0.0.1", int(sys.argv[1]))); l.listen(1); l.settimeout(60)
c, _ = l.accept(); c.settimeout(60); n = 0
while True:
    d = c.recv(65536)
    if not d:
        break
    n += len(d)
print(n)
EOPY
	sink=$!
	python3 - $((PORT+1)) $E/blob <<'EOPY'
import socket, sys, time
for i in range(60):
    try:
        s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=20)
        s.sendall(open(sys.argv[2], "rb").read()); s.close()
        break
    except OSError:
        time.sleep(0.5)
EOPY
	wait $sink
	got=$(cat $E/sink.out)
	sleep 1
	kill $tun 2>/dev/null; wait $tun 2>/dev/null
	n=$(grep -c 'kex: algorithm: ' $E/c.log)
	m=$(grep -c 'kex: algorithm: mlkem1024-sha384' $E/c.log)
	c=$(grep -c 'kex: server->client cipher: aes256-gcm@openssh.com' $E/c.log)
	[ "$got" = 4194304 ] && [ "$n" -ge 3 ] && [ "$n" -eq "$m" ] && [ "$n" -eq "$c" ] \
	    && ok "$n key exchanges on one connection, all mlkem1024-sha384 and AES-256-GCM" \
	    || bad "rekeying ($got bytes arrived, $n exchanges, $m mlkem1024, $c aes256-gcm)"
else
	kill $tun 2>/dev/null
	bad "rekeying (tunnel did not come up)"
fi

echo "-- hostile client against the CNSA server"
python3 regress/trissh-cnsa-malformed.py server 127.0.0.1 $PORT \
    regress/misc/cnsa-vectors/acvp-mlkem1024-mldsa87.json > $E/hostile.out 2>&1; t=$?
tail -1 $E/hostile.out
[ $t -eq 0 ] && ok "hostile client cases" || { grep -E '^FAIL' $E/hostile.out; bad "hostile client cases"; }
login $C && ok "the server still accepts a good login afterwards" \
    || bad "the server still accepts a good login afterwards"
if grep -qiE 'segfault|signal 11|signal 6|stack smashing|core dumped' $E/sshd.log; then
	bad "server crashed during the hostile-client test"
fi
kill $(cat $E/sshd.pid) 2>/dev/null; rm -f $E/sshd.pid; sleep 0.5

echo "-- hostile server against the CNSA client"
python3 regress/trissh-cnsa-malformed.py client $P/bin/ssh $PORT $E/kh \
    $E/hostkey.pub > $E/hostile2.out 2>&1; t=$?
tail -1 $E/hostile2.out
[ $t -eq 0 ] && ok "hostile server cases" || { grep -E '^FAIL' $E/hostile2.out; bad "hostile server cases"; }

echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
