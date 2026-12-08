#!/bin/sh
# trissh end-to-end test: real sshd + ssh over loopback with tripod keys.
# Usage: regress/trissh-e2e.sh [install-prefix] [port]   (default /opt/trissh 2222)
# Optional: STOCK_SSH=/usr/bin/ssh to also check a stock OpenSSH client.

P=${1:-/opt/trissh}
PORT=${2:-2222}
A=ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai
E=$(mktemp -d)
pass=0; fail=0
ok()  { echo "ok   $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
cleanup() { [ -f $E/sshd.pid ] && kill $(cat $E/sshd.pid) 2>/dev/null; rm -rf $E; }
trap cleanup EXIT

K=$P/bin/ssh-keygen
mkdir -p $E/home
$K -q -t tripod -N '' -C host -f $E/hostkey
$K -q -t tripod -N '' -C user -f $E/id
$K -q -t tripod -N '' -C stranger -f $E/stranger
$K -q -t tripod -N '' -C fakehost -f $E/fakehost
$K -q -t tripod -N '' -C ca -f $E/ca
$K -q -t ed25519 -N '' -f $E/host_ed25519
$K -q -t ed25519 -N '' -f $E/id_ed25519
$K -q -s $E/ca -I usercert -n "$(id -un)" -V +1h $E/id.pub
$K -q -s $E/ca -h -I hostcert -n 127.0.0.1 -V +1h $E/hostkey.pub
cat $E/id.pub $E/id_ed25519.pub > $E/authorized_keys

start_sshd() {	# $1 = extra config
	[ -f $E/sshd.pid ] && kill $(cat $E/sshd.pid) 2>/dev/null && sleep 0.5
	# sshd keeps the first value it sees, so per-test overrides go first
	cat > $E/sshd_config <<EOF
$1
Port $PORT
ListenAddress 127.0.0.1
HostKey $E/hostkey
HostKey $E/host_ed25519
AuthorizedKeysFile $E/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
PidFile $E/sshd.pid
SshdSessionPath $P/libexec/sshd-session
SshdAuthPath $P/libexec/sshd-auth
EOF
	$P/sbin/sshd -f $E/sshd_config -E $E/sshd.log && sleep 1
}
S="$P/bin/ssh -F none -p $PORT -o BatchMode=yes -o StrictHostKeyChecking=yes"
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 $E/hostkey.pub)" > $E/kh
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 $E/fakehost.pub)" > $E/kh_fake
echo "@cert-authority 127.0.0.1 $(cut -d' ' -f1,2 $E/ca.pub)" > $E/kh_ca

start_sshd "HostKeyAlgorithms $A
PubkeyAcceptedAlgorithms $A"

out=$($S -v -o IdentitiesOnly=yes -i $E/id -o UserKnownHostsFile=$E/kh 127.0.0.1 echo hi 2>$E/c.log)
[ "$out" = hi ] && grep -q "Server host key: $A" $E/c.log && ok "login: tripod host key + tripod user key" || bad "tripod login"
# defaults since 1.1: the CNSA 2.0 key exchange and cipher first, three-family as the fallback
grep -q 'kex: algorithm: mlkem1024-sha384' $E/c.log &&
    grep -q 'kex: server->client cipher: aes256-gcm@openssh.com' $E/c.log \
	&& ok "default key exchange is mlkem1024-sha384 with aes256-gcm" || bad "default kex/cipher"
TF="-o KexAlgorithms=mceliece348864-mlkem768-x25519-sha512@paracoding.ai"
out=$($S -v $TF -o IdentitiesOnly=yes -i $E/id -o UserKnownHostsFile=$E/kh 127.0.0.1 echo hi 2>$E/c.log)
[ "$out" = hi ] && grep -q 'kex: algorithm: mceliece348864-mlkem768-x25519-sha512@paracoding.ai' $E/c.log \
	&& ok "three-family McEliece/ML-KEM/X25519 exchange when asked for" || bad "kex not three-family"
# a peer without mlkem1024-sha384 (trissh 1.0) gets the three-family exchange: the fallback
out=$($S -v -o KexAlgorithms=-mlkem1024-sha384 -o IdentitiesOnly=yes -i $E/id -o UserKnownHostsFile=$E/kh 127.0.0.1 echo hi 2>$E/c.log)
[ "$out" = hi ] && grep -q 'kex: algorithm: mceliece348864-mlkem768-x25519-sha512@paracoding.ai' $E/c.log \
	&& ok "without mlkem1024-sha384 the fallback is the three-family exchange" || bad "fallback not three-family"

# rekey mid-session: every rekey repeats the three-family exchange
out=$($S -v $TF -o IdentitiesOnly=yes -i $E/id -o UserKnownHostsFile=$E/kh -o RekeyLimit=16K 127.0.0.1 \
	'head -c 200000 /dev/zero | od -An -v -tx1 | tr -d " \n" | wc -c' 2>$E/rk.log)
n=$(grep -c 'rekey in after\|rekey out after' $E/rk.log)
[ "$out" = 400000 ] && [ "$n" -ge 4 ] && ok "data intact across $n rekeys" || bad "rekey (out=$out rekeys=$n)"

# a trissh client told to use upstream's exchange still works
out=$($S -v -o IdentitiesOnly=yes -i $E/id -o UserKnownHostsFile=$E/kh -o KexAlgorithms=mlkem768x25519-sha256 127.0.0.1 echo two 2>$E/c1.log)
[ "$out" = two ] && grep -q 'kex: algorithm: mlkem768x25519-sha256' $E/c1.log && ok "upstream ML-KEM/X25519 exchange still selectable" || bad "fallback kex"

eval $($P/bin/ssh-agent -s) >/dev/null; $P/bin/ssh-add -q $E/id
out=$(HOME=$E/home $S -o UserKnownHostsFile=$E/kh 127.0.0.1 echo agent 2>/dev/null)
$P/bin/ssh-agent -k >/dev/null
[ "$out" = agent ] && ok "login through ssh-agent" || bad "agent login"

$S -o IdentitiesOnly=yes -i $E/stranger -o UserKnownHostsFile=$E/kh 127.0.0.1 true 2>/dev/null \
	&& bad "unauthorized key accepted" || ok "unauthorized tripod key refused"
$S -o IdentitiesOnly=yes -i $E/id -o UserKnownHostsFile=$E/kh_fake 127.0.0.1 true 2>/dev/null \
	&& bad "wrong host key accepted" || ok "wrong host key refused (MITM)"

$P/bin/ssh-keyscan -p $PORT -t tripod 127.0.0.1 2>/dev/null | grep -q "$A" \
	&& ok "ssh-keyscan returns the tripod host key" || bad "keyscan"

start_sshd "HostCertificate $E/hostkey-cert.pub
TrustedUserCAKeys $E/ca.pub
AuthorizedKeysFile /dev/null"
out=$($S -v -o IdentitiesOnly=yes -i $E/id -o CertificateFile=$E/id-cert.pub -o UserKnownHostsFile=$E/kh_ca 127.0.0.1 echo cert 2>$E/c2.log)
[ "$out" = cert ] && grep -q 'matches the TRIPOD-CERT host certificate' $E/c2.log \
	&& ok "tripod CA: host cert + user cert, default algorithm lists" || bad "certificates"
$S -o IdentitiesOnly=yes -i $E/id -o CertificateFile=none -o UserKnownHostsFile=$E/kh_ca 127.0.0.1 true 2>/dev/null \
	&& bad "bare key accepted without cert" || ok "bare key refused when only the CA is trusted"

if [ -n "$STOCK_SSH" ] && [ -x "$STOCK_SSH" ]; then
	start_sshd ""
	echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 $E/host_ed25519.pub)" > $E/kh_ed
	out=$($STOCK_SSH -F none -p $PORT -o BatchMode=yes -o IdentitiesOnly=yes -i $E/id_ed25519 \
	    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$E/kh_ed 127.0.0.1 echo stock 2>/dev/null)
	[ "$out" = stock ] && ok "stock client ($($STOCK_SSH -V 2>&1 | cut -d, -f1)) still works" || bad "stock interop"
fi

echo; echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
