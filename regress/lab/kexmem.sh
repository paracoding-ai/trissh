#!/usr/bin/env bash
# kexmem.sh <prefix> <port> <outdir> [parallel] [sequential]
# Starts a throwaway sshd from <prefix> on 127.0.0.1:<port> (tripod host key, the three-family kex
# only, MaxStartups high so nothing is dropped), then measures with that build's own client:
#   - mean handshake time over <sequential> connections (key exchange + host key signature; the
#     login itself is refused, so this times exactly the part the wire format changes)
#   - peak summed PSS of the sshd processes while <parallel> handshakes run at once
# Used to compare builds on the same machine.
set -uo pipefail
P=$1; PORT=$2; W=$3; N=${4:-60}; S=${5:-30}
KEX=mceliece348864-mlkem768-x25519-sha512@paracoding.ai
mkdir -p "$W"; rm -f "$W"/*
"$P/bin/ssh-keygen" -q -t tripod -N '' -f "$W/hk"
"$P/bin/ssh-keygen" -q -t tripod -N '' -f "$W/id"
cat > "$W/cfg" <<EOC
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/hk
KexAlgorithms $KEX
AuthorizedKeysFile /dev/null
PasswordAuthentication no
KbdInteractiveAuthentication no
MaxStartups 500
PerSourcePenalties no
PidFile $W/pid
SshdSessionPath $P/libexec/sshd-session
SshdAuthPath $P/libexec/sshd-auth
EOC
"$P/sbin/sshd" -f "$W/cfg" -E "$W/sshd.log" || { echo "sshd failed to start"; exit 1; }
sleep 1
C="$P/bin/ssh -F none -p $PORT -i $W/id -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o KexAlgorithms=$KEX"
a=$(date +%s%N); ok=0
for i in $(seq 1 "$S"); do $C 127.0.0.1 true 2>"$W/seq.err" ; grep -q "Permission denied" "$W/seq.err" && ok=$((ok+1)); done
b=$(date +%s%N)
# the listener and every process below it (sshd-session, sshd-auth), so a production sshd on the
# same machine is never counted
tree() { local p=$1 c; echo "$p"; for c in $(pgrep -P "$p" 2>/dev/null); do tree "$c"; done; }
pss() { local t=0 p v; for p in $(tree "$(cat "$W/pid")"); do
  v=$(awk '/^Pss:/{s+=$2} END{print s+0}' /proc/$p/smaps_rollup 2>/dev/null || echo 0); t=$((t+v)); done; echo $t; }
peak=0
for i in $(seq 1 "$N"); do ( $C 127.0.0.1 true >/dev/null 2>&1 ) & done
for i in $(seq 1 60); do v=$(pss); [ "$v" -gt "$peak" ] && peak=$v; sleep 0.25; done
wait
kill "$(cat "$W/pid")" 2>/dev/null
kexes=$(grep -c "expecting SSH2_MSG_KEX_ECDH_INIT\|kex: algorithm: $KEX" "$W/sshd.log" || true)
echo "prefix=$P revision=$(cat $P/REVISION 2>/dev/null || echo ?) handshakes_ok=$ok/$S mean_handshake_ms=$(( (b - a) / S / 1000000 )) parallel=$N peak_sshd_pss_kib=$peak"
