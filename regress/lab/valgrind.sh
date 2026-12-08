#!/usr/bin/env bash
# Valgrind memcheck on the INSTALLED trissh build (/opt/trissh, the exact tested artifact): a
# non-root sshd on a side port under valgrind (children traced, so sshd-session and sshd-auth are
# covered), and ssh clients under valgrind doing tripod logins, the three-family exchange, rekeys
# and a transfer; then the same again in CNSAMode (ssh-mldsa-87, mlkem1024-sha384). Output: $W/summary.txt and one log per process in $W/vg/.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Build for this the way upstream's valgrind CI does (.github/configs): --without-sandbox
# --without-hardening -D_FORTIFY_SOURCE=0, unstripped (make install-nokeys STRIP_OPT=); under the
# rlimit/seccomp sandbox valgrind cannot run the preauth child.
# P: an unpacked CI artifact can be tested before it is installed (P=<dir>/opt/trissh). Run it as a
# user with a login shell: the clients log in as the running user.
P="${P:-/opt/trissh}"; W="${W:-${LAB:-$HOME/trissh-lab}/valgrind}"; PORT="${PORT:-22991}"
rm -rf "$W"; mkdir -p "$W/vg" "$W/home"
exec > "$W/run.log" 2>&1
# The log name is fixed per invocation, not taken from the environment: sshd clears the environment
# before it execs sshd-session, so a %q{VAR} log name made valgrind refuse every child (2026-12-06).
vg() { local tag=$1; shift; valgrind --tool=memcheck --leak-check=full --show-leak-kinds=definite \
  --errors-for-leak-kinds=definite --track-origins=yes --trace-children=yes --log-file="$W/vg/$tag-%p.log" "$@"; }
$P/bin/ssh-keygen -q -t tripod -N '' -f "$W/hk"; $P/bin/ssh-keygen -q -t ed25519 -N '' -f "$W/hk_ed"
$P/bin/ssh-keygen -q -t tripod -N '' -f "$W/id"
cat "$W/id.pub" > "$W/ak"
cat > "$W/cfg" <<EOC
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/hk
HostKey $W/hk_ed
AuthorizedKeysFile $W/ak
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
PidFile $W/pid
SshdSessionPath $P/libexec/sshd-session
SshdAuthPath $P/libexec/sshd-auth
PerSourcePenalties no
Subsystem sftp $P/libexec/sftp-server
EOC
head -c 64M /dev/urandom > "$W/blob"
vg sshd $P/sbin/sshd -D -e -f "$W/cfg" 2>"$W/sshd.stderr" &
SPID=$!; sleep 8
S="$P/bin/ssh -F none -p $PORT -i $W/id -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o KexAlgorithms=mceliece348864-mlkem768-x25519-sha512@paracoding.ai"
ok=0; bad=0
for i in 1 2 3; do vg ssh$i $S 127.0.0.1 true && ok=$((ok+1)) || bad=$((bad+1)); done
vg sshrekey $S -o RekeyLimit=4M 127.0.0.1 "cat > $W/blob.back" < "$W/blob" && ok=$((ok+1)) || bad=$((bad+1))
cmp -s "$W/blob" "$W/blob.back" && echo "transfer intact" || { echo "TRANSFER MISMATCH"; bad=$((bad+1)); }
vg sftp $P/bin/sftp -F none -P $PORT -i $W/id -o KexAlgorithms=mceliece348864-mlkem768-x25519-sha512@paracoding.ai -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -b - 127.0.0.1 <<EOB && ok=$((ok+1)) || bad=$((bad+1))
put $W/blob $W/blob.sftp
get $W/blob.sftp $W/blob.sftp2
EOB
cmp -s "$W/blob" "$W/blob.sftp2" && echo "sftp intact" || { echo "SFTP MISMATCH"; bad=$((bad+1)); }
kill $SPID; [ -f "$W/pid" ] && kill "$(cat "$W/pid")"; sleep 3
# CNSAMode: a second sshd restricted to the CNSA 2.0 profile (ML-KEM-1024, ML-DSA-87, AES-256-GCM),
# and clients in the same mode: two logins and a transfer that rekeys.
CPORT=$((PORT + 1))
$P/bin/ssh-keygen -q -t mldsa-87 -N '' -f "$W/hk_cnsa"; $P/bin/ssh-keygen -q -t mldsa-87 -N '' -f "$W/id_cnsa"
cat "$W/id_cnsa.pub" > "$W/ak_cnsa"
echo "[127.0.0.1]:$CPORT $(cut -d' ' -f1,2 "$W/hk_cnsa.pub")" > "$W/kh_cnsa"
sed -e "s|^Port .*|Port $CPORT|" -e "/^HostKey /d" -e "s|^AuthorizedKeysFile .*|AuthorizedKeysFile $W/ak_cnsa|" \
    -e "s|^PidFile .*|PidFile $W/pid_cnsa|" "$W/cfg" > "$W/cfg_cnsa"
printf 'HostKey %s\nCNSAMode yes\n' "$W/hk_cnsa" >> "$W/cfg_cnsa"
vg sshdcnsa $P/sbin/sshd -D -e -f "$W/cfg_cnsa" 2>"$W/sshd_cnsa.stderr" &
SPID=$!; sleep 8
SC="$P/bin/ssh -F none -p $CPORT -i $W/id_cnsa -o IdentitiesOnly=yes -o CNSAMode=yes -o UserKnownHostsFile=$W/kh_cnsa -o BatchMode=yes"
for i in 1 2; do vg sshcnsa$i $SC 127.0.0.1 true && ok=$((ok+1)) || bad=$((bad+1)); done
vg sshcnsarekey $SC -o RekeyLimit=4M 127.0.0.1 "cat > $W/blob.cnsa" < "$W/blob" && ok=$((ok+1)) || bad=$((bad+1))
cmp -s "$W/blob" "$W/blob.cnsa" && echo "CNSA transfer intact" || { echo "CNSA TRANSFER MISMATCH"; bad=$((bad+1)); }
kill $SPID; [ -f "$W/pid_cnsa" ] && kill "$(cat "$W/pid_cnsa")"; sleep 3
{
  echo "client runs ok=$ok bad=$bad"
  echo "valgrind logs: $(ls "$W/vg" | wc -l)"
  for f in "$W"/vg/*.log; do
    e=$(grep -m1 -o 'ERROR SUMMARY: [0-9]* errors' "$f" || echo "ERROR SUMMARY: n/a")
    d=$(grep -m1 -o 'definitely lost: [0-9,]* bytes' "$f" || true)
    echo "$(basename "$f"): $e ${d}"
  done | sort | uniq -c | sort -rn | head -60
  echo "--- distinct error kinds"
  grep -h -E '^==[0-9]+== (Invalid|Conditional|Use of uninit|Syscall param|Mismatched|Source and destination)' "$W"/vg/*.log | sed 's/^==[0-9]*== //' | sort | uniq -c | sort -rn | head -20
} > "$W/summary.txt"
echo DONE
