#!/usr/bin/env bash
# Run difffuzz.py against a non-root sshd from a staged trissh build (the build:test tarball).
# Usage: formal/difffuzz-ci.sh <trissh-tarball> <model-binary> [iterations] [port]
set -uo pipefail
TB="${1:?tarball}"; MODEL="${2:?model}"; N="${3:-400}"; PORT="${4:-$((21000 + ${CI_JOB_ID:-$$} % 9000))}"
W="$(mktemp -d)"; trap '[ -f "$W/pid" ] && kill "$(cat "$W/pid")" 2>/dev/null; rm -rf "$W"' EXIT
tar -xzf "$TB" -C "$W"
P="$W/opt/trissh"
"$P/bin/ssh-keygen" -q -t tripod -N '' -f "$W/hk"; "$P/bin/ssh-keygen" -q -t ed25519 -N '' -f "$W/hk_ed"
cat > "$W/cfg" <<EOC
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/hk
HostKey $W/hk_ed
PidFile $W/pid
SshdSessionPath $P/libexec/sshd-session
SshdAuthPath $P/libexec/sshd-auth
PerSourcePenalties no
MaxStartups 500
LoginGraceTime 20
StrictModes no
EOC
"$P/sbin/sshd" -f "$W/cfg" -E "$W/sshd.log" || exit 1
sleep 1
python3 "$(dirname "$0")/difffuzz.py" "$MODEL" 127.0.0.1 "$PORT" "$N"; rc=$?
crash=$(grep -ciE 'segfault|signal 11|signal 6|stack smashing|core dumped|buffer overflow' "$W/sshd.log")
echo "sshd crash markers: $crash"
[ "$crash" = 0 ] || rc=1
exit $rc
