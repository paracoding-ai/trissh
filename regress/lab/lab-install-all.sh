#!/usr/bin/env bash
# Install one trissh build on every lab VM, as root, through the orchestrator's ssh_config.
# Usage: lab-install-all.sh <trissh tarball (opt/trissh/... from CI's build:test)> <revision>
# Builds $LAB/bundle-<revision> (tarball, REVISION, switch files, lab keys, lab-install.sh), copies it
# to each VM and runs lab-install.sh there. Logs: $LAB/install-<revision>-<n>.log
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
HERE="$(cd "$(dirname "$0")" && pwd)"; LAB="${LAB:-$HOME/trissh-lab}"; N="${N:-3}"; C="$LAB/ssh_config"
TAR="${1:?tarball}"; REV="${2:?revision}"; B="$LAB/bundle-$REV"
rm -rf "$B"; mkdir -p "$B/files"
cp "$TAR" "$B/trissh.tar.gz"; echo "$REV" > "$B/REVISION"
cp "$HERE"/switch/* "$B/files/"; cp "$HERE/lab-install.sh" "$B/"
cat "$LAB/id_lab.pub" "$LAB/id_tripod.pub" > "$B/authorized_keys"
inst() {
  local h=$1 i
  ssh-keygen -q -R "trissh-lab-$h" -f "$LAB/known_hosts" >/dev/null 2>&1
  for i in $(seq 1 20); do ssh -F "$C" -o BatchMode=yes "trissh-lab-$h" true 2>/dev/null && break; sleep 8; done
  scp -q -F "$C" -r "$B" "trissh-lab-$h:bundle" &&
    ssh -F "$C" -o BatchMode=yes "trissh-lab-$h" 'sudo bash bundle/lab-install.sh' > "$LAB/install-$REV-$h.log" 2>&1
  echo "lab$h install exit=$?"
}
for h in $(seq 1 "$N"); do inst "$h" & done; wait
