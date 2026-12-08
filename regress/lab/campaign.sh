#!/usr/bin/env bash
# trissh lab stress campaign, run from a control host ("the orchestrator"). Usage: campaign.sh [step ...] (default: all)
# Results: $RES/results.txt (one line per test), full log $RES/campaign.log.
# Lab control goes over the stock Ubuntu ssh client through IAP, so every control command is
# itself a stock-client-to-trissh-server login. Test traffic between lab VMs uses trissh clients.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LAB="${LAB:-$HOME/trissh-lab}"; C="$LAB/ssh_config"; RES="$LAB/results"
HERE="$(cd "$(dirname "$0")" && pwd)"; TOP="${TOP:-$(cd "$HERE/../.." && pwd)}"
: "${LAB_PROJECT:?set LAB_PROJECT to the Google Cloud project that holds the lab VMs}"
GCLOUD="${GCLOUD:-gcloud}"
mkdir -p "$RES"
R()   { local h=$1; shift; ssh -F "$C" -o BatchMode=yes "trissh-lab-$h" "$@"; }
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$RES/campaign.log"; }
rec() { echo "$(date -u +%FT%TZ) [$1] $2" | tee -a "$RES/results.txt"; }
step(){ local name=$1; shift; local out; out="$("$@" 2>&1 | tail -12 | tr '\n' ' ')"; rec "$name" "$out"; }
waitup() { local h=$1 i; for i in $(seq 1 40); do R "$h" true >/dev/null 2>&1 && return 0; sleep 6; done; return 1; }
bootid() { R "$1" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null; }
# reboot a lab VM and wait until it is back with a NEW boot id (a delayed reboot must not pass)
reboot_wait() { local h=$1 b0 b i; b0=$(bootid "$h"); R "$h" 'sudo systemctl reboot' >/dev/null 2>&1
  for i in $(seq 1 50); do sleep 6; b=$(bootid "$h"); [ -n "$b" ] && [ "$b" != "$b0" ] && return 0; done; return 1; }
IPS=$($GCLOUD compute instances list --project=$LAB_PROJECT --filter=labels.purpose=trissh-lab --format='value(name,networkInterfaces[0].networkIP)')
[ "$(echo "$IPS" | grep -c 10\.)" -ge 3 ] || { echo "could not list the lab VMs' addresses: '$IPS'"; exit 1; }

setup() {
  for h in 1 2 3; do
    scp -q -F "$C" "$LAB/id_tripod" "$LAB/id_tripod.pub" "$LAB/id_lab" "$LAB/id_lab.pub" \
      "$HERE/labtest.sh" "$HERE/kexfuzz.py" "$TOP/regress/trissh-kex-malformed.py" \
      "trissh-lab-$h:" || { log "setup copy to lab-$h failed"; return 1; }
    { echo "$IPS" | while read -r n ip; do i=${n##*-}; printf 'Host lab%s\n  HostName %s\n' "$i" "$ip"; done
      printf 'Host lab*\n  User trtest\n  KexAlgorithms ^mceliece348864-mlkem768-x25519-sha512@paracoding.ai\n  IdentityFile ~/.ssh/id_tripod\n  IdentitiesOnly yes\n  StrictHostKeyChecking accept-new\n  ServerAliveInterval 15\n'; } > "$RES/labconf"
    scp -q -F "$C" "$RES/labconf" "trissh-lab-$h:.ssh/config"
    R "$h" 'mv id_tripod id_tripod.pub id_lab id_lab.pub .ssh/ && chmod 600 .ssh/id_* .ssh/config && sudo apt-get -qq install -y rsync >/dev/null 2>&1; true'
  done
  step "setup big file lab1" R 1 'bash labtest.sh mkbig 2048'
}

t_kex()      { for a in 1 2 3; do for b in 1 2 3; do [ $a = $b ] && continue; step "kex lab$a->lab$b" R $a "bash labtest.sh kexcheck lab$b"; done; done; }
t_scp()      { step "scp 2 GiB lab1->lab2 (RekeyLimit 256M)" R 1 'bash labtest.sh scp lab2 big.bin'; }
t_sftpkill() { step "sftp client SIGKILL at 5s, reput lab1->lab2" R 1 'bash labtest.sh sftp_kill_resume lab2 big_sftp.bin 5'; }
t_srvkill()  { step "server sshd-session SIGKILL at 5s, rsync resume lab1->lab3" R 1 'bash labtest.sh rsync_server_kill lab3 big_rs.bin 5'; }
t_rekey()    { step "rekey storm lab2->lab3" R 2 'bash labtest.sh rekey lab3'; }
t_stock()    { step "stock Ubuntu client -> trissh lab1->lab2" R 1 'bash labtest.sh stock lab2'; }
t_parallel() { step "40 parallel logins lab1->lab2" R 1 'bash labtest.sh parallel lab2 40'
               step "120 parallel logins lab3->lab2" R 3 'bash labtest.sh parallel lab2 120'
               step "login after the burst lab1->lab2" R 1 'bash labtest.sh kexcheck lab2'; }
t_leak()     { step "300 sequential logins lab1->lab3" R 1 'bash labtest.sh leak lab3 300'; }
t_hostile()  { step "hostile + 3000-iteration fuzz on lab2" R 2 'bash labtest.sh hostile 3000'; }

# CNSAMode between lab VMs: a second sshd with CNSAMode yes on port 2222 of each VM, ssh-mldsa-87
# host and user keys made on the VMs, host keys distributed beforehand (the mode never accepts an
# unknown one). Needs trissh 1.1 on the VMs.
t_cnsa() {
  : > "$RES/cnsa_kh"; : > "$RES/cnsa_ak"
  for h in 1 2 3; do
    out=$(R $h 'bash labtest.sh cnsa_setup'); ip=$(echo "$IPS" | awk -v n="trissh-lab-$h" '$1==n{print $2}')
    echo "[$ip]:2222 $(echo "$out" | sed -n 's/^HOSTPUB //p')" >> "$RES/cnsa_kh"
    echo "$out" | sed -n 's/^USERPUB //p' >> "$RES/cnsa_ak"
    rec "cnsa setup lab$h" "$(echo "$out" | tail -1)"
  done
  for h in 1 2 3; do
    scp -q -F "$C" "$RES/cnsa_kh" "trissh-lab-$h:.ssh/kh_cnsa"; scp -q -F "$C" "$RES/cnsa_ak" "trissh-lab-$h:.ssh/authorized_keys_cnsa"
    R $h 'chmod 600 .ssh/authorized_keys_cnsa'
  done
  for a in 1 2 3; do for b in 1 2 3; do [ $a = $b ] && continue; step "cnsa login lab$a->lab$b" R $a "bash labtest.sh cnsa_check lab$b"; done; done
  step "cnsa refusals lab1->lab2" R 1 'bash labtest.sh cnsa_refuse lab2'
  step "cnsa scp 2 GiB lab1->lab2 (RekeyLimit 256M)" R 1 'bash labtest.sh cnsa_scp lab2 big_cnsa.bin'
  step "cnsa 40 parallel logins lab1->lab2" R 1 'bash labtest.sh cnsa_parallel lab2 40'
  step "cnsa 120 parallel logins lab3->lab2" R 3 'bash labtest.sh cnsa_parallel lab2 120'
  step "cnsa login after the burst lab1->lab2" R 1 'bash labtest.sh cnsa_check lab2'
}

t_reboot_receiver() {
  R 1 'nohup bash labtest.sh rsync_bg lab3 big_rb.bin 15000 > rsync_bg.log 2>&1 &'; sleep 30
  part=$(R 3 'stat -c%s big_rb.bin 2>/dev/null')
  if reboot_wait 3; then
    step "lab3 rebooted mid-transfer (had $part of 2147483648 bytes)" R 3 'bash labtest.sh status'
    step "resume to rebooted lab3" R 1 'sleep 5; bash labtest.sh rsync_resume lab3 big_rb.bin'
  else rec "reboot receiver" "lab3 did not come back with a new boot id within 5 minutes"; fi
}
t_reboot_sender() {
  R 2 'nohup bash labtest.sh rsync_bg lab1 big_from2.bin 15000 > rsync_bg.log 2>&1 &'; sleep 30
  part=$(R 1 'stat -c%s big_from2.bin 2>/dev/null')
  if reboot_wait 2; then
    step "lab2 rebooted mid-send (lab1 had $part of 2147483648 bytes)" R 2 'bash labtest.sh status'
    step "resume from rebooted lab2" R 2 'sha256sum big.bin | cut -d" " -f1 > big.sha; bash labtest.sh rsync_resume lab1 big_from2.bin'
  else rec "reboot sender" "lab2 did not come back with a new boot id within 5 minutes"; fi
}
t_reboot_all() {
  for h in 1 2 3; do ( reboot_wait $h && echo ok ) > "$RES/rb$h" 2>&1 & done; wait
  for h in 1 2 3; do step "lab$h after reboot-all ($(cat "$RES/rb$h" 2>/dev/null || echo no-new-boot-id))" R $h 'bash labtest.sh status'; done
  t_kex
}
t_iap() {
  [ -f "$LAB/iap.bin" ] || head -c 256M /dev/urandom > "$LAB/iap.bin"; lh=$(sha256sum "$LAB/iap.bin" | cut -d' ' -f1)
  R 1 'rm -f iap.bin'
  setsid bash -c "echo 'put $LAB/iap.bin iap.bin' | /opt/trissh/bin/sftp -F $C -b - trissh-lab-1 >/dev/null 2>&1" & p=$!
  sleep 15; kill -9 -- -"$p" 2>/dev/null; wait "$p" 2>/dev/null
  part=$(R 1 'stat -c%s iap.bin 2>/dev/null')
  a=$(date +%s); echo "reput $LAB/iap.bin iap.bin" | /opt/trissh/bin/sftp -F "$C" -b - trissh-lab-1 >/dev/null 2>&1; rc=$?; b=$(date +%s)
  rh=$(R 1 'sha256sum iap.bin | cut -d" " -f1')
  kx=$(/opt/trissh/bin/ssh -v -F "$C" trissh-lab-1 true 2>&1 | grep -o 'kex: algorithm: [^ ]*\|Server host key: [^ ]*' | tr '\n' ' ')
  [ "$lh" = "$rh" ] && v=INTACT || v="MISMATCH $lh $rh"
  rec "orchestrator->lab1 over IAP, trissh sftp killed at 15s, reput" "$part bytes before resume; reput rc=$rc $((b-a))s $v; $kx"
}
t_to_orchestrator() {
  R 1 'head -c 1G big.bin > mid.bin; sha256sum mid.bin | cut -d" " -f1 > mid.sha'
  out=$(ssh -F "$C" -o BatchMode=yes -o ServerAliveCountMax=40 -o ExitOnForwardFailure=yes -R 22022:127.0.0.1:22 trissh-lab-1 '
    S="/opt/trissh/bin/ssh -p 22022 -i $HOME/.ssh/id_tripod -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$HOME/.ssh/kh_orchestrator"
    kx=$($S -v trlab@127.0.0.1 true 2>&1 | grep -o "remote software version [^ ]*\|kex: algorithm: [^ ]*\|Server host key: [^ ]*" | tr "\n" " ")
    $S trlab@127.0.0.1 "rm -f mid.bin"
    setsid rsync -e "$S" --partial --inplace mid.bin trlab@127.0.0.1:mid.bin >/dev/null 2>&1 & p=$!
    sleep 3; kill -9 -- -$p 2>/dev/null; wait $p 2>/dev/null
    part=$($S trlab@127.0.0.1 "stat -c%s mid.bin")
    rsync -e "$S" --partial --inplace --append-verify mid.bin trlab@127.0.0.1:mid.bin >/dev/null 2>&1; rc=$?
    rh=$($S trlab@127.0.0.1 "sha256sum mid.bin | cut -d\" \" -f1"); $S trlab@127.0.0.1 "rm -f mid.bin"
    [ "$rh" = "$(cat mid.sha)" ] && v=INTACT || v="MISMATCH"
    echo "$kx| killed at 3s with $part of 1073741824 bytes on the orchestrator; resumed rc=$rc $v"' 2>&1 | tail -3 | tr '\n' ' ')
  rec "lab1->orchestrator sshd via reverse tunnel, 1 GiB, client killed, rsync resume" "$out"
}
t_crash() { for h in 1 2 3; do step "crash scan lab$h" R $h "bash labtest.sh crashscan '$START'"; done; }

START="${START:-$(date -u '+%Y-%m-%d %H:%M:%S')}"
log "campaign start $START steps: ${*:-all}"
STEPS="${*:-setup t_kex t_stock t_scp t_sftpkill t_srvkill t_rekey t_parallel t_leak t_hostile t_cnsa t_iap t_to_orchestrator t_reboot_receiver t_reboot_sender t_reboot_all t_crash}"
for s in $STEPS; do log "== $s"; $s; done
log "campaign done"
