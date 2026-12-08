#!/usr/bin/env bash
# trissh lab: test steps that run ON a lab VM as user trtest. Called by campaign.sh.
# Hosts lab1..lab3 come from ~/.ssh/config (written by campaign.sh setup).
set -uo pipefail
T=/opt/trissh/bin
S="$T/ssh -F $HOME/.ssh/config"
cd "$HOME"
sha()  { sha256sum "$1" | cut -d' ' -f1; }
rsha() { $S "$1" "sha256sum $2 2>/dev/null | cut -d' ' -f1"; }
now()  { date +%s.%N; }
dt()   { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.1f", b-a}'; }
verdict() { if [ "$1" = "$2" ] && [ -n "$1" ]; then echo "INTACT"; else echo "MISMATCH local=$1 remote=$2"; fi; }

# CNSAMode steps: a second sshd on port 2222 with CNSAMode yes, and clients in the same mode.
CP=2222
CO="-p $CP -o CNSAMode=yes -o UserKnownHostsFile=$HOME/.ssh/kh_cnsa -i $HOME/.ssh/id_mldsa87"
SC="$S $CO"

case "${1:-}" in
  cnsa_setup)
    [ -f "$HOME/.ssh/id_mldsa87" ] || $T/ssh-keygen -q -t mldsa-87 -N '' -C "trtest@$(hostname -s)" -f "$HOME/.ssh/id_mldsa87"
    sudo test -f /etc/trissh/ssh_host_mldsa87_key || sudo $T/ssh-keygen -q -t mldsa-87 -N '' -f /etc/trissh/ssh_host_mldsa87_key
    printf 'Port %s\nHostKey /etc/trissh/ssh_host_mldsa87_key\nCNSAMode yes\nAuthorizedKeysFile .ssh/authorized_keys_cnsa\nPasswordAuthentication no\nPidFile /run/trissh-cnsa.pid\nMaxStartups 200\nPerSourcePenalties no\nSubsystem sftp /opt/trissh/libexec/sftp-server\n' "$CP" | sudo tee /etc/trissh/sshd_config_cnsa >/dev/null
    sudo test -f /run/trissh-cnsa.pid && sudo kill "$(sudo cat /run/trissh-cnsa.pid)" 2>/dev/null; sleep 1
    sudo /opt/trissh/sbin/sshd -f /etc/trissh/sshd_config_cnsa; rc=$?
    echo "HOSTPUB $(sudo cut -d' ' -f1,2 /etc/trissh/ssh_host_mldsa87_key.pub)"
    echo "USERPUB $(cat "$HOME/.ssh/id_mldsa87.pub")"
    echo "sshd rc=$rc" ;;
  cnsa_check)
    out=$($SC -v "$2" true 2>&1); rc=$?
    echo "$out" | grep -E "remote software version|kex: algorithm|kex: host key algorithm|kex: server->client cipher|Authenticated to" | sed 's/^debug1: //' | tr -d '\r'
    echo "rc=$rc" ;;
  cnsa_scp)
    a=$(now); $T/scp -F "$HOME/.ssh/config" -P $CP -o CNSAMode=yes -o UserKnownHostsFile="$HOME/.ssh/kh_cnsa" -i "$HOME/.ssh/id_mldsa87" -o RekeyLimit=256M big.bin "$2:$3"; rc=$?; b=$(now)
    echo "scp rc=$rc secs=$(dt "$a" "$b") $(verdict "$(cat big.sha)" "$($SC "$2" "sha256sum $3 2>/dev/null | cut -d' ' -f1")")"; $SC "$2" "rm -f $3" ;;
  cnsa_parallel)
    n=${3:-40}; okc=0; a=$(now)
    for i in $(seq 1 "$n"); do ( $SC -o ConnectTimeout=60 "$2" true >/dev/null 2>&1 && echo ok ) >> "/tmp/cnsa_par.$$" & done; wait; b=$(now)
    okc=$(grep -c ok "/tmp/cnsa_par.$$" 2>/dev/null); rm -f "/tmp/cnsa_par.$$"
    echo "$okc of $n parallel CNSAMode logins ok in $(dt "$a" "$b")s" ;;
  cnsa_refuse)
    # a default trissh client limited to the three-family exchange, and a tripod user key, against the CNSA sshd
    $S -p $CP -o UserKnownHostsFile="$HOME/.ssh/kh_cnsa" -o KexAlgorithms=mceliece348864-mlkem768-x25519-sha512@paracoding.ai "$2" true >/dev/null 2>&1 && r1="ACCEPTED" || r1="refused"
    $S -p $CP -o UserKnownHostsFile="$HOME/.ssh/kh_cnsa" "$2" true >/dev/null 2>&1 && r2="ACCEPTED" || r2="refused"
    # the stock Ubuntu client against the CNSA sshd
    /usr/bin/ssh -F none -p $CP -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$(awk -v h="$2" '$1=="Host"&&$2==h{f=1} f&&$1=="HostName"{print $2; exit}' "$HOME/.ssh/config")" true >/dev/null 2>&1 && r3="ACCEPTED" || r3="refused"
    # a CNSA client against the ordinary trissh sshd on port 22, which has no ssh-mldsa-87 host key
    $S -o CNSAMode=yes -o UserKnownHostsFile="$HOME/.ssh/kh_cnsa" -i "$HOME/.ssh/id_mldsa87" "$2" true >/dev/null 2>&1 && r4="ACCEPTED" || r4="refused"
    echo "three-family-only client: $r1; tripod user key: $r2; stock client: $r3; CNSA client to the non-CNSA sshd: $r4" ;;
  kexcheck)
    out=$($S -v "$2" true 2>&1); rc=$?
    echo "$out" | grep -E "remote software version|kex: algorithm|Server host key|Authenticated to" | sed 's/^debug1: //'
    echo "rc=$rc" ;;
  mkbig)
    want=$(( ${2:-2048} * 1048576 ))
    if [ ! -f big.bin ] || [ "$(stat -c%s big.bin)" != "$want" ]; then head -c "${2:-2048}M" /dev/urandom > big.bin; fi
    sha big.bin > big.sha; echo "big.bin $(stat -c%s big.bin) bytes sha $(cat big.sha)" ;;
  scp)
    a=$(now); $T/scp -F "$HOME/.ssh/config" -o RekeyLimit=256M big.bin "$2:$3"; rc=$?; b=$(now)
    echo "scp rc=$rc secs=$(dt "$a" "$b") $(verdict "$(cat big.sha)" "$(rsha "$2" "$3")")" ;;
  sftp_kill_resume)
    $S "$2" "rm -f $3"
    setsid bash -c "echo 'put big.bin $3' | $T/sftp -F $HOME/.ssh/config -b - $2 >/dev/null 2>&1" & p=$!
    sleep "${4:-20}"; kill -9 -- -"$p" 2>/dev/null; wait "$p" 2>/dev/null
    part=$($S "$2" "stat -c%s $3 2>/dev/null")
    a=$(now); echo "reput big.bin $3" | $T/sftp -F "$HOME/.ssh/config" -b - "$2" >/dev/null 2>&1; rc=$?; b=$(now)
    echo "client killed at ${4:-20}s with $part bytes on the far side; reput rc=$rc secs=$(dt "$a" "$b") $(verdict "$(cat big.sha)" "$(rsha "$2" "$3")")" ;;
  rsync_server_kill)
    $S "$2" "rm -f $3"
    setsid rsync -e "$S" --partial --inplace big.bin "$2:$3" >/dev/null 2>&1 & p=$!
    sleep "${4:-20}"
    k=$($S "$2" 'r=$(pgrep -u trtest -f "^rsync --server" | head -1); c=$(ps -o ppid= -p "$r" | tr -d " "); m=$(ps -o ppid= -p "$c" | tr -d " "); sudo kill -9 "$c" "$m"; echo "server sshd-session pids $c $m killed with SIGKILL"')
    wait "$p"; rc1=$?
    part=$($S "$2" "stat -c%s $3 2>/dev/null")
    a=$(now); rsync -e "$S" --partial --inplace --append-verify big.bin "$2:$3" >/dev/null 2>&1; rc=$?; b=$(now)
    echo "$k; first rsync rc=$rc1 with $part bytes there; resumed rc=$rc secs=$(dt "$a" "$b") $(verdict "$(cat big.sha)" "$(rsha "$2" "$3")")" ;;
  rsync_bg)
    $S "$2" "rm -f $3"
    rsync -e "$S" --partial --inplace --bwlimit="${4:-0}" big.bin "$2:$3"; echo "rsync_bg rc=$?" ;;
  rsync_resume)
    part=$($S "$2" "stat -c%s $3 2>/dev/null")
    a=$(now); rsync -e "$S" --partial --inplace --append-verify big.bin "$2:$3" >/dev/null 2>&1; rc=$?; b=$(now)
    echo "found $part bytes there; resumed rc=$rc secs=$(dt "$a" "$b") $(verdict "$(cat big.sha)" "$(rsha "$2" "$3")")" ;;
  rekey)
    head -c 512M big.bin > r.bin; lh=$(sha r.bin)
    rh=$($S -v -o KexAlgorithms=mceliece348864-mlkem768-x25519-sha512@paracoding.ai -o RekeyLimit=8M "$2" 'sha256sum | cut -d" " -f1' < r.bin 2>rekey.err); rc=$?
    n=$(grep -c "SSH2_MSG_KEXINIT sent" rekey.err); kx=$(grep -c "kex: algorithm: mceliece348864" rekey.err)
    rm -f r.bin
    echo "512 MiB with RekeyLimit=8M: rc=$rc key exchanges=$n three-family=$kx $(verdict "$lh" "$rh")" ;;
  parallel)
    # parallel <host> <count> [extra ssh options...]; reports logins ok/failed, peak summed RSS and
    # peak PSS (proportional, shared pages split) of every sshd process on the target
    host=$2; n=$3; shift 3; extra="$*"
    pid=$($S "$host" 'systemctl show -p MainPID --value trissh-sshd')
    ( for i in $(seq 1 25); do $S "$host" "sudo sh -c 'r=0; p=0; for x in \$(pgrep -x sshd; pgrep -x sshd-session; pgrep -x sshd-auth); do r=\$((r+\$(awk \"/^Rss:/{print \\\$2}\" /proc/\$x/smaps_rollup 2>/dev/null || echo 0))); p=\$((p+\$(awk \"/^Pss:/{print \\\$2}\" /proc/\$x/smaps_rollup 2>/dev/null || echo 0))); done; echo \$r \$p'" 2>/dev/null; sleep 1; done ) > par.mem &
    sp=$!
    a=$(now)
    ( for i in $(seq 1 "$n"); do ( $S $extra -o ConnectTimeout=60 "$host" true >/dev/null 2>par.err.$i && echo ok || echo fail ) & done; wait ) > par.out
    b=$(now); sleep 2; kill $sp 2>/dev/null
    errs=$(cat par.err.* 2>/dev/null | sed 's/[0-9.]*:[0-9]*//g; s/port [0-9]*//g' | sort | uniq -c | sort -rn | head -2 | tr -s ' ' | tr '\n' ';'); rm -f par.err.*
    after=$($S "$host" 'systemctl show -p MainPID --value trissh-sshd')
    echo "$n parallel logins ${extra:+($extra) }in $(dt "$a" "$b")s: $(sort par.out | uniq -c | tr -s ' ' | tr '\n' ' ')| peak sshd RSS $(sort -n par.mem | tail -1 | cut -d' ' -f1) KiB, peak PSS $(sort -n -k2 par.mem | tail -1 | cut -d' ' -f2) KiB | errors: ${errs:-none} | listener pid $pid -> $after" ;;
  leak)
    r0=$($S "$2" 'ps -o rss= -p $(systemctl show -p MainPID --value trissh-sshd)')
    f=0; for i in $(seq 1 "$3"); do $S "$2" true >/dev/null 2>&1 || f=$((f+1)); done
    r1=$($S "$2" 'ps -o rss= -p $(systemctl show -p MainPID --value trissh-sshd)')
    echo "$3 sequential logins, $f failed; listener RSS $r0 -> $r1 KiB" ;;
  stock)
    ip=$(awk -v h="$2" '$1=="Host" && $2==h {f=1} f && $1=="HostName" {print $2; exit}' "$HOME/.ssh/config")
    out=$(/usr/bin/ssh -v -F none -i "$HOME/.ssh/id_lab" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new "$ip" true 2>&1); rc=$?
    head -c 200M big.bin > s.bin
    /usr/bin/scp -F none -i "$HOME/.ssh/id_lab" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new s.bin "$ip:s.bin"; rc2=$?
    lh=$(sha s.bin); rm -f s.bin
    echo "stock $(/usr/bin/ssh -V 2>&1 | cut -d, -f1): login rc=$rc $(echo "$out" | grep -o 'kex: algorithm: [^ ]*' | head -1); scp 200 MiB rc=$rc2 $(verdict "$lh" "$(/usr/bin/ssh -F none -i "$HOME/.ssh/id_lab" -o IdentitiesOnly=yes "$ip" 'sha256sum s.bin | cut -d" " -f1')")" ;;
  hostile)
    sudo /opt/trissh/sbin/sshd -f /etc/trissh/sshd_config -o Port=2299 -o ListenAddress=127.0.0.1 \
      -o LogLevel=DEBUG1 -o PidFile=/run/trissh-hostile.pid -o PerSourcePenalties=no -o MaxStartups=200 -E /tmp/hostile.log
    sleep 1; sudo chmod 644 /tmp/hostile.log
    python3 ~/trissh-kex-malformed.py 127.0.0.1 2299 /tmp/hostile.log | tail -2
    python3 ~/kexfuzz.py 127.0.0.1 2299 "${2:-2000}" | tail -6
    alive=$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2299; head -c 7 <&3')
    crashes=$(sudo grep -ciE 'segfault|signal 11|signal 6|stack smashing|core dumped|buffer overflow|double free' /tmp/hostile.log)
    sudo kill "$(cat /run/trissh-hostile.pid)"
    echo "listener after fuzzing: ${alive:-DEAD}; crash markers in sshd log: $crashes" ;;
  crashscan)
    since="$2"
    j=$(sudo journalctl --since "$since" --no-pager 2>/dev/null | grep -iE 'segfault|sigsegv|sigabrt|signal 11|signal 6|core dumped|stack smashing|buffer overflow|double free|corrupted|oom-kill' | grep -v crashscan | head -5)
    d=$(sudo dmesg 2>/dev/null | grep -iE 'segfault|general protection|oom' | tail -3)
    echo "journal: ${j:-none} | dmesg: ${d:-none}" ;;
  status)
    sudo /usr/local/sbin/sshd-impl-apply --status | head -1; echo "boot $(uptime -s) boot_id $(cat /proc/sys/kernel/random/boot_id)"; echo "trissh-sshd enabled=$(systemctl is-enabled trissh-sshd) ssh.socket=$(systemctl is-enabled ssh.socket)" ;;
  *) echo "unknown step $1"; exit 2 ;;
esac
