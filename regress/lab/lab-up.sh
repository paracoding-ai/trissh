#!/usr/bin/env bash
# Create the trissh lab VMs (see README.md). Idempotent: existing VMs are left alone.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
P="${LAB_PROJECT:?set LAB_PROJECT to a Google Cloud project for the lab}"; Z="${LAB_ZONE:-us-east1-b}"; N="${N:-3}"; LAB="${LAB:-$HOME/trissh-lab}"
G="${GCLOUD:-gcloud}"
mkdir -p "$LAB"
[ -f "$LAB/id_lab" ] || ssh-keygen -q -t ed25519 -N '' -C trtest -f "$LAB/id_lab"
# the tripod key used by trissh clients between lab VMs (needs trissh's ssh-keygen)
[ -f "$LAB/id_tripod" ] || "${TRISSH:-/opt/trissh}/bin/ssh-keygen" -q -t tripod -N '' -C trtest-tripod -f "$LAB/id_tripod"
# ssh_config for the orchestrator: every lab login goes through Google's IAP
cat > "$LAB/ssh_config" <<EOC
Host trissh-lab-*
  User trtest
  IdentitiesOnly yes
  IdentityFile $LAB/id_lab
  IdentityFile $LAB/id_tripod
  ProxyCommand $G compute start-iap-tunnel %h 22 --listen-on-stdin --zone=$Z --project=$P --verbosity=error
  UserKnownHostsFile $LAB/known_hosts
  StrictHostKeyChecking accept-new
  ServerAliveInterval 15
  ConnectTimeout 30
EOC
for i in $(seq 1 "$N"); do
  if $G compute instances describe "trissh-lab-$i" --project=$P --zone=$Z >/dev/null 2>&1; then
    echo "trissh-lab-$i exists"; continue
  fi
  $G compute instances create "trissh-lab-$i" --project=$P --zone=$Z \
    --machine-type="${MACHINE:-e2-micro}" --provisioning-model=SPOT --instance-termination-action=STOP \
    --no-address --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
    --boot-disk-size=30GB --boot-disk-type=pd-balanced --labels=purpose=trissh-lab \
    --metadata="ssh-keys=trtest:$(cat "$LAB/id_lab.pub"),sshd-impl=trissh" --quiet &
done
wait
$G compute instances list --project=$P --filter=labels.purpose=trissh-lab --format='value(name,status,networkInterfaces[0].networkIP)'
