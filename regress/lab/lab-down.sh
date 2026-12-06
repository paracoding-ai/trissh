#!/usr/bin/env bash
# Delete every trissh lab VM. Only touches instances labeled purpose=trissh-lab in $LAB_PROJECT.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
P="${LAB_PROJECT:?set LAB_PROJECT}"; Z="${LAB_ZONE:-us-east1-b}"; G="${GCLOUD:-gcloud}"
names=$($G compute instances list --project=$P --filter=labels.purpose=trissh-lab --format='value(name)')
[ -z "$names" ] && { echo "no lab VMs"; exit 0; }
$G compute instances delete $names --project=$P --zone=$Z --quiet
