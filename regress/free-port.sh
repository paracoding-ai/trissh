#!/bin/sh
# Print a TCP port at or above $1 such that $1..$1+$2 (default 20) are all
# free on this host. CI derives the base port from the job number, which
# can land on a port another service owns (job 60202 hit port 20202, used
# by the logging agent on the CI host).
p=${1:?base port}; span=${2:-20}
used=$(ss -Htan 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un)
while :; do
	clash=0
	for u in $used; do
		[ "$u" -ge "$p" ] && [ "$u" -le $((p + span)) ] && { clash=1; break; }
	done
	[ $clash -eq 0 ] && { echo "$p"; exit 0; }
	p=$((p + span + 1))
	[ "$p" -gt 65000 ] && { echo "no free port range" >&2; exit 1; }
done
