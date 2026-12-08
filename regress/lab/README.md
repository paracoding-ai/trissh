# trissh lab

The tools behind trissh's lab testing, memory checking and measurements. What each one tests
and what it found is in [TESTING.md](../../TESTING.md); every run and result is in
[TEST-LOG.md](TEST-LOG.md).

## What you need

- A Google Cloud project for throwaway VMs, with IAP TCP forwarding allowed to port 22, and
  `gcloud` on the orchestrator. (The scripts that do not touch lab VMs need neither.)
- An orchestrator: a Linux host with trissh installed in `/opt/trissh` (it creates the tripod
  test key), `ssh`, `rsync` and Python 3.
- A trissh tarball (`opt/trissh/...`, as CI's build:test job produces) to install on the VMs.

Settings, all through the environment: `LAB_PROJECT` (required for the VM scripts), `LAB_ZONE`
(default us-east1-b), `N` (number of VMs, default 3), `LAB` (working directory, default
`~/trissh-lab`), `GCLOUD` (path to gcloud), `TRISSH` (trissh prefix, default /opt/trissh).

## Lab VMs

| Script | Does |
|---|---|
| `lab-up.sh` | creates `trissh-lab-1..N` (Spot e2-micro, Ubuntu 24.04, no external IP, labeled `purpose=trissh-lab`), the lab keys, and `$LAB/ssh_config` (IAP as ProxyCommand) |
| `lab-install-all.sh <tarball> <revision>` | installs that build on every VM, as root, with `lab-install.sh` |
| `lab-install.sh` | runs on a VM: installs `/opt/trissh` and the `switch/` files, which make trissh the system sshd on port 22 |
| `lab-down.sh` | deletes every VM labeled `purpose=trissh-lab` in `LAB_PROJECT` |

`switch/` is how trissh runs as the system sshd: `trissh-sshd.service` replaces Ubuntu's sshd
while the instance metadata attribute `sshd-impl` is `trissh`, and `sshd-impl-apply` switches
back to stock OpenSSH as soon as it changes (`sshd-impl-watch` follows the metadata server).
Ubuntu's ssh.service and ssh.socket are masked while trissh is selected, because Google's guest
agent restarts ssh.service at every boot.

## Tests

| Script | Does |
|---|---|
| `campaign.sh [step ...]` | the stress campaign, run on the orchestrator; results in `$LAB/results/results.txt`. Steps: `setup t_kex t_stock t_scp t_sftpkill t_srvkill t_rekey t_parallel t_leak t_hostile t_cnsa t_iap t_to_orchestrator t_reboot_receiver t_reboot_sender t_reboot_all t_crash` |
| `labtest.sh` | the individual steps, run on a lab VM by `campaign.sh` |
| `kexfuzz.py host port iterations` | random-mutation fuzzer for the three-family exchange; with `regress/trissh-kex-malformed.py` (18 hostile cases and a control) it is the `t_hostile` step |
| `interop-oqs.sh <trissh prefix> <oqs prefix>` | CNSAMode against the Open Quantum Safe OpenSSH fork, both installed on one test host: fingerprints, logins in both directions, transfers with rekeys |
| `asan.sh <revision>` | builds that revision with AddressSanitizer + UndefinedBehaviorSanitizer and runs upstream's unit tests and every trissh test; summary in `$LAB/asan/summary.txt` |
| `plain-build.sh <revision>` | builds that revision the way upstream's Valgrind CI does (no sandbox, no hardening, unstripped) |
| `valgrind.sh` | `P=<prefix>`: sshd and every child, ssh and sftp under Valgrind memcheck through tripod logins, a 64 MiB transfer with rekeys and an sftp round trip; summary in `$LAB/valgrind/summary.txt` |
| `kexmem.sh <prefix> <port> <outdir> [parallel] [sequential]` | mean handshake time, and peak sshd memory (PSS) with many handshakes in flight |

`t_to_orchestrator` logs into the orchestrator's own sshd through an `ssh -R` tunnel as a
key-only account `trlab` whose `authorized_keys` holds `$LAB/id_tripod.pub`. Create it before
that step and delete it afterwards. Run `asan.sh`, `plain-build.sh` and `valgrind.sh` as a user
with a login shell: the end-to-end test logs in as the user running it.

## A full run

    export LAB_PROJECT=my-test-project
    regress/lab/lab-up.sh
    regress/lab/lab-install-all.sh trissh-<rev>.tar.gz <rev>
    regress/lab/campaign.sh
    regress/lab/asan.sh <rev>
    W=$HOME/trissh-lab/plain regress/lab/plain-build.sh <rev>
    P=$HOME/trissh-lab/plain/inst regress/lab/valgrind.sh
    regress/lab/kexmem.sh /opt/trissh 22993 $HOME/trissh-lab/kexmem 120 60
    regress/lab/lab-down.sh
