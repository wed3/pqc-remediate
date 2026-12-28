#!/bin/bash
# Container only. Never invoke on a working host.
set -euo pipefail
[[ -f /.dockerenv && -d /src/linux && $EUID == 0 ]] || exit 3
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends python3 openssh-client util-linux
work=$(mktemp -d)
python3 /src/linux/pqc-ssh-client.py example.invalid
printf 'CONFIGURE\n' | script -qec "python3 /src/linux/pqc-ssh-client.py example.invalid --write $work/client" /dev/null
[[ -f $work/client ]]
first=$(stat -c %Y "$work/client")
python3 /src/linux/pqc-ssh-client.py example.invalid --write "$work/client"
[[ $(stat -c %Y "$work/client") == "$first" ]]
ssh -F "$work/client" -G example.invalid | awk '/^kexalgorithms / { if ($2 !~ /^sntrup/) exit 1; found=1 } END { if (!found) exit 1 }'
printf 'REMOVE\n' | script -qec "python3 /src/linux/pqc-ssh-client.py --rollback $work/client" /dev/null
[[ ! -e $work/client ]]
