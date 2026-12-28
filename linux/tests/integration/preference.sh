#!/bin/bash
# Container only. Never invoke on a working host.
set -euo pipefail
[[ -f /.dockerenv && -d /src/linux && $EUID == 0 ]] || exit 3
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends python3 openssh-client util-linux
work=$(mktemp -d)
shopt -s nullglob
files=(/etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf)
before=$(sha256sum "${files[@]}")
python3 /src/linux/pqc-ssh-client.py example.invalid > "$work/audit.json"
state=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state"])' "$work/audit.json")
if [[ $state == already_hybrid ]]; then
  rc=0
  python3 /src/linux/pqc-ssh-client.py example.invalid --write "$work/client" || rc=$?
  [[ $rc == 2 && ! -e $work/client ]]
else
  [[ $state == available ]]
  printf 'CONFIGURE\n' | script -qec "python3 /src/linux/pqc-ssh-client.py example.invalid --write $work/client" /dev/null
  [[ -f $work/client ]]
  first=$(stat -c %Y "$work/client")
  python3 /src/linux/pqc-ssh-client.py example.invalid --write "$work/client"
  [[ $(stat -c %Y "$work/client") == "$first" ]]
  ssh -F "$work/client" -G example.invalid | awk '/^kexalgorithms / { if ($2 !~ /^(sntrup|mlkem)/) exit 1; found=1 } END { if (!found) exit 1 }'
  printf 'REMOVE\n' | script -qec "python3 /src/linux/pqc-ssh-client.py --rollback $work/client" /dev/null
  [[ ! -e $work/client ]]
fi
files=(/etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf)
[[ $(sha256sum "${files[@]}") == "$before" ]]
