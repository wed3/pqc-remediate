#!/bin/bash
# Run only inside a disposable Arch container. Provisioning may install packages.
set -euo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo "Disposable container required" >&2; exit 3; }
cd /src
pacman -Syu --noconfirm --needed python openssl openssh
cat >/tmp/pacman-state.py <<'PYSTATE'
import hashlib
import json
from pathlib import Path
state = {}
for root in ('/etc', '/var/lib/pacman', '/var/cache/pacman', '/var/log'):
    for path in Path(root).rglob('*'):
        if path.is_symlink():
            state[str(path)] = str(path.readlink())
        elif path.is_file():
            state[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(state, sort_keys=True))
PYSTATE
python /tmp/pacman-state.py >/tmp/pacman-before
run_plan() {
  local rc=0
  bash linux/pqc-check.sh --upgrade "$@" || rc=$?
  test "$rc" -le 2
}
python linux/tests/integration/applications.py
run_plan --dry-run --json /tmp/pacman-plan.json
python linux/tests/check_pacman.py /tmp/pacman-plan.json
rc=0
bash linux/pqc-check.sh --upgrade --apply --json /tmp/pacman-refused.json || rc=$?
test "$rc" = 3
python - <<'PY'
import json
p = json.load(open('/tmp/pacman-refused.json'))
assert p['exit_code'] == 3 and p['package_status'] == 'not_attempted'
assert p['read_only']
PY
python /tmp/pacman-state.py >/tmp/pacman-after
python - <<'PYSTATECHECK'
import json
before = json.load(open('/tmp/pacman-before'))
after = json.load(open('/tmp/pacman-after'))
changed = [p for p in before.keys() | after.keys() if before.get(p) != after.get(p)]
assert not changed, changed
PYSTATECHECK
# Remove metadata only in this disposable fixture, after the state comparison.
rm -f /var/lib/pacman/sync/*.db
rc=0
bash linux/pqc-check.sh --upgrade --json /tmp/pacman-missing.json || rc=$?
test "$rc" = 2
python - <<'PY'
import json
p = json.load(open('/tmp/pacman-missing.json'))
assert p['plan']['blocked']
assert p['plan']['metadata']['status'] == 'missing_or_inaccessible'
PY
