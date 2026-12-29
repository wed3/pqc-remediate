#!/bin/bash
# Run only inside a disposable distribution container. Setup may install packages.
set -euo pipefail
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo "Disposable container required" >&2; exit 3; }
cd /src
manager=dnf
command -v dnf5 >/dev/null && manager=dnf5
"$manager" -y install python3 python3-rpm openssl openssh-clients openssh-server crypto-policies
# Populate metadata explicitly in the test fixture, never in the planner.
"$manager" -y makecache
cat >/tmp/dnf-state.py <<'PYSTATE'
import hashlib
import json
from pathlib import Path
state = {}
for root in ('/etc', '/var/cache/dnf', '/var/cache/libdnf5', '/var/lib/dnf',
             '/usr/lib/sysimage/rpm', '/var/lib/rpm', '/var/log'):
    for path in Path(root).rglob('*'):
        if path.is_symlink():
            state[str(path)] = str(path.readlink())
        elif path.is_file():
            state[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(state, sort_keys=True))
PYSTATE
python3 /tmp/dnf-state.py >/tmp/dnf-state-before
rpm -qa | sort >/tmp/rpm-before
run_plan() {
  local rc=0
  bash linux/pqc-check.sh --upgrade "$@" || rc=$?
  test "$rc" -le 2
}
python3 linux/tests/integration/applications.py
run_plan --dry-run --json /tmp/dnf-plan.json
python3 linux/tests/check_dnf.py /tmp/dnf-plan.json "$manager"
rc=0
bash linux/pqc-check.sh --upgrade --apply --json /tmp/dnf-refused.json || rc=$?
test "$rc" = 3
python3 - <<'PY'
import json
p = json.load(open('/tmp/dnf-refused.json'))
assert p['exit_code'] == 3 and p['package_status'] == 'not_attempted'
assert any('Automatic DNF transactions' in c['message'] for c in p['checks'])
PY
rpm -qa | sort >/tmp/rpm-after
python3 - <<'PYCOMPARE'
from pathlib import Path
assert Path('/tmp/rpm-before').read_bytes() == Path('/tmp/rpm-after').read_bytes()
PYCOMPARE
python3 /tmp/dnf-state.py >/tmp/dnf-state-after
python3 - <<'PYSTATECHECK'
import json
before = json.load(open('/tmp/dnf-state-before'))
after = json.load(open('/tmp/dnf-state-after'))
changed = [p for p in before.keys() | after.keys() if before.get(p) != after.get(p)]
assert not changed, changed
PYSTATECHECK
# Remove fixture metadata only after proving normal planning leaves it untouched.
rm -rf /var/cache/dnf /var/cache/libdnf5
rc=0
bash linux/pqc-check.sh --upgrade --json /tmp/dnf-missing.json || rc=$?
test "$rc" = 2
python3 - <<'PYMISSING'
import json
p = json.load(open('/tmp/dnf-missing.json'))
assert p['plan']['blocked']
assert p['plan']['metadata']['status'] == 'missing_or_inaccessible'
PYMISSING
