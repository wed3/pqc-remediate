"""Assertions against real distro tools, called by the container integration test."""
import json
import subprocess
import tempfile
from pathlib import Path
import sys

report = json.load(open(sys.argv[1]))
expected = 'dnf5' if sys.argv[2] == 'dnf5' else 'dnf4'
assert report['backend'] == expected, report
assert report['package_status'] == 'not_attempted'
plan = report['plan']
assert not plan['transaction'] and plan['transaction_simulation'] == 'unavailable'
assert not plan['blocked'], plan['blocked']
assert plan['metadata']['cache_only']
assert plan['crypto_policy']['effects'] == 'unknown'
for name in ('openssl', 'openssl-libs', 'openssh-clients'):
    rows = [v for v in plan['packages'].values() if v['installed'] and v['installed']['name'] == name]
    assert rows, name
    for row in rows:
        installed = row['installed']
        actual = subprocess.check_output(['rpm', '-q', '--qf', '%{EPOCHNUM}:%{VERSION}-%{RELEASE}',
                                          name + '.' + installed['architecture']], text=True)
        assert installed['evr'] == actual
        assert row['candidate_capability'] in (None, 'unverified')
print('DNF integration passed:', expected)
# Exercise real cached output parsing and librpm comparison, including epochs.
source = Path('/src/linux/pqc-check.sh').read_text().split("<<'PYAPT'\n")[1].split('\nPYAPT')[0]
g = {'__name__': 'integration'}
sys.argv = ['-', '/src/linux/pqc-check.sh', 'audit', 'hybrid', '', '1', '0', 'test']
exec(compile(source, '/src/linux/pqc-check.sh', 'exec'), g)
with tempfile.TemporaryDirectory() as scratch:
    candidates = g['dnf_query']('dnf5' if expected == 'dnf5' else 'dnf',
                                 expected, scratch, ['openssl'])
assert candidates, 'expected real cached openssl candidates'
for candidate in candidates:
    assert candidate['origin'] and '%{' not in candidate['origin']
    older = dict(candidate, epoch=str(max(0, int(candidate['epoch']) - 1)), version='0')
    assert g['rpm_compare'](candidate, older) > 0
