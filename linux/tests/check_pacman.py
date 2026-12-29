"""Compare a read-only plan with native Arch queries; safe on the development host."""
import json
from pathlib import Path
import subprocess
import sys

report = json.loads(Path(sys.argv[1]).read_text())
assert report['backend'] == 'pacman' and report['read_only']
assert report['package_status'] == 'not_attempted'
plan = report['plan']
assert not plan['transaction'] and plan['transaction_simulation'] == 'unavailable'
assert not plan['blocked'], plan['blocked']
assert plan['metadata']['cache_only']
script = Path(__file__).resolve().parents[1] / 'pqc-check.sh'
source = script.read_text().split("<<'PYAPT'\n")[1].split('\nPYAPT')[0]
g = {'__name__': 'integration'}
sys.argv = ['-', str(script), 'audit', 'hybrid', '', '1', '0', 'test']
exec(compile(source, str(script), 'exec'), g)
installed_count = 0
for name, row in plan['packages'].items():
    actual = g['run']('pacman', '-Q', '--', name)
    if row['installed'] is None:
        assert actual is None, name
        continue
    installed_count += 1
    assert actual == name + ' ' + row['installed']['version'], name
    # Unqualified -Si prints multiple repositories in priority order.
    listing = g['run']('pacman', '-Si', '--', name)
    native = g['pacman_info'](listing.split('\n\n')[0] if listing else None)
    assert native == row['candidate'], (name, native, row['candidate'])
    assert not row['eligible']
    if native:
        assert row['comparison'] == g['pacman_compare'](native['version'], row['installed']['version'])
for left, right, expected in [('2:1.0-1', '1:99-9', 1), ('1.0-2', '1.0-1', 1),
                              ('1.0-1', '1.0-1', 0), ('1.0-1', '1.1-1', -1)]:
    assert g['pacman_compare'](left, right) == expected
assert installed_count
print('Arch native inventory, repository priority and vercmp checks passed:', installed_count, 'packages')
