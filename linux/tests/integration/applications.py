"""Native passive inventory smoke check within existing disposable containers."""
import json
from pathlib import Path
import subprocess
import tempfile

assert Path('/.dockerenv').exists() or Path('/run/.containerenv').exists()
with tempfile.TemporaryDirectory() as tmp:
    output = Path(tmp) / 'applications.json'
    run = subprocess.run(['bash', 'linux/pqc-check.sh', '--applications', '--quiet', '--json', str(output)],
                         text=True, capture_output=True, timeout=60)
    assert run.returncode == 1, run.stderr
    report = json.loads(output.read_text())
    assert report['mode'] == 'applications' and report['read_only']
    assert report['negotiations'] == [] and report['summary']['fixes'] == 0
    rows = {row['id']: row for row in report['applications']}
    for name in ('ssh_client', 'ssh_server'):
        row = rows[name]
        assert row['installed'] is True, row
        assert row['version'] or any('Version query:' in x for x in row['limitations']), row
        assert row['owning_packages'], row
        assert row['observed_negotiation'] == 'unknown'
        assert row['negotiation_status'] == 'not_tested'
        assert row['authentication_security'] == 'unknown'
    assert report['application_summary']['observed_hybrid'] == 0
print('Passive application inventory: native SSH discovery and unknown negotiation passed')
