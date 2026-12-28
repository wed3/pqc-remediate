"""Bind a v2 bundle to independently fetched GitHub run, attempt, job and artifact."""

import re
import subprocess

from github import api
from provenance import check as legacy_check
from .protocol import ROOT, digest


MEASUREMENT_ROOTS = ('tools/compatibility/', 'tools/discovery/', 'tools/review/v2/',
                     'linux/tests/vm/', 'compatibility/schemas/')
MEASUREMENT_FILES = ('linux/pqc-check.sh', 'linux/pqc-ssh-client.py',
                     'compatibility/evidence-v2.schema.json')


def code_identity(commit):
    """Hash reviewed Git blobs as data; never check out or execute source code."""
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('invalid source commit')
    result = subprocess.run(['git', 'ls-tree', '-rz', '--full-tree', commit], cwd=ROOT,
                            check=True, capture_output=True, timeout=15)
    if len(result.stdout) > 2*1024**2:
        raise ValueError('oversized source tree')
    identities = {}
    for row in result.stdout.split(b'\0'):
        if not row:
            continue
        metadata, path = row.decode('utf-8').split('\t', 1)
        mode, kind, blob = metadata.split()
        if not (path in MEASUREMENT_FILES or path.startswith(MEASUREMENT_ROOTS)):
            continue
        if kind != 'blob' or mode not in ('100644', '100755'):
            raise ValueError('unsupported measurement source')
        # Blob IDs provide immutable source identity under the repository's Git
        # object model; SHA256 additionally binds the bytes for this protocol.
        result = subprocess.run(['git', 'cat-file', 'blob', blob], cwd=ROOT,
                                check=True, capture_output=True, timeout=10)
        if len(result.stdout) > 2*1024**2 or len(identities) >= 128:
            raise ValueError('measurement source budget exceeded')
        import hashlib
        identities[path] = hashlib.sha256(result.stdout).hexdigest()
    if not all(path in identities for path in MEASUREMENT_FILES):
        raise ValueError('source implementation incomplete')
    return digest(identities)


def check(record, archive, get=api):
    identity = record['identity']
    # Reuse the original immutable repository/ref/artifact API checks. No imported
    # metadata is substituted for independently fetched responses.
    view = dict(commit=identity['commit'], workflow=identity['run'],
                run_attempt=identity['attempt'], timestamp=identity['completed'])
    if record['reproduction_of'] is not None:
        # A v2 reproduction names a source manifest digest, not a legacy run ID.
        # The source-run relation needs a separate independently verified bundle.
        return ['v2 reproduction source-run binding not implemented']
    missing = legacy_check(view, archive, get)
    try:
        run = get('actions/runs/'+identity['run'])
        jobs = get(f"actions/runs/{identity['run']}/attempts/{identity['attempt']}/jobs?per_page=100")
        if (run['path'] != identity['workflow']
                or not any(j['id'] == identity['job'] for j in jobs['jobs'])
                or code_identity(identity['commit']) != identity['measurement_code']):
            missing.append('v2 source/workflow/job identity failed')
    except (KeyError, TypeError, ValueError, OSError, UnicodeError, subprocess.SubprocessError):
        missing.append('v2 source/workflow/job identity unavailable')
    return missing
