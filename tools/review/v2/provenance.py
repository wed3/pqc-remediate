"""Bind a v2 bundle to independently fetched GitHub run, attempt, job and artifact."""

import re
import subprocess

from github import api
from provenance import timestamp
from github import REPO
from .protocol import ROOT, digest


MEASUREMENT_ROOTS = ('tools/compatibility/', 'tools/discovery/', 'tools/review/v2/',
                     'linux/tests/vm/', 'compatibility/schemas/')
MEASUREMENT_FILES = ('linux/pqc-check.sh', 'linux/pqc-ssh-client.py',
                     'linux/validate_evidence.py', 'linux/evidence.schema.json',
                     '.github/workflows/vm-acceptance.yml', '.github/workflows/compatibility-testing.yml',
                     '.github/workflows/evidence-reproduction.yml',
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
    if not archive or not re.fullmatch(r'[1-9][0-9]{0,19}\.zip', archive['name']):
        return ['original bundle must be named with its independently checked artifact ID']
    try:
        run = get('actions/runs/'+identity['run'])
        artifact = get('actions/artifacts/'+archive['name'][:-4])
        jobs = get(f"actions/runs/{identity['run']}/attempts/{identity['attempt']}/jobs?per_page=100")
        workflow = identity['workflow']
        expected = {'.github/workflows/compatibility-testing.yml': 'laboratory (',
                    '.github/workflows/evidence-reproduction.yml': 'reproduce',
                    '.github/workflows/vm-acceptance.yml': 'virtual ('}
        job = next(j for j in jobs['jobs'] if j['id'] == identity['job'])
        distro = record['environment']['distro']
        release = record['environment']['release']
        label = {('ubuntu','jammy'):'ubuntu2204',('ubuntu','noble'):'ubuntu2404',('ubuntu','resolute'):'ubuntu2604',
                 ('debian','bookworm'):'debian12',('debian','trixie'):'debian13'}[distro,release]
        expected_job = {'.github/workflows/vm-acceptance.yml':'virtual ('+label+')',
                        '.github/workflows/compatibility-testing.yml':
                            'laboratory ('+distro+', '+release+', '+record['environment']['architecture']+')',
                        '.github/workflows/evidence-reproduction.yml':'reproduce'}[workflow]
        valid = (
            run['repository']['full_name'] == run['head_repository']['full_name'] == REPO
            and run['head_branch'] == 'main'
            and run['path'] == workflow and workflow in expected
            and run['event'] in ('schedule', 'workflow_dispatch', 'push')
            and run['head_sha'] == identity['commit']
            and run['run_attempt'] == identity['attempt']
            and run['status'] == 'completed' and run['conclusion'] == 'success'
            and timestamp(run['run_started_at']) <= identity['started'] <= identity['completed']
            <= timestamp(artifact['created_at']) <= timestamp(run['updated_at'])
            and artifact['workflow_run']['id'] == int(identity['run'])
            and artifact['workflow_run']['head_sha'] == identity['commit']
            and artifact['name'] == 'evidence-v2-'+label
            and artifact['expired'] is False
            and artifact['digest'] == 'sha256:'+archive['sha256']
            and 0 < jobs['total_count'] == len(jobs['jobs']) <= 100
            and all(j['conclusion'] == 'success' and j['status'] == 'completed'
                    and j['run_id'] == int(identity['run']) and j['head_sha'] == identity['commit']
                    for j in jobs['jobs'])
            and job['name'] == expected_job
            and timestamp(job['started_at']) <= identity['started']
            <= identity['completed'] <= timestamp(job['completed_at'])
            and (workflow == '.github/workflows/evidence-reproduction.yml')
                == (record['reproduction_of'] is not None)
            and code_identity(identity['commit']) == identity['measurement_code'])
        return [] if valid else ['v2 repository/workflow/ref/commit/attempt/job/archive/source binding failed']
    except (KeyError, TypeError, ValueError, OSError, UnicodeError, StopIteration, subprocess.SubprocessError):
        return ['v2 provenance unavailable or incomplete']
