#!/usr/bin/env python3
"""Acquire fixed-name raw v2 artifacts as opaque bounded bytes. Never extract."""

import argparse
import hashlib
from pathlib import Path
import re

from github import api, read, REPO
from v2.protocol import canonical, MAX_TOTAL

WORKFLOWS = {'.github/workflows/'+n+'.yml' for n in
             ('vm-acceptance','compatibility-testing','evidence-reproduction')}
NAME = r'evidence-v2-(debian12|debian13|ubuntu2204|ubuntu2404|ubuntu2604)'


def select(run_id, get):
    if not re.fullmatch(r'[1-9][0-9]{0,19}', run_id):
        raise ValueError('invalid run ID')
    run = get('actions/runs/'+run_id)
    if (run['repository']['full_name'] != REPO or run['head_repository']['full_name'] != REPO
            or run['path'] not in WORKFLOWS or run['status'] != 'completed'
            or run['conclusion'] != 'success' or run['id'] != int(run_id)):
        raise ValueError('unexpected source workflow')
    listing = get(f'actions/runs/{run_id}/artifacts?per_page=100')
    if not 0 <= listing['total_count'] == len(listing['artifacts']) <= 32:
        raise ValueError('incomplete or excessive artifact listing')
    selected = [a for a in listing['artifacts'] if re.fullmatch(NAME,a['name'])]
    if (len({a['name'] for a in selected}) != len(selected)
            or len({a['id'] for a in selected}) != len(selected)
            or any(type(a['id']) is not int or a['id'] <= 0 or a['expired'] is not False
                   or a['workflow_run']['id'] != int(run_id)
                   or a['workflow_run']['head_sha'] != run['head_sha']
                   or type(a['size_in_bytes']) is not int
                   or not 0 < a['size_in_bytes'] <= MAX_TOTAL for a in selected)
            or sum(a['size_in_bytes'] for a in selected) > MAX_TOTAL):
        raise ValueError('unavailable or mismatched raw artifacts')
    return selected


def latest(get):
    listing = get('actions/workflows/vm-acceptance.yml/runs?branch=main&status=success&per_page=10')
    if not isinstance(listing['workflow_runs'],list) or len(listing['workflow_runs']) > 10:
        raise ValueError('invalid recent-run listing')
    for run in listing['workflow_runs']:
        if run['head_branch'] != 'main':
            raise ValueError('unexpected branch in main run listing')
        run_id = str(run['id'])
        if select(run_id,get):
            return run_id
    return None


def acquire(output, run_id=None, get=api, download=read):
    run_id = run_id or latest(get)
    selected = select(run_id,get) if run_id else []
    if run_id is not None and not selected:
        raise ValueError('requested workflow has no raw v2 observations')
    output = Path(output).absolute()
    if output.exists() or any(p.is_symlink() for p in (output,*output.parents)):
        raise ValueError('output must be fresh and contain no symlinks')
    output.mkdir(parents=True,mode=0o700)
    files = []
    for artifact in sorted(selected,key=lambda a:a['id']):
        size = artifact['size_in_bytes']
        data = download(f'actions/artifacts/{artifact["id"]}/zip',size)
        sha = hashlib.sha256(data).hexdigest()
        if len(data) != size or artifact['digest'] != 'sha256:'+sha:
            raise ValueError('raw artifact size or digest mismatch')
        with (output/(str(artifact['id'])+'.zip')).open('xb') as stream:
            stream.write(data)
        files.append(dict(id=artifact['id'],sha256=sha,size=size))
    result = dict(schema=2,status='acquired_untrusted' if files else 'no_recent_main_v2_observations',
                  source_run=run_id,artifacts=files,production_authorized=False)
    with (output/'acquisition.json').open('xb') as stream:
        stream.write(canonical(result)+b'\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run')
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    try:
        acquire(args.output,args.run)
    except (ValueError,OSError,KeyError,TypeError):
        parser.exit(2,'raw v2 acquisition rejected; no review conclusions produced\n')
