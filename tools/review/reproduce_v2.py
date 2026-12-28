#!/usr/bin/env python3
"""Execute exact independently verified v2 candidates in a separate fresh guest.

Execution receipts alone are never relabelled as complete v2 reproduction. A
complete returned immutable v2 bundle must pass the ordinary matching/verifiers.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import time

from v2.bundle import Bundle
from v2.protocol import ROOT, canonical, digest
from v2.qualification import prerequisites, _records
from v2.qualification import measurement_requirements
from v2.reproduction import compare
from inputs import decode, read_file

DISTROS = {('ubuntu','jammy'):'ubuntu2204',('ubuntu','noble'):'ubuntu2404',('ubuntu','resolute'):'ubuntu2604',
           ('debian','bookworm'):'debian12',('debian','trixie'):'debian13'}


def request(source,now,signers,policy,current_commit,current_run):
    record=source.manifest
    if (record['synthetic'] or record['reproduction_of'] is not None or record['identity']['run']==current_run
            or record['identity']['commit'] != current_commit):
        raise ValueError('fresh same-implementation nonsynthetic source required')
    measured=prerequisites(source,now,signers,policy)
    return dict(schema=2,synthetic=False,requested={n:record['transaction']['after'][n]
        for n in record['transaction']['requested']},lab_records=_records(source,measured),
        expected_before=record['transaction']['before'])


def execute(source,output,signers,now,policy,run=subprocess.run):
    if (os.getenv('GITHUB_ACTIONS') != 'true' or os.getuid()==0
            or not re.fullmatch(r'[1-9][0-9]{0,19}',os.getenv('GITHUB_RUN_ID',''))):
        raise RuntimeError('unprivileged disposable Actions reproduction runner required')
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    candidate=request(source,now,signers,policy,commit,os.environ['GITHUB_RUN_ID'])
    output=Path(output).absolute()
    if output.exists() or any(p.is_symlink() for p in (output,*output.parents)):
        raise ValueError('fresh private reproduction output required')
    output.mkdir(parents=True,mode=0o700)
    path=output/'operator-request.json'
    path.write_bytes(canonical(candidate))
    env=source.manifest['environment']
    # No GH token or ambient cloud/SSH credentials reach VM setup or guests.
    environment={k:v for k,v in os.environ.items() if k in ('PATH','HOME','USER','LANG','LC_ALL','TMPDIR',
        'CI','GITHUB_ACTIONS','GITHUB_SHA','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT')}
    environment['PQC_VM_STATE']=str(output/'guest-state')
    command=['python3','-B',str(ROOT/'linux/tests/vm/host.py'),'--distro',DISTROS[env['distro'],env['release']],
        '--scenario','smoke','--candidate-request',str(path),'--expected-image-sha256',env['image']['sha256']]
    for signer in signers:
        command.extend(['--signer',signer])
    process=run(command,env=environment,cwd=ROOT,timeout=5400,check=False)
    # These are actual CLI execution receipts, not four-state/reboot/snapshot or
    # independent endpoint attestations. Never manufacture those missing data.
    result=dict(schema=2,source=digest(source.manifest),source_run=source.manifest['identity']['run'],
        run=os.environ['GITHUB_RUN_ID'],state='execution_failed' if process.returncode else 'incomplete_reproduction_capture',
        production_authorized=False,proposals=[],findings=[
            'full returned v2 observation with independently captured counterfactual states, lifecycle and endpoint receipts required'])
    (output/'reproduction.json').write_bytes(canonical(result)+b'\n')
    captures=list((output/'guest-state/reports').glob('guest-*/v2/manifest.json'))
    if process.returncode == 0 and captures:
        if len(captures) != 1:
            raise ValueError('exactly one fresh candidate reproduction capture required')
        manifest=captures[0]
        if any(p.is_symlink() for p in (manifest,*manifest.parents)):
            raise ValueError('symlink in reproduction capture')
        record=decode(read_file(manifest,2*1024**2))
        from v2.protocol import validate, MAX_TOTAL
        validate(record)
        if (record['identity']['run'] != os.environ['GITHUB_RUN_ID']
                or record['reproduction_of'] != digest(source.manifest)
                or record['identity']['workflow'] != '.github/workflows/evidence-reproduction.yml'
                or sum(a['size'] for a in record['artifacts'].values()) > MAX_TOTAL):
            raise ValueError('returned reproduction execution identity differs')
        import zipfile
        target=output/'pending-reproduction.zip'
        with target.open('xb') as stream,zipfile.ZipFile(stream,'w') as zipped:
            zipped.writestr('manifest.json',canonical(record))
            for key,a in sorted(record['artifacts'].items()):
                zipped.writestr('objects/'+key,read_file(manifest.parent/'objects'/key,a['size']))
        peer=Bundle(target)
        try:
            measurement_requirements(peer,int(time.time()),signers,policy)
            matched=compare(source,peer)
            if not matched['matches']:
                raise ValueError('returned complete v2 reproduction conflicts or differs')
            result.update(state='awaiting_independent_artifact_provenance',observation=digest(record),findings=[
                'separate completed-run artifact digest/job/workflow provenance must be checked after upload'])
        finally:
            peer.close()
        (output/'reproduction.json').write_bytes(canonical(result)+b'\n')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-bundle',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--signer',action='append',required=True)
    args=parser.parse_args()
    source=Bundle(args.source_bundle)
    try:
        policy=json.loads((ROOT/'compatibility/distributions.json').read_text())
        execute(source,args.output,args.signer,int(time.time()),policy)
    finally:
        source.close()


if __name__=='__main__':
    main()
