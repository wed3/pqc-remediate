"""Exercise the unchanged production CLI only in the designated disposable guest.

The operator supplies temporary administrator lab records through the existing
root-owned /etc mechanism. No record is generated or approved here. Synthetic
requests are refused. Returned receipts are untrusted until independently read.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time

from inputs import decode, read_file
from .archives import capture
from .collect import Recorder, guard
from .protocol import ROOT, canonical
from .operational import health, service_recovery, HOOK, HOOK_TEXT

ADMIN = Path('/etc/pqc-check-candidates.json')
WORK = Path('/opt/pqc/candidate-run')
CLI = './linux/pqc-check.sh'


def validate_request(request):
    if (not isinstance(request,dict) or not {'schema','synthetic','requested','lab_records'} <= request.keys()
            or set(request)-{'schema','synthetic','requested','lab_records','expected_before'}
            or type(request['schema']) is not int or request['schema'] != 2 or request['synthetic'] is not False
            or not isinstance(request['requested'],dict) or not request['requested']
            or not isinstance(request['lab_records'],list) or not request['lab_records']):
        raise ValueError('explicit nonsynthetic operator candidate request required')
    spec = importlib.util.spec_from_file_location('candidate_production_schema',ROOT/'linux/validate_evidence.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate(canonical(request['lab_records']).decode('ascii'))


def invoke(recorder, label, apply=False, answer='NO'):
    guard(recorder.experiment,privileged=True)
    if label not in {'initial-refusal','plan','decline','package-failure','apply','repeat','administrator-policy'}:
        raise ValueError('fixed guest CLI receipt label required')
    before_key, _ = recorder.inventory()
    target = WORK/(label+'.json')
    if target.exists() or target.is_symlink():
        raise ValueError('fresh CLI report path required')
    args = [CLI,'--upgrade']
    args += ['--json',str(target)]
    if apply:
        # Every token is a fixed repository path/option, never imported data.
        args += ['--apply']
        args = ['script','-qec',' '.join(args),'/dev/null']
    started = int(time.time())
    result = subprocess.run(args,input=answer+'\n',text=True,capture_output=True,timeout=600)
    if max(len(result.stdout),len(result.stderr)) > 256*1024:
        raise ValueError('CLI receipt output exceeded budget')
    raw = recorder.put(dict(schema=2,kind='command',experiment=recorder.experiment,operation='production_cli',
        argv=args,started=started,completed=int(time.time()),exit=result.returncode,
        stdout=result.stdout,stderr=result.stderr))
    report = decode(read_file(target,2*1024**2))
    if not isinstance(report,dict) or report.get('exit_code') != result.returncode:
        raise ValueError('CLI report/exit mismatch')
    after_key, _ = recorder.inventory()
    return dict(command=raw,report=recorder.put(report),before=before_key,after=after_key),report


def execute(recorder, request, signers):
    # Recorder construction checks DMI, cwd and assertions before this function.
    # Repeat the guard so this entrypoint cannot accept an unguarded recorder.
    guard(recorder.experiment,privileged=True)
    validate_request(request)
    if ADMIN.exists() or ADMIN.is_symlink() or WORK.exists() or WORK.is_symlink():
        raise ValueError('fresh guest without administrator lab evidence required')
    plan = capture(recorder,request['requested'],signers)
    if 'expected_before' in request and plan['before'] != request['expected_before']:
        raise ValueError('fresh guest does not match independently requested original full inventory')
    expected = {a['package']:dict(version=a['version'],sha256=a['sha256']) for a in plan['archives']}
    if any(r.get('transaction') != expected for r in request['lab_records']):
        raise ValueError('operator lab records do not match actual signed resolver closure')
    WORK.mkdir(mode=0o700)
    state_a=recorder.state('A')
    cases = {}
    pre_health = health(recorder)
    before_key, before = recorder.inventory()
    cases['initial_refusal'], refused = invoke(recorder,'initial-refusal')
    if refused['exit_code'] != 2 or not refused.get('plan',{}).get('blocked'):
        raise ValueError('missing-evidence refusal was not observed')
    descriptor = os.open(ADMIN,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(descriptor,'wb') as stream:
            stream.write(canonical(request['lab_records']))
        cases['plan'], approved = invoke(recorder,'plan')
        changes = approved.get('plan',{}).get('transaction',[])
        if (approved.get('plan',{}).get('blocked') or {c['package']:dict(version=c['after'],sha256=c.get('sha256'))
                for c in changes} != expected or any(c.get('authenticated') is not True
                or not c.get('maintenance') or any(m.get('eligible') is not True for m in c['maintenance']) for c in changes)):
            raise ValueError('production planner refused exact authenticated maintained transaction')
        cases['decline'], declined = invoke(recorder,'decline',True,'NO')
        if declined['exit_code'] != 3 or recorder.inventory()[1] != before:
            raise ValueError('declining changed packages or did not refuse')
        with HOOK.open('x') as stream:
            stream.write(HOOK_TEXT)
        try:
            package_fault = recorder.run('operational',['cat',str(HOOK)])
            cases['package_failure'], failed = invoke(recorder,'package-failure',True,'UPGRADE')
            if failed['exit_code'] != 3 or failed.get('package_status') != 'failed' or recorder.inventory()[1] != before:
                raise ValueError('package failure did not preserve original inventory')
        finally:
            HOOK.unlink()
        hook_removed = recorder.run('operational',['test','!','-e',str(HOOK)])
        cases['apply'], applied = invoke(recorder,'apply',True,'UPGRADE')
        after_key, after = recorder.inventory()
        if after != plan['after'] or applied.get('package_status') != 'installed':
            raise ValueError('production CLI did not install exact candidate closure')
        config = recorder.configuration()
        repeat_before=recorder.file_identity()
        cases['repeat'], repeated = invoke(recorder,'repeat',True,'UPGRADE')
        if recorder.inventory()[1] != after or recorder.configuration() != config:
            raise ValueError('production CLI repeat was not stable')
        repeat_proof=recorder.put(dict(schema=2,kind='repeat',before=repeat_before,
                                      after=recorder.file_identity(),inventory=recorder.inventory()[0]))
        recovery=service_recovery(recorder)
        return dict(schema=2,kind='production_cli_execution',experiment=recorder.experiment,
            plan=plan,cases=cases,before=before_key,after=after_key,
            installed_transaction=recorder.put(dict(schema=2,kind='installed_transaction',before=before_key,after=after_key)),
            scope=approved['plan']['scope'],apply_exit=applied['exit_code'],repeat_exit=repeated['exit_code'],
            pre_health=pre_health,post_health=health(recorder),package_fault=package_fault,hook_removed=hook_removed,
            recovery=recovery,repeat=repeat_proof,state_a=state_a,
            state_c=json.loads(recorder.objects[recovery])['state'])
    finally:
        # Remove only the exclusive file this execution created in its own guest.
        ADMIN.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment',required=True)
    parser.add_argument('--request',required=True,type=Path)
    parser.add_argument('--signer',action='append',required=True)
    args = parser.parse_args()
    recorder = Recorder(args.experiment)
    request = decode(read_file(args.request,2*1024**2))
    result = execute(recorder,request,args.signer)
    result['artifacts'] = recorder.artifacts
    import zipfile
    with Path('/opt/pqc/candidate-execution.zip').open('xb') as stream, zipfile.ZipFile(stream,'w') as archive:
        archive.writestr('execution.json',canonical(result))
        for key,data in sorted(recorder.objects.items()):
            archive.writestr('objects/'+key,data)


if __name__ == '__main__':
    main()
