"""Persistent guarded guest measurements across controller-managed VM overlays.

Checkpoints use ordinary bounded v2 bundles with explicit unmeasured objects.
No checkpoint or incomplete capture is an installation authorization.
"""

import argparse
import copy
import json
import os
from pathlib import Path
import re
import time
import zipfile

from inputs import decode, read_file
from .bundle import Bundle
from .collect import Recorder, guard, distribution_identity
from .execute import execute, validate_request
from .operational import health
from .protocol import ROOT, canonical, digest, validate

CHECKPOINT=Path('/opt/pqc/v2-session.zip')


def allowed_config(path):
    return (re.fullmatch(r'/(?:etc/ssh/(?:ssh_config|sshd_config|(?:ssh|sshd)_config\.d/[a-zA-Z0-9_.-]+\.conf)|'
                        r'etc/nginx/(?:nginx\.conf|conf\.d/[a-zA-Z0-9_.-]+\.conf|sites-enabled/[a-zA-Z0-9_.-]+)|root/\.ssh/config)',path)
            and '..' not in path.split('/') and not Path(path).is_symlink())


def export_profile(recorder):
    guard(recorder.experiment,privileged=True)
    paths=json.loads(recorder.objects[recorder.configuration()])
    if len(paths)>256 or any(not allowed_config(path) for path in paths):
        raise ValueError('unsupported counterfactual configuration scope')
    return recorder.put({path:recorder.put_bytes(read_file(Path(path),256*1024),'text/plain') for path in paths})


def apply_profile(recorder,reference):
    guard(recorder.experiment,privileged=True)
    desired=json.loads(recorder.objects[reference])
    current=json.loads(recorder.objects[recorder.configuration()])
    if (not isinstance(desired,dict) or len(desired)>256
            or any(not allowed_config(path) for path in desired.keys()|current.keys())):
        raise ValueError('counterfactual profile path rejected')
    for path in current.keys()-desired.keys():
        Path(path).unlink()
    for path,key in desired.items():
        data=recorder.objects[key]
        if len(data)>256*1024 or digest_bytes(data)!=key:
            raise ValueError('counterfactual profile integrity failed')
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o644)
        with os.fdopen(descriptor,'wb') as stream:
            stream.write(data)
    for args in (['sshd','-t'],['nginx','-t'],['systemctl','restart','ssh','nginx']):
        recorder.run('operational',args)


def digest_bytes(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def save(recorder,record,data):
    guard(recorder.experiment,privileged=True)
    record['identity']['completed']=int(time.time())
    record['acceptance']['cli']=recorder.put(dict(schema=2,kind='capture_checkpoint',data=data))
    record['artifacts']=recorder.artifacts
    validate(record)
    temporary=CHECKPOINT.with_suffix('.new')
    with temporary.open('xb') as stream,zipfile.ZipFile(stream,'w') as zipped:
        zipped.writestr('manifest.json',canonical(record))
        for key,value in sorted(recorder.objects.items()):
            zipped.writestr('objects/'+key,value)
    temporary.replace(CHECKPOINT)


def load(experiment):
    guard(experiment,privileged=True)
    bundle=Bundle(CHECKPOINT)
    try:
        bundle.verify_all()
        if bundle.manifest['identity']['experiment'] != experiment:
            raise ValueError('checkpoint belongs to another guest')
        checkpoint=bundle.json(bundle.manifest['acceptance']['cli'])
        if set(checkpoint) != {'schema','kind','data'} or checkpoint['schema']!=2 or checkpoint['kind']!='capture_checkpoint':
            raise ValueError('not a resumable measurement checkpoint')
        recorder=Recorder(experiment)
        recorder.started=bundle.manifest['identity']['started']
        recorder.objects={key:bundle.read(key) for key in bundle.manifest['artifacts']}
        recorder.artifacts=copy.deepcopy(bundle.manifest['artifacts'])
        return recorder,copy.deepcopy(bundle.manifest),checkpoint['data']
    finally:
        bundle.close()


def ingest(recorder,payload):
    if set(payload) != {'artifacts','objects'} or set(payload['artifacts']) != set(payload['objects']):
        raise ValueError('invalid controller receipt set')
    for key,value in payload['objects'].items():
        media=payload['artifacts'][key]['media']
        if media=='application/json':
            actual=recorder.put(value)
        else:
            import base64
            actual=recorder.put_bytes(base64.b64decode(value,validate=True),media)
        if actual!=key or recorder.artifacts[key]!=payload['artifacts'][key]:
            raise ValueError('controller receipt object mismatch')


def initialize(experiment,metadata,request):
    guard(experiment,privileged=True)
    if CHECKPOINT.exists() or CHECKPOINT.is_symlink():
        raise ValueError('fresh collection checkpoint required')
    validate_request(request)
    recorder=Recorder(experiment)
    recorder.started=metadata['started']
    recorder.run('operational',['systemctl','restart','ssh','nginx'])
    distro,release,architecture=distribution_identity()
    inventory,before=recorder.inventory()
    missing=lambda name:recorder.put(dict(schema=2,kind='unmeasured',requirement=name))
    policy=json.loads((ROOT/'compatibility/distributions.json').read_text())
    config=recorder.configuration()
    identity=dict(repository='wed3/pqc-remediate',commit=metadata['commit'],workflow=metadata['workflow'],
        run=metadata['run'],attempt=metadata['attempt'],job=metadata['job'],experiment=experiment,
        measurement_code=metadata['code'],policy=digest(policy),started=recorder.started,
        completed=int(time.time()),expires=recorder.started+30*86400)
    record=dict(schema=2,kind='untrusted_observation',production_authorized=False,synthetic=False,identity=identity,
        environment=dict(distro=distro,release=release,architecture=architecture,image=metadata['image'],
            baseline='cloud',execution=metadata['execution'],inventory=before,configuration=config,
            services={n:v for n,v in before.items() if n.split(':')[0] in ('openssh-client','openssh-server','openssl','nginx')}),
        transaction=dict(before=before,after=before,requested=[],archives=[],baseline_archives=[],
            resolver=missing('candidate not executed'),actual=missing('candidate not executed'),runtime=missing('per-state runtimes')),
        states={p:missing('state '+p) for p in 'ABCD'},
        acceptance={n:missing(n) for n in ('pre_health','post_health','continuity','fresh_connections','reboot','repeat',
            'rollback','recovery','snapshot','administrator_policy','cli','interoperability')},
        repositories=[],reproduction_of=metadata.get('reproduction_of'),artifacts=recorder.artifacts)
    data=dict(request=request,profile_a=export_profile(recorder),boot_before=recorder.run('operational',
        ['cat','/proc/sys/kernel/random/boot_id']),initial_inventory=inventory,metadata=metadata)
    save(recorder,record,data)


def candidate(experiment,signers):
    recorder,record,data=load(experiment)
    execution=execute(recorder,data['request'],signers)
    data['execution']=recorder.put(execution)
    data['profile_c']=export_profile(recorder)
    plan=execution['plan']
    record['transaction'].update({key:plan[key] for key in ('before','after','requested','archives','baseline_archives','resolver')})
    record['transaction']['actual']=execution['installed_transaction']
    record['environment']['inventory']=plan['before']
    record['repositories']=plan['repositories']
    record['states']['A']=execution['state_a']
    record['states']['C']=execution['state_c']
    record['environment']['configuration']=json.loads(recorder.objects[execution['state_a']])['configuration']
    record['environment']['provisioning']=recorder.put(dict(schema=2,kind='provisioning',experiment=experiment,
        started=plan['started'],completed=plan['completed'],image=record['environment']['image'],
        inventory=plan['inventory'],archives=plan['provisioning_archives']))
    for key in ('pre_health','post_health','repeat','recovery'):
        record['acceptance'][key]=execution[key]
    state=json.loads(recorder.objects[execution['state_c']])
    record['acceptance']['fresh_connections']=recorder.put(dict(schema=2,kind='fresh_connections',
        ssh=state['ssh']['default'],tls=state['tls']['default']))
    save(recorder,record,data)


def rebooted(experiment):
    recorder,record,data=load(experiment)
    state=recorder.state('C')
    observed=json.loads(recorder.objects[state])
    record['acceptance']['reboot']=recorder.put(dict(schema=2,kind='reboot',before=data['boot_before'],
        after=recorder.run('operational',['cat','/proc/sys/kernel/random/boot_id']),
        inventory=observed['inventory'],configuration=observed['configuration'],health=health(recorder),
        ssh=observed['ssh']['default'],tls=observed['tls']['default']))
    save(recorder,record,data)


def rollback(experiment):
    recorder,record,data=load(experiment)
    command=recorder.run('production_cli',['./linux/pqc-check.sh','--rollback','--json',
                                          '/opt/pqc/candidate-run/rollback.json'])
    state=recorder.state('B')
    observed=json.loads(recorder.objects[state])
    record['states']['B']=state
    record['acceptance']['rollback']=recorder.put(dict(schema=2,kind='rollback',command=command,
        inventory=observed['inventory'],configuration=observed['configuration'],health=health(recorder),
        ssh=observed['ssh']['default'],tls=observed['tls']['default']))
    save(recorder,record,data)


def counterfactual(experiment,supplement):
    recorder,record,data=load(experiment)
    ingest(recorder,supplement['receipts'])
    record['acceptance']['continuity']=supplement['continuity']
    record['acceptance']['snapshot']=recorder.put(dict(schema=2,kind='snapshot',disk=supplement['disk'],
        image=supplement['image'],inventory=recorder.inventory()[0],configuration=recorder.configuration()))
    apply_profile(recorder,data['profile_c'])
    record['states']['D']=recorder.state('D')
    save(recorder,record,data)


def finish(experiment,supplement):
    recorder,record,data=load(experiment)
    ingest(recorder,supplement['receipts'])
    record['acceptance']['interoperability']=supplement['interoperability']
    record['acceptance']['administrator_policy']=supplement['administrator_policy']
    record['acceptance']['cli']=data['execution']
    record['identity']['completed']=int(time.time())
    record['artifacts']=recorder.artifacts
    validate(record)
    target=Path('/opt/pqc/v2-candidate.zip')
    with target.open('xb') as stream,zipfile.ZipFile(stream,'w') as zipped:
        zipped.writestr('manifest.json',canonical(record))
        for key,value in sorted(recorder.objects.items()):
            zipped.writestr('objects/'+key,value)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment',required=True)
    parser.add_argument('--phase',choices=('init','candidate','reboot','rollback','counterfactual','finish'),required=True)
    parser.add_argument('--signer',action='append',default=[])
    args=parser.parse_args()
    guard(args.experiment,privileged=True)
    if args.phase=='init':
        initialize(args.experiment,decode(read_file(Path('/opt/pqc/session-metadata.json'),2*1024**2)),
                   decode(read_file(Path('/opt/pqc/candidate-request.json'),2*1024**2)))
    elif args.phase=='candidate':
        candidate(args.experiment,args.signer)
    elif args.phase=='reboot':
        rebooted(args.experiment)
    elif args.phase=='rollback':
        rollback(args.experiment)
    else:
        supplement=decode(read_file(Path('/opt/pqc/session-supplement.json'),2*1024**2))
        (counterfactual if args.phase=='counterfactual' else finish)(args.experiment,supplement)


if __name__=='__main__':
    main()
