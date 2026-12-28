"""Complete synthetic verifier path. No synthetic observation is promotable.

Network provenance is supplied by a fake GitHub API boundary. Ordinary tests
mock the signature boundary; SignedOrigin additionally runs real signing/gpgv.
The isolated consumer uses the existing in-memory APT provider, never host APT.
"""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

from test_v2 import POLICY
from test_v2_acceptance import cli_receipts
from test_v2_interoperability import endpoint_receipts
from test_v2_provisioning import provisioned
from v2.bundle import Bundle
from v2.measurements import COMMANDS
from v2.operational import HEALTH
from v2.protocol import Objects, canonical, digest
from v2.provenance import code_identity
from v2.qualification import qualify, _records, IMAGES


def complete(directory,epoch,run,experiment,policy=POLICY,signer=None,snapshot_epoch=None,signers=None):
    snapshot_epoch = snapshot_epoch or epoch-1000
    record,put,provision,metadata = provisioned(directory,epoch,run,experiment,signer,
        snapshot_epoch=snapshot_epoch,historical_expires=snapshot_epoch+86400)
    record['identity']['policy'] = digest(policy)
    # Generate an upstream synthetic repository, then use the real collector
    # to fetch, decompress, verify and retain every archive into a fresh store.
    from v2.collect import Recorder
    from v2.archives import Collector
    import contextlib
    import lzma
    root=Path(directory)
    retained=Recorder.__new__(Recorder)
    retained.objects,retained.artifacts={},{}
    collector=Collector(retained,policy,'ubuntu','noble','amd64',signers or ['A'*40])
    references=[provision['archives'][0]['repository'],record['transaction']['archives'][0]['repository']]
    phase={'index':0}
    downloads=[]
    def fetch(url,target,limit):
        descriptor=json.loads((root/references[phase['index']]).read_bytes())
        index=next(iter(descriptor['indexes'].values()))
        if url.endswith('/InRelease'):
            data=(root/descriptor['inrelease']).read_bytes()
        elif url.endswith('/Packages.xz'):
            data=lzma.compress((root/index).read_bytes())
        else:
            paragraph=next(p for p in (root/index).read_text().split('\n\n') if 'Filename: '+url.split('/ubuntu/')[-1]+'\n' in p+'\n')
            key=next(line.split(': ',1)[1] for line in paragraph.splitlines() if line.startswith('SHA256: '))
            data=(root/key).read_bytes()
            downloads.append(key)
        if len(data)>limit:
            raise ValueError('synthetic transport exceeded real collector budget')
        target.write_bytes(data)
    signature_context=(contextlib.nullcontext() if signer else patch('v2.archives.signed_release',
        side_effect=lambda data,*args:metadata[data]))
    with signature_context,patch('v2.archives.fetch',side_effect=fetch),patch('v2.archives.time.time',return_value=epoch-50):
        collector.repository('-updates')
        originals=collector.retain(record['transaction']['before'])
        phase['index']=1
        collector.repository('-updates')
        candidates=collector.retain({a['package']:a['version'] for a in record['transaction']['archives']})
    assert sorted(originals,key=lambda a:a['package'])==sorted(provision['archives'],key=lambda a:a['package'])
    assert candidates==record['transaction']['archives'] and len(downloads)==len(originals)+len(candidates)
    provision['archives']=originals
    for key,data in retained.objects.items():
        (root/key).write_bytes(data)
    record['artifacts'].update(retained.artifacts)
    def cmd(operation,argv,stdout='',stderr='',exit=0,when=None,end=None):
        when = epoch-5 if when is None else when
        return put(dict(schema=2,kind='command',operation=operation,experiment=experiment,
            argv=argv,started=when,completed=when if end is None else end,exit=exit,stdout=stdout,stderr=stderr))
    image_hash = hashlib.sha256(b'SYNTHETIC QCOW IMAGE, NEVER BOOTED').hexdigest()
    base,name = IMAGES['ubuntu','noble']
    record['environment']['image'].update(source=base+name,sha256=image_hash)
    provision['image'] = record['environment']['image']
    record['environment']['provisioning'] = put(provision)
    original_config=put({'/etc/ssh/ssh_config':hashlib.sha256(b'Host *\n').hexdigest(),
        '/etc/ssh/sshd_config':hashlib.sha256(b'LogLevel INFO\n').hexdigest(),
        '/etc/nginx/nginx.conf':hashlib.sha256(b'events {}\n').hexdigest()})
    candidate_config=put({'/etc/ssh/ssh_config':hashlib.sha256(b'Host *\n').hexdigest(),
        '/etc/ssh/sshd_config':hashlib.sha256(b'LogLevel VERBOSE\n').hexdigest(),
        '/etc/nginx/nginx.conf':hashlib.sha256(b'events {}\n').hexdigest()})
    record['environment']['configuration']=original_config
    for phase in 'ABCD':
        state=json.loads((root/record['states'][phase]).read_bytes())
        state['configuration']=original_config if phase in 'AB' else candidate_config
        record['states'][phase]=put(state)
    execution = cli_receipts(record,put,epoch)
    state_c = json.loads((Path(directory)/record['states']['C']).read_bytes())
    before = record['environment']['configuration']
    after = state_c['configuration']
    def inventory(packages,when=None):
        return cmd('inventory',list(COMMANDS['inventory']),''.join(f'{n}\t{v}\tinstalled\n' for n,v in packages.items()),when=when)
    old = inventory(record['transaction']['before'])
    installed = inventory(record['transaction']['after'])
    def health():
        return put(dict(schema=2,kind='service_health',commands={n:cmd('operational',args,
            'active\n' if n in ('ssh_active','nginx_active') else '') for n,args in HEALTH.items()}))
    def fresh(phase='C'):
        state = json.loads((Path(directory)/record['states'][phase]).read_bytes())
        result = {}
        for protocol in ('ssh','tls'):
            raw = json.loads((Path(directory)/state[protocol]['default']).read_bytes())
            raw.update(started=epoch-2,completed=epoch-1)
            result[protocol] = put(raw)
        return result
    record['acceptance']['fresh_connections'] = put(dict(schema=2,kind='fresh_connections',**fresh()))
    record['acceptance']['continuity'] = put(dict(schema=2,kind='continuity',command=cmd('ssh_endpoint',
        ['ssh','-vv','-oStrictHostKeyChecking=yes','-oBatchMode=yes','tester@127.0.0.1',
         "printf 'pqc-before\\n'; read line; printf 'pqc-after\\n'"],
        'pqc-before\npqc-after\n','Authenticated to guest\nExit status 0\n',when=epoch-30,end=epoch-10)))
    record['acceptance']['reboot'] = put(dict(schema=2,kind='reboot',
        before=cmd('operational',['cat','/proc/sys/kernel/random/boot_id'],'11111111-1111-1111-1111-111111111111\n',when=epoch-20),
        after=cmd('operational',['cat','/proc/sys/kernel/random/boot_id'],'22222222-2222-2222-2222-222222222222\n',when=epoch-12),
        inventory=installed,configuration=after,health=health(),**fresh()))
    names=sorted(json.loads((Path(directory)/after).read_bytes()))
    stats = cmd('operational',['stat','-c','%n:%i:%y:%s',*names],
                ''.join(f'{name}:{index+1}:2026-12-28 00:00:00.000000001 +0000:10\n' for index,name in enumerate(names)),when=epoch-15)
    record['acceptance']['repeat'] = put(dict(schema=2,kind='repeat',before=stats,after=stats,inventory=installed))
    record['acceptance']['rollback'] = put(dict(schema=2,kind='rollback',
        command=cmd('production_cli',['./linux/pqc-check.sh','--rollback','--json','/opt/pqc/candidate-run/rollback.json'],
                    stdout='sshd reloaded\nrolled back 20261228-190000:\n',when=epoch-10),
        configuration=before,inventory=installed,health=health(),**fresh('B')))
    hash_receipt=cmd('operational',['sha256sum',name],image_hash+'  '+name+'\n')
    image = put(dict(schema=2,kind='official_image',
        download=cmd('operational',['curl','--proto','=https','--fail','--output',name,base+name]),
        checksum_download=cmd('operational',['curl','--proto','=https','--fail','--output','SHA256SUMS',base+'SHA256SUMS']),
        hash=hash_receipt,official_hash=hash_receipt,
        checksums=put((image_hash+'  '+name+'\n').encode(),'text/plain')))
    record['acceptance']['snapshot'] = put(dict(schema=2,kind='snapshot',image=image,
        disk=cmd('operational',['qemu-img','info','--output=json','-f','qcow2','restore.img'],
                 '{"format":"qcow2","backing-filename":"boot.img"}'),inventory=old,configuration=before))
    filename = '/etc/ssh/sshd_config.d/91-policy.conf'
    directive = 'KexAlgorithms curve25519-sha256\n'
    config = put({filename:hashlib.sha256(directive.encode()).hexdigest()})
    record['acceptance']['administrator_policy'] = put(dict(schema=2,kind='administrator_policy',
        read=cmd('operational',['cat',filename],directive),before=config,after=config,inventory=installed,
        command=cmd('production_cli',['script','-qec',
            './linux/pqc-check.sh --upgrade --apply --json /opt/pqc/candidate-run/administrator-policy.json','/dev/null'],exit=1),
        report=put({'exit_code':1})))
    recovered = copy.deepcopy(state_c)
    connections = fresh()
    for protocol,ref in connections.items():
        recovered[protocol]['default'] = ref
    recovered['inventory'] = installed
    recovery = put(dict(schema=2,kind='service_recovery',
        invalid=cmd('operational',['nginx','-t'],stderr='unknown directive invalid_pqc_candidate_directive',exit=1),reload=cmd('operational',['systemctl','reload','nginx'],exit=1),
        health=health(),inventory=installed,state=put(recovered)))
    record['acceptance']['recovery'] = recovery
    execution['recovery'] = recovery
    execution['repeat'] = record['acceptance']['repeat']
    record['acceptance']['cli'] = put(execution)
    endpoint_receipts(record,put,directory,epoch)
    commit = subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    record['identity'].update(commit=commit,measurement_code=code_identity(commit))
    return record,put,metadata


def archive(root,record,artifact):
    path = Path(root)/(str(artifact)+'.zip')
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('manifest.json',canonical(record))
        for key in record['artifacts']:
            z.writestr('objects/'+key,(Path(root)/key).read_bytes())
    return Bundle(path)


def api_for(bundles):
    from test_v2_reproduction import stamp
    runs = {b.manifest['identity']['run']:b for b in bundles}
    def get(endpoint):
        if endpoint.startswith('actions/artifacts/'):
            artifact = endpoint.rsplit('/',1)[-1]
            b = next(b for b in bundles if b.archive['name']==artifact+'.zip')
            i = b.manifest['identity']
            return dict(name='evidence-v2-ubuntu2404',workflow_run=dict(id=int(i['run']),head_sha=i['commit']),expired=False,
                        digest='sha256:'+b.archive['sha256'],created_at=stamp(i['completed']+5))
        run = endpoint.split('/')[2]
        b = runs[run];i=b.manifest['identity']
        if '/jobs?' in endpoint:
            return dict(total_count=1,jobs=[dict(id=i['job'],name='reproduce' if b.manifest['reproduction_of'] else 'laboratory (ubuntu, noble, amd64)',
                run_id=int(run),head_sha=i['commit'],status='completed',conclusion='success',
                started_at=stamp(i['started']-10),completed_at=stamp(i['completed']+1))])
        return dict(repository={'full_name':'wed3/pqc-remediate'},head_repository={'full_name':'wed3/pqc-remediate'},
            head_branch='main',path=i['workflow'],event='workflow_dispatch',head_sha=i['commit'],run_attempt=i['attempt'],
            status='completed',conclusion='success',run_started_at=stamp(i['started']-10),updated_at=stamp(i['completed']+10))
    return get


class CompletePipeline(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.now=int(time.time())
        self.metadata={}
        self.records=[]
        for index in range(2):
            root=self.root/str(index);root.mkdir()
            record,put,meta=complete(root,self.now-600+index*200,str(index+1),'guest-'+str(index+1)*32,
                                     snapshot_epoch=self.now-1000)
            self.records.append((root,record,put));self.metadata.update(meta)
        a,b=[r for _,r,_ in self.records]
        b['reproduction_of']=digest(a);b['identity']['workflow']='.github/workflows/evidence-reproduction.yml'
        self.bundles=[archive(root,r,index+1) for index,(root,r,_) in enumerate(self.records)]
        for bundle in self.bundles:
            self.addCleanup(bundle.close)
        get=api_for(self.bundles)
        self.enterContext(patch('v2.provenance.api',side_effect=get))
        # check's default get was bound on definition; patch the HTTP boundary.
        import github
        github.api.cache_clear();self.addCleanup(github.api.cache_clear)
        self.enterContext(patch('github.read',side_effect=lambda endpoint:canonical(get(endpoint))))
        self.enterContext(patch('v2.origin.signed_release',side_effect=lambda data,*args:self.metadata[data]))
        self.enterContext(patch('v2.transaction.newer',return_value=True))

    def test_every_independent_check_passes_but_synthetic_is_never_promoted(self):
        result=qualify(*self.bundles,self.now,['A'*40])
        self.assertTrue(result['requirements_satisfied'],result)
        self.assertEqual(result['state'],'complete_test_evidence')
        self.assertEqual(result['proposals'],[])
        self.assertFalse(result['production_authorized'])
        from v2.measurements import four_states
        projected=_records(self.bundles[0],four_states(self.bundles[0]))
        self.assertEqual(projected[0]['transaction'],self.records[0][1]['transaction']['archives'] and
            {a['package']:dict(version=a['version'],sha256=a['sha256']) for a in self.records[0][1]['transaction']['archives']})
        # Feed this exact projection into the unchanged actual consumer planner.
        # No production evidence file is written and no real APT is imported.
        from test_v2_contract import SyntheticConsumerContract
        consumer=SyntheticConsumerContract()
        consumer.setUp()
        self.addCleanup(consumer.doCleanups)
        consumer.records=projected
        self.assertEqual(consumer.plan()['blocked'],[])
        consumer.cache.commit.assert_not_called()
        self.assertEqual(json.loads(consumer.engine['BUNDLED_JSON']),[])
        import contextlib
        import io
        import os
        from types import SimpleNamespace as NS
        from test_planner import Cache, package
        installed = {'upgraded':False}
        caches = []
        actual_hash = projected[0]['sha256']
        def cache_factory(**kwargs):
            cache = Cache(package('openssh-client',old='2' if installed['upgraded'] else '1'),
                package('openssh-server',old='1',new='1'),package('openssl',old='1',new='1'),package('libssl3',old='1',new='1'))
            cache['openssh-client'].candidate.record['SHA256'] = actual_hash
            def commit(**kwargs):
                installed['upgraded']=True
                return True
            cache.commit.side_effect=commit
            caches.append(cache)
            return cache
        consent = io.StringIO()
        consumer.engine.update(apt=NS(Cache=cache_factory),
            apt_pkg=NS(SELSTATE_HOLD=2,version_compare=lambda a,b:int(a)-int(b),
                       SystemLock=contextlib.nullcontext,FileLock=lambda _:contextlib.nullcontext()),
            capabilities=lambda:dict(zip(('openssh-client','openssh-server','openssl'),(installed['upgraded'],True,True))),
            configure=lambda:0,open=lambda path,mode='r':io.StringIO('UPGRADE\n') if mode=='r' else consent)
        # Closing a terminal stream should not discard this test's prompt receipt.
        consent.close=lambda:None
        with patch.object(consumer.engine['os'],'geteuid',return_value=0),patch.dict(os.environ),contextlib.redirect_stdout(io.StringIO()):
            rc=consumer.engine['workflow']()
        self.assertEqual(rc,0)
        self.assertTrue(installed['upgraded'])
        self.assertEqual(consumer.engine['report']['migration_status'],'verified')
        committed=[cache for cache in caches if cache.commit.called]
        self.assertEqual(len(committed),1)
        committed[0].commit.assert_called_once_with(allow_unauthenticated=False)
        self.assertIn('Type UPGRADE',consent.getvalue())
        installed['upgraded']=False
        caches.clear()
        projected[0]['sha256']=projected[0]['transaction'][projected[0]['package']]['sha256']='f'*64
        with patch.object(consumer.engine['os'],'geteuid',return_value=0),contextlib.redirect_stdout(io.StringIO()):
            rc=consumer.engine['workflow']()
        self.assertEqual(rc,2)
        self.assertFalse(installed['upgraded'])
        self.assertTrue(all(not cache.commit.called for cache in caches))

    def replace(self,index):
        root,record,_=self.records[index]
        self.bundles[index].close()
        self.bundles[index]=archive(root,record,index+1)
        self.addCleanup(self.bundles[index].close)
        import github
        github.api.cache_clear()

    def test_missing_provisioning_archive_and_forged_pass_flag_rejected(self):
        root,record,put=self.records[1]
        provision=json.loads((root/record['environment']['provisioning']).read_bytes())
        provision['archives'].pop()
        provision['verified']=True
        record['environment']['provisioning']=put(provision)
        self.replace(1)
        self.assertFalse(qualify(*self.bundles,self.now,['A'*40])['requirements_satisfied'])

    def test_conflicting_reproduction_does_not_yield_proposals(self):
        root,record,put=self.records[1]
        c=json.loads((root/record['states']['C']).read_bytes())
        d=json.loads((root/record['states']['D']).read_bytes())
        d['ssh']=c['ssh'];record['states']['D']=put(d)
        self.replace(1)
        result=qualify(*self.bundles,self.now,['A'*40])
        self.assertEqual(result['state'],'conflicting_evidence')
        self.assertEqual(result['proposals'],[])

    def test_modified_signed_archive_bytes_rejected(self):
        root,record,put=self.records[0]
        key=record['transaction']['archives'][0]['sha256']
        (root/key).write_bytes(b'CORRUPTED')
        self.replace(0)
        result=qualify(*self.bundles,self.now,['A'*40])
        self.assertFalse(result['requirements_satisfied'])
        self.assertFalse(result['production_authorized'])

    def test_missing_rollback_cannot_be_a_noop_after_configuration_changes(self):
        root,record,put=self.records[0]
        rollback=json.loads((root/record['acceptance']['rollback']).read_bytes())
        raw=json.loads((root/rollback['command']).read_bytes())
        raw.update(exit=3,stdout='',stderr='error: no run to roll back in /var/backups/pqc-check\n')
        rollback['command']=put(raw)
        record['acceptance']['rollback']=put(rollback)
        self.replace(0)
        from v2.operational import verify_lifecycle
        with self.assertRaises(ValueError):
            verify_lifecycle(self.bundles[0])

    def test_expired_and_copied_evidence_never_eligible(self):
        self.assertFalse(qualify(*self.bundles,self.now+31*86400,['A'*40])['requirements_satisfied'])
        self.assertFalse(qualify(self.bundles[0],self.bundles[0],self.now,['A'*40])['requirements_satisfied'])

    def test_synthetic_relabel_cannot_borrow_immutable_artifact_provenance(self):
        for bundle in self.bundles:
            bundle.manifest['synthetic']=False
        self.bundles[1].manifest['reproduction_of']=digest(self.bundles[0].manifest)
        result=qualify(*self.bundles,self.now,['A'*40])
        self.assertFalse(result['requirements_satisfied'])
        self.assertEqual(result['proposals'],[])
        self.assertFalse(result['production_authorized'])
