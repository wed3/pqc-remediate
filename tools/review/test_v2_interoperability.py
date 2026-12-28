"""Synthetic full candidate endpoint matrix, using actual SSH/TLS parsers."""

from pathlib import Path
import hashlib
import tempfile
import unittest

from test_v2 import NOW
from test_v2_measurements import measurements
from v2.interoperability import verify, ROLES
from v2.measurements import COMMANDS
from v2.protocol import Objects, canonical


def endpoint_receipts(record,put,directory,epoch=NOW):
    root=Path(directory)
    pairs = []
    runtime_cache={}
    def clone_runtime(observer,phase):
        if (observer,phase) in runtime_cache:
            return runtime_cache[observer,phase]
        def clone(key):
            import json
            data=json.loads((Path(root)/key).read_bytes())
            def walk(item):
                if isinstance(item,str) and item in record['artifacts']:
                    return clone(item)
                if isinstance(item,list):
                    return [walk(x) for x in item]
                if isinstance(item,dict):
                    item={k:walk(v) for k,v in item.items()}
                    if item.get('kind')=='command':
                        item['experiment']=observer
                        item.update(started=epoch-9,completed=epoch-8)
                    return item
                return item
            transformed=walk(data)
            result=put(transformed)
            closure[result]=transformed
            return result
        closure={}
        import json
        state=json.loads((Path(root)/record['states'][phase]).read_bytes())
        result=clone(state['runtime'])
        runtime_cache[observer,phase]=(result,closure)
        return result,closure
    for i,a in enumerate(ROLES):
        observer = 'guest-'+hashlib.sha256((record['identity']['experiment']+a+'client').encode()).hexdigest()[:32]
        # Distinct client and server DMI identities; never relabel one loopback.
        def cmd(operation,stdout='',stderr='',argv=None,exit=0):
            return put(dict(schema=2,kind='command',experiment=observer,operation=operation,
                started=epoch-10,completed=epoch-5,argv=list(COMMANDS[operation]) if argv is None else argv,
                exit=exit,stdout=stdout,stderr=stderr))
        for j,b in enumerate(ROLES):
            server = 'guest-'+hashlib.sha256((record['identity']['experiment']+b+'server').encode()).hexdigest()[:32]
            host = 'endpoint-'+b
            base = ['ssh','-vv','-oStrictHostKeyChecking=yes','-oBatchMode=yes','tester@'+host]
            auth = 'Authenticated to endpoint\nExit status 0\n'
            before = record['transaction']['before']
            after = record['transaction']['after']
            rows = lambda packages: ''.join(f'{n}\t{v}\tinstalled\n' for n,v in packages.items())
            ssh_algorithm = 'curve25519-sha256' if 'original' in (a,b) else 'mlkem768x25519-sha256'
            def ssh(algorithm=None):
                selected = algorithm or ssh_algorithm
                rejected = algorithm=='mlkem768x25519-sha256' and b=='original'
                args = base[:-1]+(['-oKexAlgorithms='+algorithm] if algorithm else [])+base[-1:]+["printf 'pqc-v2-ok\\n'"]
                return cmd('ssh_connection','' if rejected else 'pqc-v2-ok\n',
                    'no matching key exchange method' if rejected else f'kex: algorithm: {selected}\n'+auth,args,255 if rejected else 0)
            def tls(algorithm=None):
                args = ['openssl','s_client','-connect',host+':8443','-verify_return_error',
                        '-CAfile','/root/ca.pem','-verify_hostname',host]+(['-groups',algorithm] if algorithm else [])
                return cmd('tls_connection','HTTP/1.0 200 OK\n\nready\n',
                           'TLSv1.3\nVerification: OK\nNegotiated TLS1.3 group: X25519\n',args)
            available = ['curve25519-sha256']+([] if a=='original' else ['mlkem768x25519-sha256'])
            pair = dict(schema=2,kind='independent_endpoint_pair',client_role=a,server_role=b,client=observer,server=server,
                client_inventory=cmd('inventory',rows(before if a=='original' else after)),
                server_identity=cmd('ssh_endpoint',server+'\n',auth,base+['cat /sys/class/dmi/id/product_serial']),
                server_inventory=cmd('ssh_endpoint',rows(before if b=='original' else after),auth,
                    base+["dpkg-query -W -f='${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\n'"]),
                ssh=ssh(),tls=tls(),forced_ssh={algorithm:ssh(algorithm) for algorithm in available},forced_tls={'X25519':tls('X25519')})
            pair['client_runtime'],_=clone_runtime(observer,'A' if a=='original' else 'C')
            pair['server_runtime'],closure=clone_runtime(server,'A' if b=='original' else 'C')
            payload=dict(schema=2,kind='endpoint_runtime',experiment=server,root=pair['server_runtime'],
                artifacts={key:record['artifacts'][key] for key in closure},objects=closure)
            pair['server_runtime_receipt']=cmd('ssh_endpoint',canonical(payload).decode(),auth,base+[
                'cd /opt/pqc && sudo env PYTHONPATH=tools/review python3 -B -m v2.endpoint_runtime --experiment '+server])
            pairs.append(put(pair))
    item = dict(schema=2,kind='candidate_interoperability',transaction={a['package']:dict(version=a['version'],sha256=a['sha256'])
        for a in record['transaction']['archives']},pairs=pairs)
    record['acceptance']['interoperability'] = put(item)
    return item


class Endpoints(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record,self.put,_ = measurements(self.root)
        self.item = endpoint_receipts(self.record,self.put,self.root)

    def store(self):
        self.record['acceptance']['interoperability'] = self.put(self.item)
        return Objects(self.root,self.record)

    def test_all_nine_candidate_pairs_authenticate_and_match_policy(self):
        result = verify(self.store())
        self.assertEqual(len(result['pairs']),9)
        self.assertEqual(len(set(result['clients'].values())|set(result['servers'].values())),6)

    def test_generic_matrix_cannot_substitute_for_candidate_identity(self):
        self.item['transaction']['openssh-client:amd64']['sha256'] = 'f'*64
        with self.assertRaises(ValueError):
            verify(self.store())

    def test_missing_pair_or_copied_guest_is_not_independent(self):
        self.item['pairs'][-1] = self.item['pairs'][0]
        with self.assertRaises(ValueError):
            verify(self.store())

    def test_tampered_server_inventory_or_missing_forced_probes_rejected(self):
        pair = self.store().json(self.item['pairs'][-1])
        pair['forced_ssh'] = {}
        self.item['pairs'][-1] = self.put(pair)
        with self.assertRaises(ValueError):
            verify(self.store())

    def test_stale_client_crypto_mapping_rejected_even_with_exact_inventory(self):
        store=self.store()
        pair=store.json(self.item['pairs'][-1])
        runtime=store.json(pair['client_runtime'])
        maps=store.json(runtime['services']['nginx']['maps'])
        maps['stdout'] += '\n/usr/lib/libcrypto.so.3 (deleted)\n'
        runtime['services']['nginx']['maps']=self.put(maps)
        pair['client_runtime']=self.put(runtime)
        self.item['pairs'][-1]=self.put(pair)
        with self.assertRaises(ValueError):
            verify(self.store())
