"""Synthetic protocol fixtures only. They never become administrator evidence."""

import copy
import hashlib
import json
import stat
import zipfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import jsonschema

from v2.protocol import Objects, canonical, digest, validate, ROOT
from v2.origin import signed_release, verify_repository, verify_archives, package_entries
from review_v2 import review, record_provenance, GAPS
from v2.bundle import Bundle

NOW = 1798329600
POLICY = json.loads((ROOT / 'compatibility/distributions.json').read_text())


def fixture(directory):
    artifacts = {}
    def put(value, media='application/json'):
        data = canonical(value) if media == 'application/json' else value
        key = hashlib.sha256(data).hexdigest()
        (Path(directory) / key).write_bytes(data)
        artifacts[key] = dict(size=len(data), media=media)
        return key
    inventory = {'openssh-client:amd64': '1', 'openssl:amd64': '1'}
    state = put({'synthetic': True, 'not_verified': True})
    signed = put(b'SYNTHETIC UNSIGNED INRELEASE', 'application/vnd.debian.inrelease')
    deb = put(b'SYNTHETIC NOT A DEB', 'application/vnd.debian.binary-package')
    baseline_deb = put(b'SYNTHETIC BASELINE NOT A DEB', 'application/vnd.debian.binary-package')
    index = put(('Package: openssh-client\nVersion: 2\nArchitecture: amd64\nSource: openssh\n'
                 f'SHA256: {deb}\nSize: {artifacts[deb]["size"]}\nFilename: pool/test.deb\n\n'
                 'Package: openssh-client\nVersion: 1\nArchitecture: amd64\nSource: openssh\n'
                 f'SHA256: {baseline_deb}\nSize: {artifacts[baseline_deb]["size"]}\nFilename: pool/baseline.deb\n').encode(),
                'application/vnd.debian.packages')
    repo = put(dict(url='https://archive.ubuntu.com/ubuntu', suite='noble-updates',
                    component='main', inrelease=signed, indexes={'main/binary-amd64/Packages': index}))
    record = dict(schema=2, kind='untrusted_observation', production_authorized=False, synthetic=True,
                  identity=dict(repository='wed3/pqc-remediate', commit='a'*40,
                                workflow='.github/workflows/compatibility-testing.yml', run='1',
                                attempt=1, job=1, experiment='guest-'+'1'*32,
                                measurement_code='b'*64, policy=digest(POLICY), started=NOW-60,
                                completed=NOW, expires=NOW+86400),
                  environment=dict(distro='ubuntu', release='noble', architecture='amd64',
                                   image=dict(source='SYNTHETIC', sha256='c'*64), baseline='cloud',
                                   execution='kvm', services=inventory, inventory=inventory,
                                   configuration=state),
                  transaction=dict(before=inventory, after=dict(inventory, **{'openssh-client:amd64': '2'}),
                                   requested=['openssh-client:amd64'],
                                   archives=[dict(package='openssh-client:amd64', version='2', sha256=deb,
                                                  size=artifacts[deb]['size'], index=index, repository=repo)],
                                   baseline_archives=[dict(package='openssh-client:amd64', version='1',
                                                          sha256=baseline_deb, size=artifacts[baseline_deb]['size'],
                                                          index=index, repository=repo)],
                                   resolver=state, actual=state, runtime=state),
                  states={s: state for s in 'ABCD'},
                  acceptance={s: state for s in ['pre_health', 'post_health', 'continuity',
                              'fresh_connections', 'reboot', 'repeat', 'rollback', 'recovery',
                              'snapshot', 'administrator_policy', 'cli', 'interoperability']},
                  repositories=[repo], reproduction_of=None, artifacts=artifacts)
    return record, put


class Protocol(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.record, self.put = fixture(self.root)

    def test_origin_expiration_is_separate_from_maintenance(self):
        chain = dict(archives=[dict(current_metadata=False, lifecycle_eligible=True)], current_eligible=False)
        with patch('review_v2.origin.verify', return_value=chain):
            self.assertEqual(review(self.record, self.root, NOW, ['A'*40])['state'], 'expired_evidence')
        chain['archives'][0].update(current_metadata=True, lifecycle_eligible=False)
        with patch('review_v2.origin.verify', return_value=chain):
            self.assertEqual(review(self.record, self.root, NOW, ['A'*40])['state'], 'blocked_security_lifecycle')

    def test_policy_hash_change_blocks_without_signers(self):
        self.record['identity']['policy'] = 'f'*64
        self.assertEqual(review(self.record, self.root, NOW)['state'], 'blocked_security_lifecycle')

    def test_provenance_cannot_replace_operational_acceptance(self):
        result = review(self.record, self.root, NOW)
        record_provenance(result, [])
        self.assertEqual(result['checks']['github_provenance'], 'verified')
        self.assertEqual(result['checks']['content_provenance'], 'verified_artifact_source')
        self.assertNotIn(GAPS[0], result['gaps'])
        self.assertIn(GAPS[4], result['gaps'])
        self.assertIn('complete unchanged-runtime and provisioning archive proof', result['gaps'])
        self.assertFalse(result['production_authorized'])
        self.assertEqual(result['state'], 'incomplete_evidence')

    def test_review_remains_incomplete(self):
        report = review(self.record, self.root, NOW)
        self.assertEqual(report['state'], 'incomplete_evidence')
        self.assertFalse(report['production_authorized'])
        self.assertFalse(report['writer_enabled'])
        self.assertEqual(report['proposals'], [])
        self.assertIn('synthetic evidence is test-only and cannot be promoted', report['gaps'])

    def test_relabel_is_not_verification(self):
        self.record['synthetic'] = False
        self.record['identity']['run'] = '2'
        self.assertEqual(review(self.record, self.root, NOW)['state'], 'incomplete_evidence')

    def test_expired_report(self):
        self.assertEqual(review(self.record, self.root, NOW+86400)['state'], 'expired_evidence')

    def test_forged_proof_does_not_establish_readiness(self):
        key = self.put({'verified': True, 'production_authorized': True})
        self.record['acceptance'] = dict.fromkeys(self.record['acceptance'], key)
        self.assertEqual(review(self.record, self.root, NOW)['state'], 'incomplete_evidence')

    def test_invalid_report(self):
        self.record['acceptance']['recovery'] = True
        self.assertEqual(review(self.record, self.root, NOW)['state'], 'invalid_evidence')

    def test_valid(self):
        self.assertEqual(validate(self.record), self.record)
        Objects(self.root, self.record).verify_all()

    def test_deterministic(self):
        self.assertEqual(canonical({'b': 1, 'a': 'é'}), b'{"a":"\\u00e9","b":1}')
        self.assertEqual(digest(self.record), digest(copy.deepcopy(self.record)))

    def test_floating_values_rejected(self):
        for value in (1.0, float('nan'), float('inf'), {1: 'ambiguous'}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                canonical(value)

    def test_unknown_fields_and_versions(self):
        for key, value in [('schema', 1), ('trusted', True), ('production_authorized', True)]:
            r = copy.deepcopy(self.record)
            r[key] = value
            with self.subTest(key=key), self.assertRaises(jsonschema.ValidationError):
                validate(r)

    def test_missing_mandatory_proof(self):
        for key in self.record['acceptance']:
            r = copy.deepcopy(self.record)
            del r['acceptance'][key]
            with self.subTest(key=key), self.assertRaises(jsonschema.ValidationError):
                validate(r)

    def test_boolean_proof_rejected(self):
        self.record['acceptance']['recovery'] = True
        with self.assertRaises(jsonschema.ValidationError):
            validate(self.record)

    def test_hash_modification(self):
        objects = Objects(self.root, self.record)
        key = self.record['transaction']['archives'][0]['sha256']
        (self.root / key).write_bytes(b'MODIFIED')
        with self.assertRaises(ValueError):
            objects.verify_all()

    def test_missing_object(self):
        key = self.record['states']['A']
        (self.root / key).unlink()
        with self.assertRaises(FileNotFoundError):
            Objects(self.root, self.record).verify_all()

    def test_api_metadata_duplicate_keys(self):
        from github import api
        api.cache_clear()
        self.addCleanup(api.cache_clear)
        with patch('github.read', return_value=b'{"id":1,"id":2}'):
            with self.assertRaises(ValueError):
                api('synthetic-metadata-only')

    def test_duplicate_keys(self):
        key = self.put(b'{"a":1,"a":2}', 'text/plain')
        self.record['artifacts'][key]['media'] = 'application/json'
        with self.assertRaises(ValueError):
            Objects(self.root, self.record).json(key)

    def test_noncanonical_object(self):
        key = self.put(b'{ "a":1}', 'text/plain')
        self.record['artifacts'][key]['media'] = 'application/json'
        with self.assertRaises(ValueError):
            Objects(self.root, self.record).json(key)

    def test_symlink(self):
        key = self.record['states']['A']
        target = self.root / 'target'
        (self.root / key).rename(target)
        (self.root / key).symlink_to(target)
        with self.assertRaises((OSError, ValueError)):
            Objects(self.root, self.record).verify_all()

    def test_undeclared_reference(self):
        self.record['acceptance']['recovery'] = 'f'*64
        with self.assertRaises(ValueError):
            validate(self.record)

    def test_missing_primary_request(self):
        self.record['transaction']['requested'] = []
        with self.assertRaises(ValueError):
            validate(self.record)

    def test_changed_closure(self):
        self.record['transaction']['archives'] = []
        with self.assertRaises(ValueError):
            validate(self.record)

    def test_changed_architecture(self):
        self.record['environment']['architecture'] = 'arm64'
        with self.assertRaises(ValueError):
            validate(self.record)

    def test_version_cannot_be_a_tool_option(self):
        self.record['transaction']['after']['openssh-client:amd64'] = '--configure'
        self.record['transaction']['archives'][0]['version'] = '--configure'
        with self.assertRaises(jsonschema.ValidationError):
            validate(self.record)

    def test_starting_inventory(self):
        self.record['transaction']['before'] = {'openssh-client:amd64': '0'}
        with self.assertRaises(ValueError):
            validate(self.record)

    def test_expiration_interval(self):
        self.record['identity']['expires'] = NOW+31*86400
        with self.assertRaises(ValueError):
            validate(self.record)

    def test_duplicate_package_tuple(self):
        paragraph = b'Package: example\nVersion: 1\nArchitecture: amd64\n'
        with self.assertRaises(ValueError):
            package_entries(paragraph+b'\n'+paragraph, {('example', '1', 'amd64')})

    def test_package_paragraph_budget(self):
        with self.assertRaises(ValueError):
            package_entries(b'Package: '+b'x'*(128*1024), set())

    def test_missing_package_tuple(self):
        with self.assertRaises(ValueError):
            package_entries(b'Package: example\n', set())

    def test_retains_only_requested_packages(self):
        data = b'Package: one\nVersion: 1\nArchitecture: amd64\n\nPackage: two\nVersion: 1\nArchitecture: amd64\n'
        result = package_entries(data, {('two', '1', 'amd64')})
        self.assertEqual(set(result), {('two', '1', 'amd64')})

    def test_untrusted_signers(self):
        with self.assertRaises(ValueError):
            signed_release(b'anything', '/untrusted', [])

    def repository(self, expired=False):
        obj = Objects(self.root, self.record)
        repo = self.record['repositories'][0]
        descriptor = obj.json(repo)
        index = next(iter(descriptor['indexes'].values()))
        meta = dict(Origin='Ubuntu', Codename='noble', Suite='noble-updates',
                    Architectures='amd64 arm64', Components='main',
                    Date='Mon, 21 Dec 2026 00:00:00 UTC',
                    **{'Valid-Until': 'Mon, 28 Dec 2026 00:00:00 UTC',
                       'SHA256': f'{index} {len(obj.read(index))} main/binary-amd64/Packages'})
        with patch('v2.origin.signed_release', return_value=(meta, ['A'*40])):
            return verify_repository(obj, repo, POLICY, ['A'*40], NOW+8*86400 if expired else NOW)

    def test_retained_origin_chain(self):
        repo = self.repository()
        result = verify_archives(Objects(self.root, self.record), [repo], POLICY, NOW)
        self.assertTrue(result[0]['historical_valid'])
        self.assertTrue(result[0]['lifecycle_eligible'])

    def test_historical_is_not_current(self):
        repo = self.repository(expired=True)
        self.assertTrue(repo['historical_valid'])
        self.assertFalse(repo['current_valid'])

    def test_index_modification(self):
        obj = Objects(self.root, self.record)
        repo = obj.json(self.record['repositories'][0])
        key = next(iter(repo['indexes'].values()))
        (self.root / key).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            self.repository()

    def test_signed_index_mismatch(self):
        obj = Objects(self.root, self.record)
        meta = dict(Origin='Ubuntu', Codename='noble', Suite='noble-updates',
                    Architectures='amd64', Components='main', Date='Sun, 27 Dec 2026 00:00:00 UTC',
                    SHA256=f'{"0"*64} 1 main/binary-amd64/Packages')
        with patch('v2.origin.signed_release', return_value=(meta, ['A'*40])):
            with self.assertRaises(ValueError):
                verify_repository(obj, self.record['repositories'][0], POLICY, ['A'*40], NOW)

    def test_changed_package_tuple(self):
        repo = self.repository()
        archive = self.record['transaction']['archives'][0]
        archive['version'] = '3'
        self.record['transaction']['after'][archive['package']] = '3'
        with self.assertRaises(ValueError):
            verify_archives(Objects(self.root, self.record), [repo], POLICY, NOW)




class Bundles(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record, _ = fixture(self.root)
        self.path = self.root / '1.zip'

    def bundle(self, extra=(), omit=(), compression=zipfile.ZIP_STORED):
        with zipfile.ZipFile(self.path, 'w', compression=compression) as z:
            z.writestr('manifest.json', canonical(self.record))
            for key in self.record['artifacts']:
                if key not in omit:
                    z.writestr('objects/'+key, (self.root / key).read_bytes())
            for name, data in extra:
                z.writestr(name, data)
        return Bundle(self.path)

    def test_valid_bundle(self):
        bundle = self.bundle()
        self.addCleanup(bundle.close)
        bundle.verify_all()
        self.assertEqual(bundle.manifest, self.record)
        self.assertEqual(bundle.archive['name'], '1.zip')
        self.assertEqual(review(self.record, bundle, NOW)['state'], 'incomplete_evidence')

    def test_traversal_and_unexpected_names(self):
        for name in ('../escape', '/absolute', 'objects/../escape', 'private-key', 'objects/'+'g'*64):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.bundle([(name, b'data')])

    def test_missing_object(self):
        with self.assertRaises(ValueError):
            self.bundle(omit=[self.record['states']['A']])

    def test_duplicate_member(self):
        with self.assertRaises(ValueError):
            self.bundle([('manifest.json', canonical(self.record))])

    def test_unexpected_object(self):
        with self.assertRaises(ValueError):
            self.bundle([('objects/'+'f'*64, b'data')])

    def test_symlink_member(self):
        link = zipfile.ZipInfo('objects/'+'f'*64)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(ValueError):
            self.bundle([(link, b'/etc/passwd')])

    def test_bomb(self):
        self.record['artifacts'][hashlib.sha256(b'x'*1000000).hexdigest()] = dict(size=1000000, media='text/plain')
        key = hashlib.sha256(b'x'*1000000).hexdigest()
        (self.root / key).write_bytes(b'x'*1000000)
        with self.assertRaises(ValueError):
            self.bundle(compression=zipfile.ZIP_DEFLATED)

    def test_wrong_object_bytes(self):
        (self.root / self.record['states']['A']).write_bytes(b'corrupted')
        bundle = self.bundle()
        self.addCleanup(bundle.close)
        with self.assertRaises(ValueError):
            bundle.verify_all()

    def test_unsupported_compression(self):
        with self.assertRaises(ValueError):
            self.bundle(compression=zipfile.ZIP_BZIP2)

    def test_bundle_symlink(self):
        bundle = self.bundle()
        bundle.close()
        link = self.root / 'link.zip'
        link.symlink_to(self.path)
        with self.assertRaises(ValueError):
            Bundle(link)


class SignedOrigin(unittest.TestCase):
    """Real gpgv integration with an ephemeral synthetic key, never a trusted key."""

    @classmethod
    def setUpClass(cls):
        import subprocess
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.home = cls.root / 'gnupg'
        cls.home.mkdir(mode=0o700)
        base = ['gpg', '--batch', '--homedir', str(cls.home)]
        generated = subprocess.run(base + ['--pinentry-mode', 'loopback', '--passphrase', '',
                              '--quick-generate-key', 'Synthetic fixture <fixture@example.invalid>',
                              'ed25519', 'sign', '0'], capture_output=True, timeout=25)
        if generated.returncode:
            import os
            if b'No agent running' in generated.stderr and not os.environ.get('CI'):
                raise unittest.SkipTest('gpg-agent unavailable in local sandbox; required in CI')
            generated.check_returncode()
        listing = subprocess.check_output(base + ['--with-colons', '--list-keys'], text=True,
                                          stderr=subprocess.DEVNULL, timeout=10)
        cls.fingerprint = next(line.split(':')[9] for line in listing.splitlines()
                               if line.startswith('fpr:'))
        cls.keyring = cls.root / 'synthetic-keyring.gpg'
        cls.keyring.write_bytes(subprocess.check_output(base + ['--export'], timeout=10))
        release = cls.root / 'Release'
        release.write_text('Origin: Synthetic\nSuite: synthetic\n')
        cls.inrelease = cls.root / 'InRelease'
        subprocess.run(base + ['--armor', '--output', str(cls.inrelease), '--clearsign', str(release)],
                       check=True, capture_output=True, timeout=15)

    def test_real_signed_release(self):
        meta, signers = signed_release(self.inrelease.read_bytes(), self.keyring, [self.fingerprint])
        self.assertEqual(meta, {'Origin': 'Synthetic', 'Suite': 'synthetic'})
        self.assertEqual(signers, [self.fingerprint])

    def test_wrong_signing_identity(self):
        with self.assertRaises(ValueError):
            signed_release(self.inrelease.read_bytes(), self.keyring, ['A'*40])

    def test_signature_cannot_authenticate_a_time_before_it_was_created(self):
        with self.assertRaises(ValueError):
            signed_release(self.inrelease.read_bytes(), self.keyring, [self.fingerprint], 1)

    def test_real_signed_complete_provisioning_chain(self):
        from test_v2_provisioning import provisioned
        from v2.origin import verify
        import subprocess
        import time
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            counter = 0
            def sign(data):
                nonlocal counter
                counter += 1
                source = root/('Release'+str(counter))
                output = root/('InRelease'+str(counter))
                source.write_bytes(data)
                subprocess.run(['gpg', '--batch', '--homedir', str(self.home), '--armor',
                    '--output', str(output), '--clearsign', str(source)], check=True,
                    capture_output=True, timeout=15)
                return output.read_bytes()
            epoch = int(time.time())+120
            record, _, _, _ = provisioned(root, epoch=epoch, signer=sign,
                snapshot_epoch=epoch, historical_expires=epoch-30)
            policy = copy.deepcopy(POLICY)
            policy['vendors']['ubuntu']['keyring'] = str(self.keyring)
            record['identity']['policy'] = digest(policy)
            result = verify(Objects(root, record), policy, [self.fingerprint], epoch)
            self.assertTrue(result['current_eligible'])
            self.assertEqual(len(result['provisioning']['archives']), len(record['transaction']['before']))

    def test_real_signed_complete_synthetic_pipeline_never_promotes(self):
        from test_v2_pipeline import complete, archive, api_for
        from v2.qualification import qualify
        from github import api
        import subprocess
        import time
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            signed = {}
            def sign(data):
                if data not in signed:
                    source = root/('Release'+str(len(signed)))
                    output = source.with_suffix('.signed')
                    source.write_bytes(data)
                    subprocess.run(['gpg','--batch','--homedir',str(self.home),'--armor',
                        '--output',str(output),'--clearsign',str(source)],check=True,capture_output=True,timeout=15)
                    signed[data] = output.read_bytes()
                return signed[data]
            policy = copy.deepcopy(POLICY)
            policy['vendors']['ubuntu']['keyring'] = str(self.keyring)
            epoch = int(time.time())+600
            records=[]
            for i in range(2):
                work=root/str(i);work.mkdir()
                record,_,_=complete(work,epoch+i*200,str(i+1),'guest-'+str(i+1)*32,policy,sign,epoch-1000,[self.fingerprint])
                records.append((work,record))
            records[1][1]['reproduction_of'] = digest(records[0][1])
            records[1][1]['identity']['workflow'] = '.github/workflows/evidence-reproduction.yml'
            bundles=[archive(work,record,i+1) for i,(work,record) in enumerate(records)]
            try:
                get=api_for(bundles)
                api.cache_clear()
                with patch('github.read',side_effect=lambda endpoint:canonical(get(endpoint))):
                    result=qualify(*bundles,epoch+400,[self.fingerprint],policy)
                self.assertTrue(result['requirements_satisfied'],result)
                self.assertEqual(result['state'],'complete_test_evidence')
                self.assertEqual(result['proposals'],[])
                self.assertFalse(result['production_authorized'])
            finally:
                api.cache_clear()
                for bundle in bundles:
                    bundle.close()

    def test_modified_signed_metadata(self):
        import subprocess
        modified = self.inrelease.read_bytes().replace(b'Origin: Synthetic', b'Origin: Modified')
        with self.assertRaises(subprocess.CalledProcessError):
            signed_release(modified, self.keyring, [self.fingerprint])


if __name__ == '__main__':
    unittest.main()
