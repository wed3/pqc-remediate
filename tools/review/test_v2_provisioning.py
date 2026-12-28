"""Synthetic archive retention and historical-time regressions; no installs."""

import copy
import hashlib
import lzma
from email.utils import formatdate
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import jsonschema

from test_v2 import NOW, POLICY
from test_v2_measurements import measurements
from review_v2 import review, record_provenance, GAPS
from v2.origin import verify
from v2.protocol import Objects, digest
from v2.provisioning import descriptor
from v2.reproduction import compare


def provisioned(directory, epoch=NOW, run='1', experiment='guest-'+'1'*32, signer=None,
                snapshot_epoch=NOW, historical_expires=NOW-30):
    record, put, _ = measurements(directory, epoch, run, experiment)
    metadata = {}
    original = copy.deepcopy(record['transaction']['baseline_archives'][0])
    candidate = copy.deepcopy(record['transaction']['archives'][0])
    before = record['transaction']['before']
    archives = [original]
    for package, version in before.items():
        if package == original['package']:
            continue
        data = ('SYNTHETIC NOT A DEB '+package).encode()
        key = put(data, 'application/vnd.debian.binary-package')
        archives.append(dict(package=package, version=version, sha256=key, size=len(data)))
    def repository(entries, historical):
        paragraphs = []
        for a in entries:
            name, arch = a['package'].split(':')
            source = 'openssh' if name.startswith('openssh') else 'openssl'
            paragraphs.append(f'Package: {name}\nVersion: {a["version"]}\nArchitecture: {arch}\n'
                f'Source: {source}\nSHA256: {a["sha256"]}\nSize: {a["size"]}\nFilename: pool/{name}_{a["version"]}_{arch}.deb\n')
        index = put('\n'.join(paragraphs).encode(), 'application/vnd.debian.packages')
        # The two executions retain the same signed repository snapshots; their
        # guest-specific provisioning commands and receipt timestamps differ.
        meta = dict(Origin='Ubuntu', Codename='noble', Suite='noble-updates',
            Architectures='amd64 arm64', Components='main', Date=formatdate(snapshot_epoch-120, usegmt=True),
            **{'Valid-Until': formatdate(historical_expires if historical else snapshot_epoch+86400, usegmt=True),
               'SHA256': f'{index} {record["artifacts"][index]["size"]} main/binary-amd64/Packages\n'
                   + f' {hashlib.sha256(lzma.compress((Path(directory)/index).read_bytes())).hexdigest()} '
                   + f'{len(lzma.compress((Path(directory)/index).read_bytes()))} main/binary-amd64/Packages.xz'})
        cleartext = ''.join(k+': '+v+'\n' for k,v in meta.items()).encode()
        signed = signer(cleartext) if signer else cleartext
        metadata[signed] = (meta, ['A'*40])
        inrelease = put(signed, 'application/vnd.debian.inrelease')
        repo = put(dict(url='https://archive.ubuntu.com/ubuntu', suite='noble-updates', component='main',
                        inrelease=inrelease, indexes={'main/binary-amd64/Packages': index}))
        for a in entries:
            a.update(repository=repo, index=index)
        return repo
    old = repository(archives, True)
    current = repository([candidate], False)
    inventory = put(dict(schema=2, kind='command', experiment=experiment, operation='inventory',
        argv=['dpkg-query','-W','-f=${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\n'],
        started=epoch-55, completed=epoch-50, exit=0,
        stdout=''.join(f'{n}\t{v}\tinstalled\n' for n,v in before.items()), stderr=''))
    receipt = dict(schema=2, kind='provisioning', experiment=experiment,
        started=epoch-60, completed=epoch-40, image=record['environment']['image'],
        inventory=inventory, archives=archives)
    record['environment']['provisioning'] = put(receipt)
    record['repositories'] = [old, current]
    record['transaction']['archives'] = [candidate]
    record['transaction']['baseline_archives'] = [archives[0]]
    return record, put, receipt, metadata


class Provisioning(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record, self.put, self.receipt, self.metadata = provisioned(self.root)

    def objects(self):
        return Objects(self.root, self.record)

    def update(self):
        self.record['environment']['provisioning'] = self.put(self.receipt)

    def origin(self):
        with patch('v2.origin.signed_release', side_effect=lambda data, *a: self.metadata[data]):
            return verify(self.objects(), POLICY, ['A'*40], NOW)

    def test_complete_initial_inventory_includes_unchanged_runtime(self):
        result = self.origin()
        self.assertTrue(result['current_eligible'])
        provision = result['provisioning']
        self.assertEqual({a['package'] for a in provision['archives']}, set(self.record['transaction']['before']))
        self.assertTrue(provision['unchanged_runtime_eligible'])
        self.assertFalse(next(a for a in result['archives'] if a['phase']=='baseline')['current_metadata'])
        with patch('v2.origin.signed_release', side_effect=lambda data, *a: self.metadata[data]):
            report = review(self.record, self.objects(), NOW, ['A'*40])
        self.assertEqual(report['state'], 'incomplete_evidence')
        self.assertIn(GAPS[8], report['gaps'])
        record_provenance(report, [])
        self.assertNotIn(GAPS[8], report['gaps'])
        self.assertIn(GAPS[1], report['gaps'])
        self.assertEqual(report['proposals'], [])
        self.assertFalse(report['production_authorized'])

    def test_missing_unchanged_runtime_archive_fails_closed(self):
        self.receipt['archives'].pop()
        self.update()
        with self.assertRaises(ValueError):
            self.origin()

    def test_duplicate_archive_does_not_fill_coverage(self):
        self.receipt['archives'][-1] = copy.deepcopy(self.receipt['archives'][0])
        self.update()
        with self.assertRaises((ValueError, jsonschema.ValidationError)):
            self.origin()

    def test_archive_version_substitution(self):
        self.receipt['archives'][-1]['version'] = '2'
        self.update()
        with self.assertRaises(ValueError):
            self.origin()

    def test_archive_bytes_tampered(self):
        (self.root/self.receipt['archives'][-1]['sha256']).write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            self.origin()

    def test_image_guest_and_boolean_proof_substitution(self):
        for field, value in [('image', dict(source='wrong',sha256='f'*64)),
                             ('experiment','guest-'+'2'*32), ('verified',True)]:
            receipt = copy.deepcopy(self.receipt)
            self.receipt[field] = value
            self.update()
            with self.subTest(field=field), self.assertRaises(jsonschema.ValidationError):
                descriptor(self.objects())
            self.receipt = receipt

    def test_historical_time_cannot_be_moved_outside_observation(self):
        self.receipt.update(started=NOW-100, completed=NOW-70)
        self.update()
        with self.assertRaises(ValueError):
            self.origin()

    def test_historical_index_must_be_valid_at_provisioning(self):
        # Provisioning later than Valid-Until cannot borrow an earlier Date.
        self.receipt['completed'] = NOW-20
        self.update()
        with self.assertRaises(ValueError):
            self.origin()

    def test_measurements_cannot_precede_provisioning(self):
        self.receipt['completed'] = NOW-10
        self.update()
        with self.assertRaises(ValueError):
            descriptor(self.objects())

    def test_inventory_filter_and_failure_rejected(self):
        original = self.receipt['inventory']
        for change in (dict(argv=['dpkg-query','-W','-f=${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\n','openssl']),
                       dict(exit=1), dict(stdout='openssl:amd64\t1\tinstalled\n'),
                       dict(experiment='guest-'+'2'*32)):
            inventory = self.objects().json(original)
            inventory.update(change)
            self.receipt['inventory'] = self.put(inventory)
            self.update()
            with self.subTest(change=change), self.assertRaises(ValueError):
                descriptor(self.objects())

    def test_unbound_repository_snapshot_rejected(self):
        self.record['repositories'].append(self.put(dict(url='unused')))
        with self.assertRaises(ValueError):
            self.origin()

    def test_archive_chain_does_not_accept_signed_identity_without_matching_index(self):
        a = self.receipt['archives'][-1]
        a['sha256'] = self.put(b'other', 'application/vnd.debian.binary-package')
        a['size'] = 5
        self.update()
        with self.assertRaises(ValueError):
            self.origin()

    def test_previous_controls_remain_missing_provisioning(self):
        del self.record['environment']['provisioning']
        # Legacy v2 does not gain historical validity or complete coverage.
        self.assertIsNone(descriptor(self.objects()))

    def test_independently_provisioned_reproduction_matches_exact_archives(self):
        for name in ('a', 'b'):
            (self.root/name).mkdir()
        a, _, _, _ = provisioned(self.root/'a', historical_expires=NOW+1000)
        b, _, _, _ = provisioned(self.root/'b', epoch=NOW+120, run='2',
            experiment='guest-'+'2'*32, historical_expires=NOW+1000)
        b['reproduction_of'] = digest(a)
        b['identity']['workflow'] = '.github/workflows/evidence-reproduction.yml'
        with patch('v2.transaction.newer', return_value=True):
            result = compare(Objects(self.root/'a', a), Objects(self.root/'b', b))
        self.assertTrue(result['matches'])
        self.assertFalse(result['production_authorized'])
