"""Synthetic separate-run binding tests. No production promotion or network I/O."""

import copy
import datetime as dt
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_v2 import NOW
from test_v2_measurements import measurements
from v2.protocol import Objects, digest
from v2.reproduction import compare
from v2.provenance import check


def stamp(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat().replace('+00:00', 'Z')


class Reproduction(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source_root, self.peer_root = self.root/'source', self.root/'peer'
        self.source_root.mkdir()
        self.peer_root.mkdir()
        self.enterContext(patch('v2.transaction.newer', return_value=True))
        self.a, _, _ = measurements(self.source_root)
        self.b, self.put, _ = measurements(self.peer_root, epoch=NOW+120, run='2', experiment='guest-'+'2'*32)
        self.b['reproduction_of'] = digest(self.a)
        self.b['identity']['workflow'] = '.github/workflows/evidence-reproduction.yml'

    def compare(self):
        return compare(Objects(self.source_root, self.a), Objects(self.peer_root, self.b))

    def test_valid_synthetic_reproduction_structure(self):
        result = self.compare()
        self.assertTrue(result['matches'])
        self.assertEqual(result['state'], 'matching_reproduction_claim')
        self.assertFalse(result['production_authorized'])
        self.assertEqual(result['provenance'], 'unverified')
        self.assertIn('synthetic fixtures cannot enter production preparation', result['findings'])

    def test_same_run_or_guest(self):
        for field in ('run', 'experiment'):
            b = copy.deepcopy(self.b)
            self.b['identity'][field] = self.a['identity'][field]
            self.assertFalse(self.compare()['matches'])
            self.b = b

    def test_wrong_source_link(self):
        self.b['reproduction_of'] = 'f'*64
        self.assertFalse(self.compare()['matches'])

    def test_retry_is_not_reproduction(self):
        self.b['identity']['run'] = self.a['identity']['run']
        self.b['identity']['attempt'] = 2
        self.assertFalse(self.compare()['matches'])

    def test_later_timestamp_does_not_authenticate_copy(self):
        self.b['states'] = copy.deepcopy(self.a['states'])
        # A copy cannot reuse source command records in a different guest.
        for key, value in self.a['artifacts'].items():
            self.b['artifacts'][key] = value
            (self.peer_root/key).write_bytes((self.source_root/key).read_bytes())
        self.assertFalse(self.compare()['matches'])

    def test_changed_dependency_hash(self):
        self.b['transaction']['archives'][0]['index'] = 'f'*64
        # Missing proof is rejected before comparison as well.
        with self.assertRaises(ValueError):
            self.compare()

    def test_changed_source(self):
        self.b['identity']['commit'] = 'c'*40
        self.assertFalse(self.compare()['matches'])

    def test_changed_policy(self):
        self.b['identity']['policy'] = 'e'*64
        self.assertFalse(self.compare()['matches'])

    def test_changed_image(self):
        self.b['environment']['image']['sha256'] = 'e'*64
        self.assertFalse(self.compare()['matches'])

    def test_conflicting_reproduction(self):
        store = Objects(self.peer_root, self.b)
        state_c = store.json(self.b['states']['C'])
        state_d = store.json(self.b['states']['D'])
        state_d['ssh'] = state_c['ssh']
        self.b['states']['D'] = self.put(state_d)
        result = self.compare()
        self.assertFalse(result['matches'])
        self.assertEqual(result['state'], 'conflicting_evidence')


class Provenance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.record, _, _ = measurements(self.temp.name)
        self.archive = dict(name='7.zip', sha256='d'*64)
        self.run = dict(repository=dict(full_name='wed3/pqc-remediate'),
                        head_repository=dict(full_name='wed3/pqc-remediate'), head_branch='main',
                        path=self.record['identity']['workflow'], event='workflow_dispatch', head_sha='a'*40,
                        run_attempt=1, status='completed', conclusion='success',
                        run_started_at=stamp(NOW-70), updated_at=stamp(NOW+20))
        self.artifact = dict(name='evidence-v2-ubuntu2404',workflow_run=dict(id=1, head_sha='a'*40), expired=False,
                             digest='sha256:'+'d'*64, created_at=stamp(NOW+10))
        self.jobs = dict(total_count=1, jobs=[dict(id=1, name='laboratory (ubuntu, noble, amd64)',
                          run_id=1, head_sha='a'*40, conclusion='success', status='completed',
                          started_at=stamp(NOW-70), completed_at=stamp(NOW+5))])
        self.enterContext(patch('v2.provenance.code_identity', return_value='b'*64))

    def get(self, endpoint):
        if 'artifacts/' in endpoint:
            return self.artifact
        if '/jobs?' in endpoint:
            return self.jobs
        return self.run

    def test_independent_metadata_binding(self):
        self.assertEqual(check(self.record, self.archive, self.get), [])

    def test_modified_archive(self):
        self.archive['sha256'] = 'f'*64
        self.assertTrue(check(self.record, self.archive, self.get))

    def test_another_distribution_job_cannot_attest_this_artifact(self):
        self.jobs['jobs'][0]['name']='laboratory (ubuntu, jammy, amd64)'
        self.assertTrue(check(self.record,self.archive,self.get))

    def test_development_ref(self):
        self.run['head_branch'] = 'feature/evidence-v2'
        self.assertTrue(check(self.record, self.archive, self.get))

    def test_wrong_attempt(self):
        self.record['identity']['attempt'] = 2
        self.assertTrue(check(self.record, self.archive, self.get))

    def test_wrong_job(self):
        self.record['identity']['job'] = 2
        self.assertTrue(check(self.record, self.archive, self.get))

    def test_wrong_measurement_code(self):
        self.record['identity']['measurement_code'] = 'f'*64
        self.assertTrue(check(self.record, self.archive, self.get))

    def test_missing_original_archive(self):
        self.assertTrue(check(self.record, None, self.get))

    def test_reproduction_workflow_relationship(self):
        self.run['path'] = self.record['identity']['workflow'] = '.github/workflows/evidence-reproduction.yml'
        self.jobs['jobs'][0]['name'] = 'reproduce'
        self.assertTrue(check(self.record, self.archive, self.get))
        self.record['reproduction_of'] = 'c'*64
        self.assertFalse(check(self.record, self.archive, self.get))
