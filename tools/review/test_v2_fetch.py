"""Opaque v2 acquisition boundaries; downloaded data is never interpreted."""

import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

from fetch_v2 import acquire, latest, select
from github import REPO


class Acquisition(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name)/'archives'
        self.data = b'OPAQUE NOT A ZIP, NEVER EXECUTED'
        self.run = dict(id=1,repository={'full_name':REPO},head_repository={'full_name':REPO},
            path='.github/workflows/vm-acceptance.yml',status='completed',conclusion='success',
            head_branch='main',head_sha='a'*40)
        self.artifact = dict(id=7,name='evidence-v2-ubuntu2204',expired=False,
            size_in_bytes=len(self.data),digest='sha256:'+hashlib.sha256(self.data).hexdigest(),
            workflow_run=dict(id=1,head_sha='a'*40))
        self.listing = dict(total_count=1,artifacts=[self.artifact])
        self.downloads = []

    def get(self,path):
        if 'workflows/' in path:
            return dict(workflow_runs=[self.run])
        if '/artifacts?' in path:
            return self.listing
        return self.run

    def download(self,path,size):
        self.downloads.append((path,size))
        return self.data

    def test_digest_checked_download_remains_opaque(self):
        result = acquire(self.output,'1',self.get,self.download)
        self.assertEqual(result['status'],'acquired_untrusted')
        self.assertEqual((self.output/'7.zip').read_bytes(),self.data)
        self.assertEqual(self.downloads,[('actions/artifacts/7/zip',len(self.data))])
        self.assertFalse(result['production_authorized'])

    def test_substituted_digest_never_written_as_artifact(self):
        self.artifact['digest'] = 'sha256:'+'f'*64
        with self.assertRaises(ValueError):
            acquire(self.output,'1',self.get,self.download)
        self.assertFalse((self.output/'7.zip').exists())

    def test_incomplete_duplicate_expired_or_mismatched_artifacts(self):
        for change in (dict(expired=True),dict(workflow_run=dict(id=2,head_sha='a'*40)),
                       dict(workflow_run=dict(id=1,head_sha='b'*40)), dict(size_in_bytes=2**30),dict(id='../x')):
            original = copy.deepcopy(self.artifact)
            self.artifact.update(change)
            with self.subTest(change=change),self.assertRaises((ValueError,TypeError)):
                select('1',self.get)
            self.artifact.clear();self.artifact.update(original)
        self.listing['artifacts'].append(copy.deepcopy(self.artifact))
        self.listing['total_count'] = 2
        with self.assertRaises(ValueError):
            select('1',self.get)

    def test_repository_workflow_and_success_required(self):
        for change in (dict(repository={'full_name':'other/repo'}),dict(path='other.yml'),
                       dict(conclusion='failure'),dict(status='in_progress')):
            previous = copy.deepcopy(self.run)
            self.run.update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):
                select('1',self.get)
            self.run = previous

    def test_latest_requires_main_and_no_data_is_explicit(self):
        self.run['head_branch'] = 'feature/evidence-v2'
        with self.assertRaises(ValueError):
            latest(self.get)
        self.run['head_branch'] = 'main'
        self.listing.update(total_count=0,artifacts=[])
        result = acquire(self.output,get=self.get,download=self.download)
        self.assertEqual(result['status'],'no_recent_main_v2_observations')
        self.assertEqual(self.downloads,[])
        with self.assertRaises(ValueError):
            acquire(self.output/'requested','1',self.get,self.download)

    def test_symlink_output_and_invalid_run_ids(self):
        self.output.symlink_to(self.temp.name)
        with self.assertRaises(ValueError):
            acquire(self.output,'1',self.get,self.download)
        for run in ('../x','0','--help','1/attempts/2'):
            with self.subTest(run=run),self.assertRaises(ValueError):
                select(run,self.get)
