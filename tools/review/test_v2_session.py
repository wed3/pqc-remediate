"""Guarded collection checkpoint persistence, using private synthetic stores only."""

import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_v2_measurements import measurements
from v2.collect import Recorder
from v2 import session
from v2.protocol import canonical


class Sessions(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.record,self.put,_=measurements(self.root,epoch=int(time.time()))
        self.recorder=Recorder.__new__(Recorder)
        self.recorder.experiment=self.record['identity']['experiment']
        self.recorder.started=self.record['identity']['started']
        self.recorder.artifacts=self.record['artifacts'].copy()
        self.recorder.objects={key:(self.root/key).read_bytes() for key in self.recorder.artifacts}
        self.enterContext(patch('v2.session.CHECKPOINT',self.root/'session.zip'))

    def test_checkpoint_round_trip_preserves_untrusted_synthetic_identity(self):
        data={'stage':'initial','execution':'a'*64}
        with patch('v2.session.guard'),patch('v2.collect.guard'):
            session.save(self.recorder,self.record,data)
            recorder,record,loaded=session.load(self.recorder.experiment)
        self.assertEqual(data,loaded)
        self.assertTrue(record['synthetic'])
        self.assertEqual(recorder.objects,self.recorder.objects)
        self.assertFalse(record['production_authorized'])

    def test_host_cannot_write_or_resume_collection_checkpoints(self):
        with self.assertRaises(RuntimeError):
            session.save(self.recorder,self.record,{})
        with self.assertRaises(RuntimeError):
            session.load(self.recorder.experiment)
        self.assertFalse((self.root/'session.zip').exists())

    def test_checkpoint_cannot_be_reused_by_a_different_guest(self):
        with patch('v2.session.guard'),patch('v2.collect.guard'):
            session.save(self.recorder,self.record,{})
            with self.assertRaises(ValueError):
                session.load('guest-'+'2'*32)

    def test_profiles_exclude_host_keys_traversal_and_unrelated_files(self):
        for path in ('/etc/ssh/ssh_host_ed25519_key','/etc/ssh/../passwd','/etc/sudoers','/root/.ssh/authorized_keys'):
            self.assertFalse(session.allowed_config(path))
        self.assertTrue(session.allowed_config('/etc/ssh/sshd_config.d/91-example.conf'))

    def test_controller_receipts_are_data_and_must_match_their_digests(self):
        original=len(self.recorder.objects)
        value={'schema':2,'kind':'data_only'}
        import hashlib
        key=hashlib.sha256(canonical(value)).hexdigest()
        payload=dict(objects={key:value},artifacts={key:dict(size=len(canonical(value)),media='application/json')})
        session.ingest(self.recorder,payload)
        self.assertEqual(len(self.recorder.objects),original+1)
        payload['objects'][key]={'schema':2,'kind':'altered'}
        with self.assertRaises(ValueError):
            session.ingest(self.recorder,payload)
