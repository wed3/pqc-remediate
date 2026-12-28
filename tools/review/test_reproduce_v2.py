"""Reproduction execution guards and credential boundary; no guests on the host."""

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from reproduce_v2 import execute, request


class Execution(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output=Path(self.temp.name)/'result'
        self.source=SimpleNamespace(manifest=dict(synthetic=True,reproduction_of=None,
            identity=dict(run='1',commit='a'*40),environment=dict(distro='ubuntu',release='noble',
            image={'sha256':'b'*64})))

    def test_host_cannot_launch_reproduction(self):
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'false'}),self.assertRaises(RuntimeError):
            execute(self.source,self.output,[],1,{})
        self.assertFalse(self.output.exists())

    def test_synthetic_and_same_run_sources_never_authorize_execution(self):
        with self.assertRaises(ValueError):
            request(self.source,1,[],{},'a'*40,'2')
        self.source.manifest['synthetic']=False
        with self.assertRaises(ValueError):
            request(self.source,1,[],{},'a'*40,'1')

    def test_credentials_stripped_and_raw_execution_is_not_reproduction(self):
        candidate=dict(schema=2,synthetic=False,requested={},lab_records=[],expected_before={})
        calls=[]
        def launch(args,**kwargs):
            calls.append((args,kwargs))
            self.assertNotIn('GH_TOKEN',kwargs['env'])
            self.assertNotIn('GITHUB_TOKEN',kwargs['env'])
            self.assertNotIn('SSH_AUTH_SOCK',kwargs['env'])
            return SimpleNamespace(returncode=0)
        with patch.dict(os.environ,dict(GITHUB_ACTIONS='true',GITHUB_RUN_ID='2',GH_TOKEN='SYNTHETIC_NOT_A_TOKEN',
            GITHUB_TOKEN='SYNTHETIC_NOT_A_TOKEN',SSH_AUTH_SOCK='/synthetic/socket')), \
             patch('reproduce_v2.os.getuid',return_value=1000),patch('reproduce_v2.request',return_value=candidate), \
             patch('reproduce_v2.subprocess.check_output',return_value='a'*40+'\n'):
            result=execute(self.source,self.output,[],1,{},run=launch)
        self.assertEqual(result['state'],'incomplete_reproduction_capture')
        self.assertFalse(result['production_authorized'])
        self.assertEqual(result['proposals'],[])
        self.assertIn('--expected-image-sha256',calls[0][0])
        self.assertEqual(json.loads((self.output/'operator-request.json').read_bytes()),candidate)
