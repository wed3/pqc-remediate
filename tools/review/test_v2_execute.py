"""Guest orchestration tests. APT and invocation are mocked; no host mutations."""

import copy
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from v2.execute import execute, validate_request, invoke
from v2.collect import Recorder


class GuestExecution(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.recorder = Recorder.__new__(Recorder)
        self.recorder.experiment = 'guest-'+'1'*32
        self.recorder.objects,self.recorder.artifacts = {},{}
        self.before = {'openssh-client:amd64':'1','openssl:amd64':'1'}
        self.after = dict(self.before,**{'openssh-client:amd64':'2'})
        self.current = self.before
        self.record = dict(distro='ubuntu',codename='noble',package='openssh-client:amd64',version='2',
            sha256='a'*64,algorithm='mlkem768x25519-sha256',supported=True,scope='system',
            expires=int(time.time())+3600,transaction={'openssh-client:amd64':dict(version='2',sha256='a'*64)},
            runtime={'openssl:amd64':'1'})
        self.request = dict(schema=2,synthetic=False,requested={'openssh-client:amd64':'2'},lab_records=[self.record])
        self.plan = dict(before=self.before,after=self.after,archives=[dict(package='openssh-client:amd64',version='2',sha256='a'*64)])
        self.actions = []
        self.recovery=self.recorder.put({'state':'f'*64})

    def invoke(self,recorder,label,apply=False,answer='NO',rollback=False):
        self.actions.append((label,answer))
        if label=='initial-refusal':
            report = dict(exit_code=2,plan={'blocked':['missing evidence']})
        elif label=='decline':
            report = dict(exit_code=3)
        elif label=='package-failure':
            report = dict(exit_code=3,package_status='failed')
        elif label=='plan':
            report = dict(exit_code=1,plan=dict(blocked=[],scope='system',transaction=[dict(package='openssh-client:amd64',
                after='2',sha256='a'*64,authenticated=True,maintenance=[{'eligible':True}])]))
        else:
            self.current = self.after
            report = dict(exit_code=0,package_status='installed')
        return dict(command='b'*64,report=self.recorder.put(report)),report

    def run_guest(self):
        with patch('v2.execute.guard'), patch('v2.execute.ADMIN',self.root/'admin.json'), \
             patch('v2.execute.WORK',self.root/'run'),patch('v2.execute.capture',return_value=self.plan), \
             patch('v2.execute.HOOK',self.root/'hook'),patch('v2.execute.health',return_value='e'*64), \
             patch('v2.execute.service_recovery',return_value=self.recovery), \
             patch.object(self.recorder,'state',return_value='f'*64), \
             patch.object(self.recorder,'run',return_value='e'*64), \
             patch('v2.execute.invoke',side_effect=self.invoke), \
             patch.object(self.recorder,'inventory',side_effect=lambda:('c'*64,self.current.copy())), \
             patch.object(self.recorder,'configuration',return_value='d'*64), \
             patch.object(self.recorder,'file_identity',return_value='d'*64):
            return execute(self.recorder,self.request,['A'*40])

    def test_actual_orchestration_order_and_exclusive_lab_evidence_cleanup(self):
        result = self.run_guest()
        self.assertEqual([a[0] for a in self.actions],['initial-refusal','plan','decline','package-failure','apply','repeat'])
        self.assertIn(('decline','NO'),self.actions)
        self.assertIn(('apply','UPGRADE'),self.actions)
        self.assertEqual(result['kind'],'production_cli_execution')
        self.assertFalse((self.root/'admin.json').exists())
        self.assertEqual(json.loads(self.recorder.objects[result['installed_transaction']])['kind'],'installed_transaction')

    def test_synthetic_execution_requests_are_never_authorized(self):
        self.request['synthetic'] = True
        with self.assertRaises(ValueError):
            self.run_guest()
        self.assertEqual(self.actions,[])
        self.assertFalse((self.root/'admin.json').exists())

    def test_host_refused_before_capture_or_writes(self):
        with patch('v2.execute.capture') as capture:
            with self.assertRaises(RuntimeError):
                execute(self.recorder,self.request,['A'*40])
            capture.assert_not_called()

    def test_imported_labels_cannot_select_shell_commands_or_paths(self):
        with patch('v2.execute.guard'),self.assertRaises(ValueError):
            invoke(self.recorder,'../../unrelated; command',True,'UPGRADE')

    def test_mismatched_lab_record_cannot_install(self):
        self.record['sha256'] = self.record['transaction']['openssh-client:amd64']['sha256'] = 'f'*64
        with self.assertRaises(ValueError):
            self.run_guest()
        self.assertEqual(self.actions,[])
        self.assertFalse((self.root/'admin.json').exists())

    def test_preexisting_administrator_records_never_overwritten(self):
        path = self.root/'admin.json'
        path.write_bytes(b'preexisting')
        with self.assertRaises(ValueError):
            self.run_guest()
        self.assertEqual(path.read_bytes(),b'preexisting')
        self.assertEqual(self.actions,[])
