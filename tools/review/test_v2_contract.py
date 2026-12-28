"""Synthetic format/consumer contract only; no real APT, origin or install acceptance.

The projection exists only in this test file. Synthetic observations never enter
production preparation. Package authentication, security maintenance and capability probes are
mocked; passing these tests does not establish complete evidence or readiness.
"""

import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'linux/tests'))
from test_planner import Cache, package, SOURCE, SCRIPT

from test_v2_measurements import measurements
from v2.protocol import Objects
from v2.measurements import four_states
from review_v2 import review

spec = importlib.util.spec_from_file_location('production_schema_contract', ROOT / 'linux/validate_evidence.py')
production_schema = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production_schema)


class SyntheticConsumerContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = int(time.time())
        self.observation, _, _ = measurements(self.root, epoch=self.now)
        self.assertTrue(self.observation['synthetic'])
        self.measured = four_states(Objects(self.root, self.observation))
        self.assertEqual(self.measured['outcomes']['ssh'], 'first_hybrid_capability')
        archive = self.observation['transaction']['archives'][0]
        # Test-only projection. This is not a real production promotion function.
        self.projected = dict(distro='ubuntu', codename='noble', package=archive['package'],
            version=archive['version'], sha256=archive['sha256'], algorithm='mlkem768x25519-sha256',
            supported=True, scope='system', expires=self.observation['identity']['expires'],
            transaction={archive['package']: dict(version=archive['version'], sha256=archive['sha256'])},
            runtime={'openssl:amd64': '1', 'libssl3:amd64': '1'},
            observation=dict(environment='qemu-amd64', tested=self.now, commit='a'*40, run='1',
                ssh=self.measured['states']['C']['ssh']['default'],
                tls=self.measured['states']['C']['tls']['default'], before={archive['package']: '1'}))
        self.engine = {'__name__': 'synthetic_contract_only'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'apply', 'hybrid', '', '0', '0', 'SYNTHETIC']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), self.engine)
        self.cache = Cache(package('openssh-client'), package('openssh-server', old='1', new='1'),
                           package('openssl', old='1', new='1'), package('libssl3', old='1', new='1'))
        self.cache['openssh-client'].candidate.record['SHA256'] = archive['sha256']
        self.records = [self.projected]
        self.engine.update(release=lambda: ('ubuntu', 'noble'), lab_results=lambda: self.records,
            apt_pkg=NS(SELSTATE_HOLD=2, version_compare=lambda a,b: int(a)-int(b)),
            capabilities=lambda: {'openssh-client': False, 'openssh-server': True, 'openssl': True},
            runtime=lambda: [], run=lambda *args: '', validate=lambda candidate: None,
            maintenance=lambda pkg: [{'eligible': True}])

    def plan(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.engine['plan'](self.cache)

    def test_matching_synthetic_projection_passes_schema_and_memory_planner(self):
        records = production_schema.validate(json.dumps(self.records))
        self.assertEqual(records, self.records)
        plan = self.plan()
        self.assertEqual(plan['blocked'], [])
        self.assertEqual([x['package'] for x in plan['transaction']], ['openssh-client:amd64'])
        self.assertEqual(plan['packages']['openssh-client']['candidate_capability'], 'confirmed')
        self.cache.commit.assert_not_called()
        self.assertEqual(json.loads(self.engine['BUNDLED_JSON']), [])

    def test_consistent_but_changed_hash_rejected_by_actual_consumer(self):
        changed = copy.deepcopy(self.projected)
        changed['sha256'] = changed['transaction'][changed['package']]['sha256'] = 'f'*64
        self.records = [changed]
        # Internal schema consistency alone is insufficient to match APT identity.
        production_schema.validate(json.dumps(self.records))
        plan = self.plan()
        self.assertTrue(plan['blocked'])
        self.assertEqual(plan['packages']['openssh-client']['candidate_capability'], 'unverified')
        self.cache.commit.assert_not_called()

    def test_synthetic_observation_stays_outside_real_promotion(self):
        result = review(self.observation, Objects(self.root, self.observation), self.now)
        self.assertNotEqual(result['state'], 'ready_for_human_review')
        self.assertEqual(result['proposals'], [])
        self.assertFalse(result['production_authorized'])
        self.assertIn('synthetic evidence is test-only and cannot be promoted', result['gaps'])
        self.assertEqual(json.loads(self.engine['BUNDLED_JSON']), [])
