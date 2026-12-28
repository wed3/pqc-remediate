"""Focused fixtures for embedded DNF planning; no host package tools execute."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / 'pqc-check.sh'
SOURCE = SCRIPT.read_text().split("<<'PYAPT'\n")[1].split('\nPYAPT')[0]


class DNF(unittest.TestCase):
    def setUp(self):
        self.g = g = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'audit', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), g)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.parse = g['rpm_rows']
        self.installed = self.parse('openssl\t1\t3.0~rc1\t2.el9\tx86_64\tVendor')[0]

    def fixture(self):
        g = self.g
        g.update(runtime=lambda: [], dnf_crypto_policy=lambda: {'restrictions': []},
                 dnf_constraints=lambda: {'status': 'partial'},
                 dnf_metadata=lambda backend: {'cache_only': True, 'status': 'freshness_unknown'},
                 capabilities=lambda **kw: {'openssl': False},
                 dnf_query=Mock(return_value=[]), run=Mock(return_value='openssl\t1\t3.0~rc1\t2.el9\tx86_64\tVendor'),
                 dnf_optional_run=Mock(return_value=None))
        return g

    def detect(self, distro, version, expected):
        with patch.object(self.g['Path'], 'read_text', return_value='ID=' + distro), \
                patch('shutil.which', return_value='/usr/bin/dnf'), \
                patch.dict(self.g, run=Mock(return_value=version)):
            self.assertEqual(self.g['detect_backend']()[0], expected)

    def test_dnf4_detection(self):
        self.detect('almalinux', 'python3-dnf\t4.14.0', 'dnf4')

    def test_dnf5_detection(self):
        self.detect('fedora', 'dnf5\t5.4.0.0', 'dnf5')

    def test_dnf_alias_to_five(self):
        with patch.object(self.g['Path'], 'read_text', return_value='ID=fedora'), \
                patch('shutil.which', side_effect=lambda name: '/usr/bin/dnf' if name == 'dnf' else None), \
                patch.dict(self.g, run=Mock(return_value='dnf5\t5.4.0.0')):
            self.assertEqual(self.g['detect_backend'](), ('dnf5', 'dnf'))

    def test_apt_selection(self):
        self.detect('debian', '', 'apt')
        self.detect('ubuntu', '', 'apt')

    def test_unknown_dnf_refused(self):
        with self.assertRaises(RuntimeError):
            self.detect('rocky', 'unexpected', 'dnf4')

    def test_inventory_epoch_release(self):
        self.assertEqual(self.installed['evr'], '1:3.0~rc1-2.el9')
        self.assertEqual(self.installed['origin'], 'Vendor')
        self.assertEqual(self.parse('x\t(none)\t1\t2\tnoarch\t(none)')[0]['epoch'], '0')
        with self.assertRaises(RuntimeError):
            self.parse('ambiguous output')

    def test_missing_packages_and_unknown_capability(self):
        g = self.fixture()
        g['capabilities'] = lambda **kw: {}
        self.assertEqual(g['dnf_plan']('dnf4', 'dnf'), 2)
        packages = g['report']['plan']['packages']
        self.assertEqual(packages['nginx']['reason'], 'not installed')
        self.assertIsNone(packages['openssl:x86_64']['capability'])

    def test_native_version_comparison(self):
        compare = Mock(return_value=1)
        with patch.dict(sys.modules, rpm=NS(labelCompare=compare)):
            self.assertEqual(self.g['rpm_compare'](self.installed, self.installed), 1)
        compare.assert_called_once_with(('1', '3.0~rc1', '2.el9'), ('1', '3.0~rc1', '2.el9'))

    def test_upgrade_unverified(self):
        g = self.fixture()
        newer = dict(self.installed, version='3.5', evr='1:3.5-2.el9', origin='updates')
        g['dnf_query'].return_value = [newer]
        g['rpm_compare'] = Mock(return_value=1)
        self.assertEqual(g['dnf_plan']('dnf5', 'dnf5'), 1)
        row = g['report']['plan']['packages']['openssl:x86_64']
        self.assertEqual(row['candidate_repositories'], ['updates'])
        self.assertEqual(row['upgrade_purpose'], 'pqc_unverified')
        self.assertEqual(row['candidate_capability'], 'unverified')
        self.assertFalse(row['eligible'])
        self.assertEqual(g['report']['plan']['transaction'], [])

    def test_ordinary_update(self):
        self.test_upgrade_unverified()
        g = self.g
        g['capabilities'] = lambda **kw: {'openssl': True}
        g['dnf_plan']('dnf4', 'dnf')
        self.assertEqual(g['report']['plan']['packages']['openssl:x86_64']['upgrade_purpose'], 'ordinary')

    def test_missing_metadata(self):
        g = self.fixture()
        g['dnf_query'].side_effect = RuntimeError('cache missing')
        self.assertEqual(g['dnf_plan']('dnf4', 'dnf'), 2)
        self.assertIn('cache missing', g['report']['plan']['blocked'])

    def test_stale_metadata_hint(self):
        path = Mock()
        path.stat.return_value = NS(st_mtime=0)
        with patch.object(self.g['Path'], 'glob', return_value=[path]):
            metadata = self.g['dnf_metadata']('dnf4')
        self.assertEqual(metadata['status'], 'freshness_unknown')
        self.assertTrue(metadata['observations'][0]['possibly_stale'])

    def test_crypto_policy_restrictions(self):
        g = self.g
        def content(path):
            return {'/proc/sys/crypto/fips_enabled': '1',
                    '/etc/crypto-policies/state/current': 'FIPS'}.get(str(path), '')
        with patch.object(g['Path'], 'read_text', content), \
                patch.dict(g, dnf_optional_run=Mock(return_value='kexalgorithms curve25519-sha256')):
            policy = g['dnf_crypto_policy']()
        self.assertTrue(policy['fips_enabled'])
        self.assertEqual(policy['effects'], 'unknown')
        self.assertEqual(len(policy['restrictions']), 3)

    def test_locks_and_exclusions(self):
        with patch.object(self.g['Path'], 'read_text', return_value='excludepkgs=openssl*\n'), \
                patch.object(self.g['Path'], 'glob', return_value=[]):
            constraints = self.g['dnf_constraints']()
        self.assertTrue(constraints['observations'])
        self.assertFalse(constraints['versionlocks_applied'])

    def test_query_interfaces_cache_only(self):
        for backend in ('dnf4', 'dnf5'):
            with patch.object(subprocess, 'run', return_value=NS(returncode=0, stdout='', stderr='')) as run:
                self.g['dnf_query']('dnf', backend, '/tmp/scratch', ['openssl'])
            argv = run.call_args.args[0]
            self.assertIn('--cacheonly', argv)
            self.assertIn('--disable-plugin=*' if backend == 'dnf5' else '--disableplugin=*', argv)
            self.assertIn('%{repoid}' if backend == 'dnf5' else '%{reponame}', argv[-2])
            self.assertIn('repoquery', argv)
            self.assertNotIn('upgrade', argv)
            self.assertNotIn('--refresh', argv)

    def test_refusal_before_probes_or_inventory(self):
        g = self.fixture()
        g['action'] = 'apply'
        g['runtime'] = Mock(side_effect=AssertionError('must not probe'))
        self.assertEqual(g['dnf_plan']('dnf4', 'dnf'), 3)
        g['run'].assert_not_called()
        g['dnf_query'].assert_not_called()

    def test_json_and_refusal_exit_semantics(self):
        g = self.fixture()
        g.update(action='apply', detect_backend=lambda: ('dnf5', 'dnf5'), zero='1')
        with tempfile.TemporaryDirectory() as temp:
            g['output'] = str(Path(temp) / 'plan.json')
            self.assertEqual(g['main'](), 3)
            report = json.loads(Path(g['output']).read_text())
        self.assertEqual(report['backend'], 'dnf5')
        self.assertEqual(report['package_status'], 'not_attempted')
        self.assertEqual(report['exit_code'], 3)


if __name__ == '__main__':
    unittest.main()
