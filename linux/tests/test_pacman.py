"""Focused pacman fixtures; no host package tools or configuration changes."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / 'pqc-check.sh'
SOURCE = SCRIPT.read_text().split("<<'PYAPT'\n")[1].split('\nPYAPT')[0]


def info(name='openssl', version='1:3.5-2', repo=None, arch='x86_64', groups='None'):
    return (f'Name : {name}\nVersion : {version}\nArchitecture : {arch}\nGroups : {groups}\n'
            + (f'Repository : {repo}\n' if repo else ''))


class Pacman(unittest.TestCase):
    def setUp(self):
        self.g = g = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'audit', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), g)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def detect(self, release, tools=True, database=True):
        g = self.g
        with patch.object(Path, 'read_text', return_value=release), \
                patch.object(Path, 'is_dir', return_value=database), \
                patch('shutil.which', return_value='/usr/bin/tool' if tools else None), \
                patch.dict(g, run=Mock(side_effect=lambda *a: '/var/lib/pacman' if a[0] == 'pacman-conf' else 'pacman')):
            return g['detect_backend']()[0]

    def test_arch_and_derivative_detection(self):
        self.assertEqual(self.detect('ID=arch'), 'pacman')
        self.assertEqual(self.detect("ID='arch'"), 'pacman')
        self.assertEqual(self.detect('ID=derivative\nID_LIKE="other arch"'), 'pacman')
        self.assertEqual(self.g['report']['distribution']['id'], 'derivative')

    def test_unsupported_even_with_pacman(self):
        for release in ('ID=unknown', 'ID=alpine\nID_LIKE=archish'):
            with self.assertRaises(RuntimeError):
                self.detect(release)

    def test_missing_tools_or_database(self):
        for tools, database in ((False, True), (True, False)):
            with self.assertRaises(RuntimeError):
                self.detect('ID=arch', tools, database)

    def test_apt_selection_preserved(self):
        for distro in ('debian', 'ubuntu'):
            self.assertEqual(self.detect('ID=' + distro), 'apt')

    def fixture(self, installed='1:3.5-2', candidate='1:3.5-3', foreign=False, ignore=(), group_ignore=()):
        g = self.g
        config = {'--repo-list': ['custom', 'core'], 'DBPath': ['/unused'],
                  'Architecture': ['x86_64'], 'IgnorePkg': list(ignore), 'IgnoreGroup': list(group_ignore)}
        def query(*args):
            if args[0] == 'pacman-conf':
                return 'All'
            if args[1] == '-Qi':
                return info(version=installed, groups='crypto') if args[-1] == 'openssl' else None
            if args[1] == '-Si':
                repo, name = args[-1].split('/')
                return info(version=candidate if repo == 'custom' else '9:99-9', repo=repo) if name == 'openssl' else None
            if args[1] == '-Qmq':
                return 'openssl' if foreign else None
            return None
        g.update(pacman_config=lambda key: config[key], run=Mock(side_effect=query),
                 pacman_compare=Mock(return_value=1), runtime=lambda: [],
                 dnf_optional_run=lambda *a: None, capabilities=lambda **kw: {'openssl': False},
                 pacman_metadata=lambda *a: {'status': 'freshness_unknown', 'cache_only': True, 'observations': []})
        return g

    def row(self):
        return self.g['report']['plan']['packages']['openssl']

    def test_priority_inventory_upgrade(self):
        g = self.fixture()
        self.assertEqual(g['pacman_plan'](), 1)
        row = self.row()
        self.assertEqual(row['candidate']['repository'], 'custom')
        self.assertEqual(row['candidate_repositories'], ['custom', 'core'])
        self.assertEqual(row['installed']['architecture'], 'x86_64')
        self.assertTrue(row['upgrade_available'])
        self.assertEqual(row['upgrade_purpose'], 'pqc_unverified')
        self.assertFalse(row['eligible'])
        self.assertEqual(g['report']['plan']['transaction'], [])
        g['pacman_compare'].assert_called_once_with('1:3.5-3', '1:3.5-2')

    def test_missing_packages(self):
        g = self.fixture()
        g['pacman_plan']()
        self.assertIsNone(g['report']['plan']['packages']['nginx']['installed'])

    def test_foreign_origin_unknown(self):
        g = self.fixture(foreign=True)
        original = g['run'].side_effect
        g['run'].side_effect = lambda *a: None if a[1] == '-Si' else original(*a)
        g['pacman_plan']()
        self.assertEqual(self.row()['installed']['origin_kind'], 'unknown')
        self.assertTrue(self.row()['installed']['foreign_to_visible_sync'])
        self.assertIsNone(self.row()['candidate'])

    def test_ignore_patterns_and_groups(self):
        g = self.fixture(ignore=['open*'], group_ignore=['crypt*'])
        g['pacman_plan']()
        self.assertEqual(self.row()['restrictions'], ['IgnorePkg:open*', 'IgnoreGroup:crypt*'])
        self.assertTrue(self.row()['ignored'])

    def test_newer_installed_and_current(self):
        for comparison in (-1, 0):
            g = self.fixture()
            g['pacman_compare'].return_value = comparison
            g['pacman_plan']()
            self.assertFalse(self.row()['upgrade_available'])
            self.assertIsNone(self.row()['upgrade_purpose'])

    def test_already_capable(self):
        g = self.fixture()
        g['capabilities'] = lambda **kw: {'openssl': True}
        g['pacman_plan']()
        self.assertTrue(self.row()['capability'])
        self.assertEqual(self.row()['upgrade_purpose'], 'ordinary')
        self.assertEqual(self.row()['candidate_capability'], 'unverified')

    def test_architecture_and_usage_restrictions(self):
        g = self.fixture()
        original = g['run'].side_effect
        def query(*args):
            if args[0] == 'pacman-conf':
                return 'Search'
            if args[1] == '-Si' and args[-1] == 'custom/openssl':
                return info(repo='custom', arch='aarch64')
            return original(*args)
        g['run'].side_effect = query
        g['pacman_plan']()
        self.assertEqual(len(self.row()['restrictions']), 2)
        self.assertEqual(self.row()['candidate']['repository'], 'custom')

    def test_measured_combined_openssh(self):
        g = self.fixture()
        original = g['run'].side_effect
        g['run'].side_effect = lambda *a: info(name='openssh') if a[1] == '-Qi' and a[-1] == 'openssh' else original(*a)
        g['capabilities'] = lambda **kw: {'openssh-client': True, 'openssh-server': None}
        g['pacman_plan']()
        row = g['report']['plan']['packages']['openssh']
        self.assertEqual(row['measured_capabilities'], {'client': True, 'server': None})
        self.assertIsNone(row['capability'])

    def test_arch_runtime_service_names(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp)
            (proc / 'comm').write_text('httpd\n')
            (proc / 'maps').write_text('7f-8f r-xp 00000000 00:00 42 /usr/lib/libssl.so.3\n')
            with patch.object(Path, 'glob', return_value=[proc]):
                observed = self.g['runtime']()
        self.assertIn(('httpd', '/usr/lib/libssl.so.3'), observed)
        self.assertIn(('httpd', 'running'), observed)

    def test_native_vercmp_interface(self):
        native = self.g['pacman_compare']
        with patch.dict(self.g, run=Mock(return_value='-1')):
            self.assertEqual(native('2:1.0-9', '3:0.1-1'), -1)
            self.g['run'].assert_called_once_with('vercmp', '2:1.0-9', '3:0.1-1')
        with patch.dict(self.g, run=Mock(return_value=None)), self.assertRaises(RuntimeError):
            native('a', 'b')

    def test_missing_and_stale_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'sync'
            path.mkdir()
            (path / 'core.db').write_bytes(b'fixture')
            with patch('time.time', return_value=(path / 'core.db').stat().st_mtime + 200000):
                metadata = self.g['pacman_metadata'](temp, ['core', 'extra'])
            self.assertTrue(metadata['observations'][0]['possibly_stale'])
            self.assertEqual(metadata['status'], 'missing_or_inaccessible')
        g = self.fixture()
        g['pacman_metadata'] = lambda *a: metadata
        self.assertEqual(g['pacman_plan'](), 2)
        self.assertTrue(g['report']['plan']['blocked'])

    def test_runtime_library_owner(self):
        g = self.fixture()
        original = g['run'].side_effect
        g['runtime'] = lambda: [('nginx', '/usr/lib/libssl.so.3 (deleted)')]
        g['run'].side_effect = lambda *a: 'openssl' if a[1] == '-Qqo' else original(*a)
        g['pacman_plan']()
        self.assertEqual(g['report']['plan']['runtime_libraries'][0]['owners'], ['openssl'])
        self.assertIn(('pacman', '-Qqo', '--', '/usr/lib/libssl.so.3'), [c.args for c in g['run'].call_args_list])

    def test_json_reporting(self):
        g = self.fixture()
        g['detect_backend'] = lambda: ('pacman', 'pacman')
        with tempfile.TemporaryDirectory() as temp:
            g['output'] = str(Path(temp) / 'plan.json')
            self.assertEqual(g['main'](), 1)
            report = json.loads(Path(g['output']).read_text())
        self.assertEqual(report['backend'], 'pacman')
        self.assertTrue(report['read_only'])
        self.assertEqual(report['package_status'], 'not_attempted')
        self.assertTrue(report['plan']['metadata']['cache_only'])

    def test_only_read_only_query_interfaces(self):
        g = self.fixture()
        g['pacman_plan']()
        for call in g['run'].call_args_list:
            args = call.args
            if args[0] == 'pacman':
                self.assertIn(args[1], ('-Qi', '-Si', '-Qmq', '-Qqo'))
            else:
                self.assertEqual(args[0], 'pacman-conf')

    def test_apply_refusal_before_queries(self):
        g = self.fixture()
        g.update(action='apply', zero='1', detect_backend=lambda: ('pacman', 'pacman'))
        g['pacman_config'] = Mock(side_effect=AssertionError('must not query'))
        self.assertEqual(g['main'](), 3)
        g['run'].assert_not_called()
        g['pacman_config'].assert_not_called()


if __name__ == '__main__':
    unittest.main()
