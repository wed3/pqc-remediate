"""Scoped preference tests use temporary configuration only; never host settings."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, mock_open, call

spec = importlib.util.spec_from_file_location('ssh_preference', Path(__file__).parents[1] / 'pqc-ssh-client.py')
ssh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ssh)
C = 'curve25519-sha256'
S = ssh.HYBRIDS[2]
M = ssh.HYBRIDS[0]


class EffectiveOutput(unittest.TestCase):
    def test_case_and_whitespace_preserve_values_and_repeated_keys(self):
        algorithms = 'mlkem768x25519-sha256,CurveMixed@Vendor'
        output = ' \tKexAlgorithms\t  ' + algorithms + '\nUser\t sample1\n  USER   sample2\n'
        with patch.object(ssh.subprocess, 'check_output', return_value=output):
            effective = ssh.effective('example.invalid')
        self.assertEqual(effective['kexalgorithms'], [algorithms])
        self.assertEqual(effective['user'], ['sample1', 'sample2'])


class Preference(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.user, self.system, self.dropins = [self.root / n for n in ('user', 'system', 'dropins')]
        self.dropins.mkdir()
        self.system.write_text(f'Host *\n Include {self.dropins}/*.conf\n HashKnownHosts yes\n')
        self.user.write_text('# no explicit policy\n')
        self.out = self.root / 'explicit-ssh'
        self.original = dict(kexalgorithms=[C+','+S], user=['tester'])
        self.addCleanup(patch.stopall)
        patch.object(ssh, 'effective', return_value=self.original).start()
        patch.object(ssh.subprocess, 'check_output', return_value=C+'\n'+S+'\n').start()

    def plan(self):
        return ssh.plan('example.invalid', self.user, self.system, self.dropins)

    def test_terminal_uses_separate_streams(self):
        terminal = mock_open(read_data='CONFIGURE\n')
        with patch('builtins.open', terminal):
            ssh.confirm('CONFIGURE')
        self.assertEqual(terminal.call_args_list, [
            call('/dev/tty', 'w', encoding='utf-8'), call('/dev/tty', 'r', encoding='utf-8')])

    def test_sntrup_fallback(self):
        p = self.plan()
        self.assertEqual(p['state'], 'available')
        self.assertEqual(p['proposed'], [S, C])
        self.assertEqual(p['algorithm'], S)
        self.assertEqual(set(p['proposed']), set(p['allowed']))

    def test_mlkem_preference(self):
        ssh.effective.return_value = dict(kexalgorithms=[','.join((C, S, M))])
        ssh.subprocess.check_output.return_value = '\n'.join((C, S, M))
        self.assertEqual(self.plan()['proposed'], [M, S, C])

    def test_existing_hybrid_preserved(self):
        ssh.effective.return_value = dict(kexalgorithms=[S+','+C])
        self.assertEqual(self.plan()['state'], 'already_hybrid')

    def test_existing_sntrup_alias_order_is_preserved(self):
        ssh.effective.return_value = dict(kexalgorithms=[','.join((S, ssh.HYBRIDS[1], C))])
        ssh.subprocess.check_output.return_value = '\n'.join((S, ssh.HYBRIDS[1], C))
        self.assertEqual(self.plan()['state'], 'already_hybrid')

    def test_existing_sntrup_can_prefer_allowed_mlkem(self):
        ssh.effective.return_value = dict(kexalgorithms=[','.join((S, M, C))])
        ssh.subprocess.check_output.return_value = '\n'.join((S, M, C))
        result = self.plan()
        self.assertEqual(result['proposed'], [M, S, C])
        self.assertEqual(result['change'], 'hybrid_algorithm_transition')
        self.assertEqual(set(result['proposed']), set(result['allowed']))

    def test_restricted_effective_list(self):
        ssh.effective.return_value = dict(kexalgorithms=[C])
        self.assertEqual(self.plan()['state'], 'report_only')

    def test_explicit_policy(self):
        for text in (f'KexAlgorithms {C}', f'KexAlgorithms={C}', f'KexAlgorithms = {C}',
                     f'kExAlGoRiThMs {S}', 'Match exec "false"', 'Host restricted',
                     'Include other', 'ProxyCommand false', 'CanonicalizeHostname yes'):
            with self.subTest(text=text):
                self.user.write_text(text+'\n')
                with self.assertRaises(ValueError):
                    self.plan()
        ssh.effective.assert_not_called()

    def test_explicit_dropin_policy(self):
        (self.dropins / 'policy.conf').write_text(f'KexAlgorithms {C}\n')
        with self.assertRaises(ValueError):
            self.plan()

    def test_symlink(self):
        self.user.unlink()
        self.user.symlink_to(self.system)
        with self.assertRaises(ValueError):
            self.plan()

    def prepare_effective(self, p):
        desired = dict(self.original, kexalgorithms=[','.join(p['proposed'])])
        ssh.effective.side_effect = lambda destination, config=None: (
            desired if destination == 'example.invalid' and config else self.original)

    def test_deploy_rollback_idempotency(self):
        p = self.plan()
        self.prepare_effective(p)
        with patch.object(ssh, 'confirm') as confirm:
            self.assertEqual(ssh.deploy(p, self.out), 'created')
            confirm.assert_called_once_with('CONFIGURE')
            stamp = self.out.stat().st_mtime_ns
            self.assertEqual(ssh.deploy(p, self.out), 'unchanged')
            self.assertEqual(self.out.stat().st_mtime_ns, stamp)
            self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)
            ssh.rollback(self.out)
            self.assertFalse(self.out.exists())
            confirm.assert_called_with('REMOVE')
        self.assertTrue(self.system.read_text().startswith('Host *'))

    def test_refuse_automatic_include_output(self):
        p = self.plan()
        for path in (self.root / 'config', self.root / 'auto.conf'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                ssh.deploy(p, path)

    def test_output_dot_segments_cannot_reach_system_configuration(self):
        target = self.root / '..' / '..' / 'etc' / 'ssh' / 'pqc-test-output'
        with patch('tempfile.TemporaryDirectory', side_effect=AssertionError('forbidden write attempted')):
            with self.assertRaisesRegex(ValueError, 'choose a separate user file'):
                ssh.deploy(self.plan(), target)

    def test_existing_file_permissions(self):
        p = self.plan()
        self.out.write_text(p['content'])
        self.out.chmod(0o666)
        with self.assertRaises(ValueError):
            ssh.deploy(p, self.out)

    def test_output_directory_permissions(self):
        self.root.chmod(0o777)
        try:
            with self.assertRaises(ValueError):
                ssh.deploy(self.plan(), self.out)
        finally:
            self.root.chmod(0o700)

    def test_existing_output_preserved(self):
        self.out.write_text('personal data')
        with self.assertRaises(ValueError):
            ssh.deploy(self.plan(), self.out)
        self.assertEqual(self.out.read_text(), 'personal data')

    def test_confirmation_declined(self):
        p = self.plan()
        self.prepare_effective(p)
        with patch.object(ssh, 'confirm', side_effect=ValueError('declined')):
            with self.assertRaises(ValueError):
                ssh.deploy(p, self.out)
        self.assertFalse(self.out.exists())

    def test_policy_changed_during_confirmation(self):
        p = self.plan()
        self.prepare_effective(p)
        def changed(_):
            (self.dropins / 'new.conf').write_text(f'KexAlgorithms {C}\n')
        with patch.object(ssh, 'confirm', side_effect=changed):
            with self.assertRaises(ValueError):
                ssh.deploy(p, self.out)
        self.assertFalse(self.out.exists())

    def test_unrelated_settings_changed(self):
        p = self.plan()
        ssh.effective.return_value = dict(kexalgorithms=[S+','+C], user=['different'])
        with self.assertRaises(ValueError):
            ssh.deploy(p, self.out)
        self.assertFalse(self.out.exists())

    def test_target_validation(self):
        for name in ('-oProxyCommand=bad', 'user@host', '*', 'host\nHost *'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                ssh.plan(name, self.user, self.system, self.dropins)

    def test_unmanaged_rollback_refused(self):
        self.out.write_text('personal data')
        with self.assertRaises(ValueError):
            ssh.rollback(self.out)
        self.assertTrue(self.out.exists())
