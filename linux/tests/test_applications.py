"""Passive inventory fixtures: no services, configuration writes or network probes."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / 'pqc-check.sh'
SOURCE = SCRIPT.read_text().split("<<'PYAPT'\n")[1].split('\nPYAPT')[0]


class Applications(unittest.TestCase):
    def setUp(self):
        self.g = g = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'applications', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), g)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        g.update(application_binary=Mock(return_value=None), application_owner=Mock(return_value=None),
                 runtime=Mock(return_value=([], False)), app_command=Mock(return_value=(None, 'missing_dependency')),
                 application_config=Mock(return_value=dict(status='unknown', effective='unknown')),
                 client_signature_config=Mock(return_value=('', None)),
                 public_host_keys=Mock(return_value=dict(status='unavailable', keys=[])),
                 application_certificates=Mock(return_value=dict(status='unavailable', certificates=[])))

    def inventory(self):
        self.g['application_inventory']()
        return {r['id']: r for r in self.g['report']['applications']}

    def installed(self, binary, text='test version'):
        self.g['application_binary'].side_effect = lambda names, **kw: '/usr/bin/' + binary if binary in names else None
        self.g['app_command'].return_value = (text, None)

    def test_missing(self):
        for row in self.inventory().values():
            self.assertFalse(row['installed'])
            self.assertEqual(row['application_capability'], 'not_installed')
        self.g['app_command'].assert_not_called()

    def test_ssh_directive_case_whitespace_and_unchanged_algorithms(self):
        algorithms = 'mlkem768x25519-sha256,sntrup761x25519-sha512,CurveMixed@Vendor'
        for directive in ('kexalgorithms', 'KexAlgorithms', 'KEXALGORITHMS'):
            for separator in (' ', '   ', '\t', '\t  '):
                text = 'OtherDirective ignored\n  \t' + directive + separator + algorithms + '  \n'
                self.assertEqual(self.g['kex_list'](text), algorithms)
        for text in (None, '', 'KexAlgorithms', 'KexAlgorithms   ', 'KexAlgorithmsExtra value'):
            self.assertIsNone(self.g['kex_list'](text))
        self.assertEqual(self.g['ssh_directive'](' \tPort\t  2200', 'port'), '2200')

    def test_sshd_config_fallback_is_not_capability_or_negotiation(self):
        self.installed('sshd')
        algorithms = 'mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256'
        def query(path, *args):
            if args == ('-V',):
                return 'OpenSSH_10.6p2', None
            if args[0] == '-T':
                return None, 'host_keys_unavailable'
            self.assertEqual(args[0], '-G')
            return '  KexAlgorithms\t  ' + algorithms, None
        self.g['app_command'].side_effect = query
        row = self.inventory()['ssh_server']
        self.assertEqual(row['configuration']['source'], 'sshd -G')
        self.assertEqual(row['configuration']['default_source'], 'sshd -G')
        self.assertEqual(row['configuration']['effective'], 'hybrid_mlkem')
        self.assertEqual(row['configuration']['algorithms'], algorithms)
        self.assertEqual(row['configuration']['host_key_validation'], 'unknown')
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertEqual(row['observed_negotiation'], 'unknown')
        self.assertEqual(row['negotiation_status'], 'not_tested')
        self.assertEqual(row['authentication_security'], 'unknown')
        self.assertEqual(self.g['report']['application_summary']['observed_hybrid'], 0)
        calls = [call.args[1:] for call in self.g['app_command'].call_args_list]
        self.assertEqual(calls, [('-V',), ('-T', '-f', '/dev/null'), ('-G', '-f', '/dev/null'), ('-T',), ('-G',)])

    def test_sshd_T_observation_does_not_become_executable_capability(self):
        self.installed('sshd', '  KexAlgorithms\t mlkem768x25519-sha256,curve25519-sha256')
        row = self.inventory()['ssh_server']
        self.assertEqual(row['configuration']['source'], 'sshd -T')
        self.assertEqual(row['configuration']['effective'], 'hybrid_mlkem')
        self.assertEqual(row['configuration']['host_key_validation'], 'passed')
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertNotIn('-G', repr(self.g['app_command'].call_args_list))

    def test_sshd_unsupported_fallback_and_config_errors(self):
        for failure, fallback in [('host_keys_unavailable', (None, 'configuration_or_command_unavailable')),
                                  ('permission_denied', ('Port 22', None))]:
            self.g['app_command'].reset_mock()
            self.g['app_command'].side_effect = [(None, failure), fallback]
            text, reason, source = self.g['application_sshd_config']('/usr/bin/sshd')
            self.assertEqual((text, reason, source), (None, failure, None))
        self.g['app_command'].reset_mock()
        self.g['app_command'].side_effect = [(None, 'configuration_or_command_unavailable')]
        self.assertEqual(self.g['application_sshd_config']('/usr/bin/sshd'),
                         (None, 'configuration_or_command_unavailable', None))
        self.g['app_command'].assert_called_once_with('/usr/bin/sshd', '-T')

    def test_human_output_hides_missing_but_json_is_complete(self):
        self.installed('curl', 'curl 8.24.0 OpenSSL/4.1.1')
        self.g['quiet'] = '0'
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            rows = self.inventory()
        output = stdout.getvalue()
        self.assertIn('curl', output)
        self.assertIn('not tested', output)
        self.assertNotIn('nginx', output)
        self.assertNotIn('not_installed', output)
        self.assertEqual(len(rows), 11)
        self.assertFalse(rows['nginx']['installed'])
        self.assertTrue(all(row['negotiation_status'] == 'not_tested' for row in rows.values()))

    def test_installed_stopped_unknown_negotiation(self):
        self.installed('nginx', 'nginx/1.28.0\nbuilt with OpenSSL 3.5.1\nrunning with OpenSSL 3.5.2')
        row = self.inventory()['nginx']
        self.assertTrue(row['installed'])
        self.assertEqual(row['running'], 'not_running')
        self.assertEqual(row['build_crypto']['version'], '3.5.1')
        self.assertEqual(row['reported_runtime_crypto']['version'], '3.5.2')
        self.assertEqual(row['observed_negotiation'], 'unknown')
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertEqual(row['library_capability'], 'unknown')
        self.assertEqual(self.g['report']['negotiations'], [])

    def test_stale_runtime_openssl_multiple_instances(self):
        self.installed('nginx', 'nginx/1.28.0')
        lib = dict(path='/usr/lib/libssl.so.3 (deleted)', implementation='OpenSSL', stale=True)
        self.g['runtime'].return_value = ([dict(name='nginx', pid=i, executable='/usr/bin/nginx',
                                               libraries=[lib], visibility='complete') for i in (1, 2)], False)
        row = self.inventory()['nginx']
        self.assertEqual(len(row['instances']), 2)
        self.assertEqual(len(row['runtime_crypto']), 1)
        self.assertEqual(row['running'], 'running')
        self.assertTrue(any('restart' in r for r in row['recommendations']))
        self.assertEqual(row['application_capability'], 'unknown')

    def test_generic_ssl_mapping_requires_package_brand(self):
        self.installed('nginx', 'nginx/1.28.0')
        lib = dict(path='/usr/lib/libssl.so.3', implementation='unknown', stale=False)
        self.g['runtime'].return_value = ([dict(name='nginx', pid=1, libraries=[lib], visibility='complete')], False)
        self.assertEqual(self.inventory()['nginx']['runtime_crypto'][0]['implementation'], 'unknown')
        for package, expected in [('openssl', 'OpenSSL'), ('libssl3t64:amd64', 'OpenSSL'),
                                  ('libressl', 'LibreSSL'), ('aws-lc', 'AWS-LC')]:
            self.g['application_owner'].return_value = [package]
            self.assertEqual(self.inventory()['nginx']['runtime_crypto'][0]['implementation'], expected)

    def test_alternative_implementations(self):
        detect = self.g['implementation']
        for text, expected in [('LibreSSL/4.0', 'LibreSSL'), ('BoringSSL OpenSSL compatible', 'BoringSSL'),
                               ('AWS-LC OpenSSL', 'AWS-LC'), ('GnuTLS/3.8', 'GnuTLS'),
                               ('rustls/0.23', 'Rustls'), ('/usr/lib/libssl.so.3', 'unknown'),
                               ('/usr/lib/libgnutls.so.30', 'GnuTLS'), ('custom TLS', 'unknown')]:
            self.assertEqual(detect(text), expected)

    def test_curl_backend_is_client_only(self):
        self.installed('curl', 'curl 8.15.0 libcurl/8.15.0 GnuTLS/3.8.10')
        row = self.inventory()['curl']
        self.assertEqual(row['reported_runtime_crypto'], dict(implementation='GnuTLS', version='3.8.10'))
        self.assertEqual(row['build_crypto']['implementation'], 'unknown')
        self.assertEqual(row['application_capability'], 'unknown')

    def test_unknown_stack_does_not_become_go(self):
        self.installed('nginx', 'nginx/1.28.0')
        self.assertEqual(self.inventory()['nginx']['version_output_crypto']['implementation'], 'unknown')

    def test_go_version_does_not_prove_hybrid(self):
        self.installed('caddy', 'v2.10.0')
        row = self.inventory()['caddy']
        self.assertEqual(row['build_crypto']['implementation'], 'Go crypto/tls')
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertTrue(any('OpenSSL' in r for r in row['recommendations']))

    def test_permissions_and_hidden_processes(self):
        self.installed('sshd')
        self.g['runtime'].return_value = ([], True)
        self.g['app_command'].return_value = (None, 'host_keys_unavailable')
        row = self.inventory()['ssh_server']
        self.assertEqual(row['running'], 'unknown')
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertIn('Server -T validation: host_keys_unavailable', row['limitations'])
        self.assertTrue(any('permissions' in r for r in row['recommendations']))

    def test_supported_ssh_is_not_negotiated_or_effective(self):
        self.installed('ssh')
        self.g['app_command'].side_effect = [('OpenSSH_10.0 OpenSSL 3.5.0', None),
                                            ('curve25519-sha256\nmlkem768x25519-sha256', None),
                                            ('ssh-mldsa44-ed25519\nssh-ed25519', None),
                                            ('ssh-mldsa44-ed25519\nssh-ed25519', None)]
        row = self.inventory()['ssh_client']
        self.assertEqual(row['application_capability'], 'hybrid_mlkem')
        self.assertEqual(row['configuration']['effective'], 'unknown')
        self.assertEqual(row['observed_negotiation'], 'unknown')
        self.assertEqual(row['authentication_security'], 'unknown')
        self.assertIn('signature security', row['authentication_note'])
        self.assertNotIn('-G', repr(self.g['app_command'].call_args_list))

    def test_classical_connection_never_changes_capability(self):
        self.installed('haproxy', 'HAProxy version 3.2.1\nBuilt with OpenSSL version : OpenSSL 3.5.0')
        row = self.inventory()['haproxy']
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertEqual(row['build_crypto']['version'], '3.5.0')
        self.assertEqual(row['observed_negotiation'], 'unknown')

    def config(self, key, contents):
        # Restore real scanner while restricting its input to a temporary fixture.
        namespace = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'applications', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), namespace)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config'
            path.write_text(contents)
            namespace['CONFIG_PATHS'] = {key: (str(path),)}
            return namespace['application_config'](key)

    def test_restrictions_and_secret_minimization(self):
        cases = [('nginx', 'ssl_ecdh_curve X25519:prime256v1;\nproxy_pass https://user:secret@host;'),
                 ('apache', 'SSLOpenSSLConfCmd Groups "X25519:P-256"'),
                 ('ssh_client', 'KexAlgorithms curve25519-sha256\nIdentityFile /secret/key'),
                 ('haproxy', 'ssl-default-bind-curves X25519\nssl-default-server-curves P-256\nserver s host:443 ssl curves X448 password secret')]
        for key, text in cases:
            result = self.config(key, text)
            self.assertEqual(result['status'], 'configuration_restricted', key)
            self.assertEqual(result['effective'], 'unknown')
            self.assertNotIn('secret', json.dumps(result))
        scopes = {r['scope'] for r in self.config('haproxy', cases[-1][1])['restrictions']}
        self.assertEqual(scopes, {'frontend', 'backend'})

    def test_absent_overrides_and_expressions_not_ready(self):
        for value in ('', '# no override', 'SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519',
                      'SSLOpenSSLConfCmd Groups DEFAULT', 'SSLOpenSSLConfCmd Groups +X25519'):
            self.assertEqual(self.config('apache', value)['status'], 'unknown')

    def test_json_and_shared_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.g['output'] = str(Path(tmp) / 'applications.json')
            self.g['detect_backend'] = Mock(side_effect=AssertionError('must not initialize package backend'))
            self.assertEqual(self.g['main'](), 0)
            report = json.loads(Path(self.g['output']).read_text())
            self.assertEqual(report['mode'], 'applications')
            self.assertTrue(report['read_only'])
            self.assertEqual(len(report['applications']), 11)
            self.assertEqual(report['summary']['fixes'], 0)
            self.assertEqual(report['application_summary']['observed_hybrid'], 0)

    def test_unsafe_executables_are_not_run(self):
        self.assertIsNone(self.g['trusted_file']('/tmp/arbitrary-program'))
        self.installed('ssh')
        self.g['application_binary'].side_effect = lambda names, trusted=True: None if trusted else '/usr/bin/ssh'
        self.g['app_command'].return_value = (None, 'missing_dependency')
        row = self.inventory()['ssh_client']
        self.assertTrue(row['installed'])
        self.assertEqual(row['application_capability'], 'unknown')
        self.assertTrue(all(call.args[0] is None for call in self.g['app_command'].call_args_list))

    def test_process_maps_permissions_and_selected_libraries(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / '123'
            proc.mkdir()
            (proc / 'comm').write_text('nginx\n')
            (proc / 'exe').symlink_to('/usr/bin/nginx')
            (proc / 'maps').write_text(
                '1-2 r-xp 0 00:00 1 /usr/lib/libssl.so.3 (deleted)\n'
                '2-3 r-xp 0 00:00 2 /usr/lib/libgnutls.so.30\n'
                '3-4 r-xp 0 00:00 3 /unrelated/private-data\n')
            read = Path.read_text
            def contents(path, *args, **kwargs):
                if str(path) == '/proc/mounts':
                    return 'proc /proc proc rw,hidepid=0 0 0'
                return read(path, *args, **kwargs)
            with patch.object(Path, 'glob', return_value=[proc]), patch.object(Path, 'read_text', contents):
                rows, incomplete = self.g['application_processes']()
                self.assertFalse(incomplete)
                self.assertEqual(len(rows), 1)
                self.assertEqual(len(rows[0]['libraries']), 2)
                self.assertTrue(rows[0]['libraries'][0]['stale'])
                self.assertEqual(rows[0]['libraries'][1]['implementation'], 'GnuTLS')
                self.assertNotIn('private-data', json.dumps(rows))
            def denied(path, *args, **kwargs):
                if path.name == 'maps':
                    raise PermissionError
                return contents(path, *args, **kwargs)
            with patch.object(Path, 'glob', return_value=[proc]), patch.object(Path, 'read_text', denied):
                rows, _ = self.g['application_processes']()
                self.assertEqual(rows[0]['visibility'], 'partial')
                self.assertEqual(rows[0]['libraries'], [])

    def test_commands_fail_without_diagnostics_or_secrets(self):
        # Use the unmocked helper from the embedded source.
        namespace = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'applications', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), namespace)
        result = Mock(returncode=1, stdout='', stderr='Permission denied reading /private/secret')
        with patch('subprocess.run', return_value=result):
            text, reason = namespace['app_command']('/usr/bin/sshd', '-T')
        self.assertIsNone(text)
        self.assertEqual(reason, 'permission_denied')
        with patch('subprocess.run', side_effect=FileNotFoundError):
            self.assertEqual(namespace['app_command']('/usr/bin/sshd', '-T'), (None, 'command_unavailable'))

    def test_configuration_permission_denied(self):
        namespace = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'applications', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), namespace)
        namespace['CONFIG_PATHS'] = {'nginx': ('/etc/nginx/nginx.conf',)}
        with patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'stat') as info, \
                patch.object(Path, 'read_text', side_effect=PermissionError):
            info.return_value.st_size = 100
            result = namespace['application_config']('nginx')
        self.assertTrue(result['inaccessible'])
        self.assertEqual(result['status'], 'unknown')

    def test_cli_rejects_conflicts_in_both_orders(self):
        for options in (['--apply'], ['--rollback'], ['--upgrade'], ['--dry-run'], ['--no-local'],
                        ['--policy', 'hybrid'], ['--probe', 'localhost:443'], ['--skip-ports', '22'],
                        ['--probe-ssh', 'localhost'], ['--timeout', '4']):
            for args in (['--applications', *options], [*options, '--applications']):
                result = subprocess.run(['bash', str(SCRIPT), *args], capture_output=True, text=True)
                self.assertEqual(result.returncode, 3, args)
                self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()
