"""Authentication and targeted preview fixtures; all writes stay in temporary paths."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from test_applications import SCRIPT, SOURCE

SHELL = SCRIPT.read_text().split('# ------------------------------------------------------------------ main ---')[0]
HYBRID = 'ssh-mldsa44-ed25519'
CERT = '''Certificate:
    Signature Algorithm: ML-DSA-65
        Not After : Dec 28 00:00:00 2027 GMT
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (3072 bit)
    Signature Algorithm: ML-DSA-65
'''


class Authentication(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.g = {'__name__': 'test'}
        with patch.object(sys, 'argv', ['-', str(SCRIPT), 'applications', 'hybrid', '', '1', '0', 'test']):
            exec(compile(SOURCE, str(SCRIPT), 'exec'), self.g)

    def test_verified_signatures_and_unknown(self):
        expected = {HYBRID: 'hybrid_mldsa_ed25519', HYBRID + '-cert': 'hybrid_mldsa_ed25519',
                    'ssh-rsa': 'classical_rsa', 'rsa-sha2-512': 'classical_rsa',
                    'ssh-ed25519': 'classical_ed25519', 'ecdsa-sha2-nistp256': 'classical_ecdsa',
                    'id-MLDSA65-ECDSA-P384-SHA512': 'hybrid_signature',
                    '1.3.6.1.5.5.7.6.39': 'hybrid_mldsa_ed25519',
                    'unverified-mldsa-hybrid': 'unknown', 'mlkem768x25519-sha256': 'unknown',
                    '+ssh-ed25519': 'unknown', None: 'unknown'}
        for algorithm, family in expected.items():
            self.assertEqual(self.g['signature_family'](algorithm), family, algorithm)
        for size in (44, 65, 87):
            for algorithm in (f'ML-DSA-{size}', f'MLDSA{size}', f'id-ml-dsa-{size}'):
                self.assertEqual(self.g['signature_family'](algorithm), 'post_quantum_mldsa')

    def test_public_metadata_only_and_symlinks_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private = root / 'ssh_host_secret_key'
            private.write_text('PRIVATE SENTINEL')
            (root / 'ssh_host_ed25519_key.pub').write_text('ssh-ed25519 AAAA comment-secret\n')
            (root / 'ssh_host_mldsa_key.pub').write_text(HYBRID + ' AAAA comment-secret\n')
            (root / 'ssh_host_link_key.pub').symlink_to(private)
            result = self.g['public_host_keys'](root)
            self.assertEqual({r['family'] for r in result['keys']},
                             {'classical_ed25519', 'hybrid_mldsa_ed25519'})
            self.assertTrue(result['inaccessible'])
            self.assertNotIn('SENTINEL', str(result))
            self.assertNotIn('AAAA', str(result))
            self.assertNotIn('comment-secret', str(result))
            with patch.object(Path, 'open', side_effect=PermissionError):
                result = self.g['public_host_keys'](root)
            self.assertEqual(result['status'], 'unavailable')
            self.assertTrue(result['inaccessible'])

    def test_configured_supported_and_observed_are_independent(self):
        self.g.update(application_binary=Mock(return_value='/usr/bin/ssh'),
                      public_host_keys=Mock(return_value=dict(status='unavailable', keys=[])),
                      app_command=Mock(side_effect=[(HYBRID + '\nssh-ed25519', None), (HYBRID, None)]))
        config = '  HOSTKEYALGORITHMS\tssh-ed25519\n PubkeyAcceptedAlgorithms   ' + HYBRID
        result = self.g['ssh_authentication']('ssh_server', '/usr/bin/sshd', config, 'sshd -G')
        self.assertEqual(result['configured_host_algorithms'][0]['family'], 'classical_ed25519')
        self.assertEqual(result['accepted_user_signature_algorithms'][0]['family'], 'hybrid_mldsa_ed25519')
        self.assertEqual(result['observed_host_signature']['status'], 'not_tested')
        self.assertEqual(result['successful_user_authentication']['status'], 'not_tested')
        self.assertIn('server capability unverified', result['capability_source'])

    def test_certificate_key_issuer_parameters_and_expiration(self):
        result = self.g['certificate_metadata'](CERT)
        self.assertEqual(result['public_key']['family'], 'classical_rsa')
        self.assertEqual(result['issuer_signature']['family'], 'post_quantum_mldsa')
        self.assertEqual(result['parameters'], ['(3072 bit)'])
        self.assertIn('2027', result['not_after'])
        self.assertEqual(result['handshake_signature']['status'], 'not_tested')
        inverse = self.g['certificate_metadata'](CERT.replace('ML-DSA-65', 'sha256WithRSAEncryption')
                                               .replace('rsaEncryption', 'ML-DSA-87'))
        self.assertEqual(inverse['public_key']['family'], 'post_quantum_mldsa')
        self.assertEqual(inverse['issuer_signature']['family'], 'classical_rsa')
        self.assertEqual(self.g['certificate_metadata']('')['public_key']['family'], 'unknown')

    def test_certificate_private_directives_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'nginx.conf'
            config.write_text('ssl_certificate /public/cert.pem;\nssl_certificate_key /private/key.pem;\n')
            self.g.update(CONFIG_PATHS={'nginx': (str(config),)},
                          application_binary=Mock(return_value='/usr/bin/openssl'),
                          app_command=Mock(return_value=(CERT, None)))
            result = self.g['application_certificates']('nginx')
            self.assertEqual(result['status'], 'observed')
            self.g['app_command'].assert_called_once_with('/usr/bin/openssl', 'x509', '-in',
                                                          '/public/cert.pem', '-noout', '-text')
            with patch.object(Path, 'read_text', side_effect=PermissionError):
                result = self.g['application_certificates']('nginx')
            self.assertEqual(result['status'], 'unavailable')
            self.assertTrue(result['inaccessible'])

    def test_partial_client_inspection_does_not_execute_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'ssh_config'
            config.write_text('Match exec "touch /never-run"\n HostKeyAlgorithms ' + HYBRID +
                              '\n IdentityFile /private/id\n KexAlgorithms curve25519-sha256\n')
            self.g['CONFIG_PATHS'] = {'ssh_client': (str(config),)}
            with patch.object(subprocess, 'run') as run:
                text, reason = self.g['client_signature_config']()
            run.assert_not_called()
            self.assertIsNone(reason)
            self.assertNotIn('IdentityFile', text)
            self.assertNotIn('exec', text)
            self.assertIn(HYBRID, text)

    def test_selected_preview_reorders_only_allowed_algorithms(self):
        classical, hybrid = 'curve25519-sha256', 'mlkem768x25519-sha256'
        self.g.update(application_binary=Mock(return_value='/usr/bin/ssh'),
                      client_signature_config=Mock(return_value=('KexAlgorithms ' + classical + ',' + hybrid, None)),
                      app_command=Mock(return_value=(hybrid + '\n' + classical + '\nsntrup761x25519-sha512', None)),
                      application_config=Mock(side_effect=AssertionError('unrelated service inspected')))
        self.assertEqual(self.g['remediation_preview']('ssh-client'), 1)
        result = self.g['report']['remediation']
        change = result['proposed_changes'][0]
        self.assertEqual(change['proposed'], hybrid + ',' + classical)
        self.assertEqual(set(change['proposed'].split(',')), set(change['current'].split(',')))
        self.assertFalse(result['apply_supported'])
        self.assertTrue(self.g['report']['read_only'])
        self.g['client_signature_config'].return_value = ('KexAlgorithms ' + hybrid + ',' + classical, None)
        self.g['remediation_preview']('ssh-client')
        self.assertEqual(self.g['report']['remediation']['proposed_changes'], [])
        self.g['client_signature_config'].return_value = ('KexAlgorithms ' + classical, None)
        self.g['remediation_preview']('ssh-client')
        self.assertEqual(self.g['report']['remediation']['proposed_changes'], [])
        self.assertTrue(any('allowlist' in b for b in self.g['report']['remediation']['blocked']))

    def test_invalid_server_config_has_no_proposal(self):
        self.g.update(application_binary=Mock(return_value='/usr/bin/sshd'),
                      application_sshd_config=Mock(return_value=(None, 'configuration_or_command_unavailable', None)),
                      app_command=Mock(return_value=(None, 'missing_dependency')))
        self.g['remediation_preview']('ssh-server')
        result = self.g['report']['remediation']
        self.assertEqual(result['proposed_changes'], [])
        self.assertTrue(any('unavailable' in b for b in result['blocked']))

    def test_cli_targeted_apply_and_conflicts_refused_before_inspection(self):
        for options in (['--apply'], ['--rollback'], ['--upgrade'], ['--applications'],
                        ['--probe-ssh', 'localhost'], ['--policy', 'strict'], ['--no-local']):
            for args in (['--remediate', 'nginx', '--dry-run', *options],
                         [*options, '--remediate', 'nginx', '--dry-run']):
                result = subprocess.run([str(SCRIPT), *args], capture_output=True, text=True)
                self.assertEqual(result.returncode, 3, args)
                self.assertNotIn('Traceback', result.stderr)
        for args in (['--remediate'], ['--remediate', 'bad', '--dry-run'], ['--remediate', 'nginx']):
            result = subprocess.run([str(SCRIPT), *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 3)

    def test_nginx_preview_only_queries_selected_component(self):
        self.g.update(application_binary=Mock(return_value='/usr/bin/nginx'),
                      application_config=Mock(return_value=dict(status='unknown')),
                      nginx_group_directives=Mock(return_value=[]),
                      app_command=Mock(side_effect=AssertionError('unnecessary executable query')))
        self.g['remediation_preview']('nginx')
        self.g['application_config'].assert_called_once_with('nginx')
        self.g['app_command'].assert_not_called()
        self.assertEqual(self.g['report']['remediation']['affected_service'], 'nginx')

    def test_probe_selected_host_signature_requires_newkeys(self):
        for complete in (True, False):
            fixture = ('debug2: peer server KEXINIT proposal\n'
                       'debug2: KEX algorithms: mlkem768x25519-sha256\n'
                       'debug2: host key algorithms: ' + HYBRID + ',ssh-ed25519\n'
                       'debug1: kex: algorithm: mlkem768x25519-sha256\n'
                       'debug1: kex: host key algorithm: ssh-ed25519\n')
            if complete:
                fixture += 'debug1: SSH2_MSG_NEWKEYS received\n'
            with tempfile.TemporaryDirectory() as tmp:
                command = SHELL + '''
JREC="$1/records"; JSON_FILE="$1/report.json"; : > "$JREC"
timeout() { shift; "$@"; }
ssh() { printf "%s" "$PQC_FIXTURE"; }
probe_ssh localhost 22
write_json 0
'''
                result = subprocess.run(['bash', '-s', '--', tmp], input=command,
                                        env=dict(os.environ, PQC_FIXTURE=fixture), capture_output=True, text=True)
                expected = 'ssh-ed25519' if complete else 'unknown'
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('observed host key algorithm: ' + expected + ';', result.stdout)
                report = json.loads((Path(tmp) / 'report.json').read_text())
                observed = report['authentication_observations'][0]
                self.assertEqual(observed['algorithm'], expected)
                self.assertEqual(observed['successful_user_authentication'], 'not_tested')
                self.assertEqual(report['negotiations'][0]['family'], 'hybrid_mlkem' if complete else 'unknown')
                self.assertIn('checks', report)
                self.assertIn('summary', report)

    def test_chain_parser_keeps_certificates_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = Path(tmp) / 'certificates.txt'
            text.write_text('0: Certificate\n' + CERT + '\n1: Certificate\n' +
                            CERT.replace('ML-DSA-65', 'ecdsa-with-SHA384'))
            self.g.update(action='certificate_text', remediation_target=str(text))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(self.g['main'](), 0)
        certificates = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(certificates), 2)
        self.assertEqual(certificates[0]['issuer_signature']['family'], 'post_quantum_mldsa')
        self.assertEqual(certificates[1]['issuer_signature']['family'], 'classical_ecdsa')
        self.assertEqual(certificates[0]['handshake_signature']['status'], 'not_tested')

    def test_nginx_preview_redacts_unrelated_values_and_preserves_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'nginx.conf'
            original = ('ssl_ecdh_curve X25519MLKEM768:X25519;\n'
                        'ssl_certificate_key /private/secret;\nproxy_set_header Authorization secret;\n')
            config.write_text(original)
            self.g['CONFIG_PATHS'] = {'nginx': (str(config),)}
            result = self.g['nginx_group_directives']()
            self.assertEqual(result, [dict(directive='ssl_ecdh_curve', value='X25519MLKEM768:X25519')])
            self.assertNotIn('secret', str(result))
            self.assertEqual(config.read_text(), original)

    def test_preview_cli_json_compatibility_and_repeatability(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'preview.json'
            unrelated = Path(tmp) / 'unrelated'
            unrelated.write_text('preserved')
            results = []
            for _ in range(2):
                run = subprocess.run([str(SCRIPT), '--remediate', 'nginx', '--dry-run',
                                      '--json', str(output), '--quiet'], capture_output=True, text=True)
                self.assertEqual(run.returncode, 1, run.stderr)
                report = json.loads(output.read_text())
                self.assertTrue(report['read_only'])
                self.assertEqual(report['mode'], 'remediation_preview')
                for field in ('checks', 'summary', 'policy', 'negotiations', 'exit_code'):
                    self.assertIn(field, report)
                results.append(report['remediation'])
            self.assertEqual(results[0], results[1])
            self.assertEqual(unrelated.read_text(), 'preserved')

    def test_backup_original_preserved_and_created_file_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'config'
            created = Path(tmp) / 'created'
            file.write_text('original')
            command = SHELL + '''
STATE_DIR="$1/backups"
backup_file "$1/config"
printf changed > "$1/config"
backup_file "$1/config"
backup_file "$1/created"
printf created > "$1/created"
backup_file "$1/created"
restore_files "$RUN_DIR"
'''
            result = subprocess.run(['bash', '-s', '--', tmp], input=command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(file.read_text(), 'original')
            self.assertFalse(created.exists())
            manifest = next((Path(tmp) / 'backups').glob('*/manifest')).read_text().splitlines()
            self.assertEqual(len(manifest), 2)

    def test_rejected_sshd_change_restores_temp_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'sshd_config').write_text('# original\n')
            unrelated = root / 'nginx.conf'
            unrelated.write_text('unrelated')
            command = SHELL.replace('/etc/ssh', tmp) + '''
STATE_DIR="$1/backups"
ssh_pq_list() { echo mlkem768x25519-sha256; }
reject_sshd() { return 1; }
reload_service() { echo UNEXPECTED_RELOAD; return 1; }
apply_sshd reject_sshd curve25519-sha256
'''
            result = subprocess.run(['bash', '-s', '--', tmp], input=command, capture_output=True, text=True)
            self.assertIn('rejected the change', result.stdout)
            self.assertNotIn('UNEXPECTED_RELOAD', result.stdout)
            self.assertEqual((root / 'sshd_config').read_text(), '# original\n')
            self.assertEqual(unrelated.read_text(), 'unrelated')


if __name__ == '__main__':
    unittest.main()
