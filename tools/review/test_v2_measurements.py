"""Synthetic command transcripts. No network, guests, keys or production grants."""

import copy
from pathlib import Path
import tempfile
import unittest

from test_v2 import fixture, NOW
from v2.measurements import COMMANDS, four_states
from v2.protocol import Objects
from v2.collect import Recorder, distribution_identity
from unittest.mock import patch

C, M, X = 'curve25519-sha256', 'mlkem768x25519-sha256', 'X25519'


def measurements(directory, epoch=NOW, run="1", experiment="guest-"+"1"*32):
    record, put = fixture(directory)
    record['identity'].update(started=epoch-60, completed=epoch, expires=epoch+86400,
                              run=run, experiment=experiment)
    for inventory in (record['environment']['inventory'], record['transaction']['before'], record['transaction']['after']):
        inventory['libssl3:amd64'] = '1'
    def command(operation, stdout='', stderr='', extra=(), status=0):
        return put(dict(schema=2, kind='command', experiment=record['identity']['experiment'],
                        operation=operation, argv=[*COMMANDS[operation], *extra],
                        started=epoch-20, completed=epoch-10, exit=status, stdout=stdout, stderr=stderr))

    def connection(protocol, algorithm, requested=False):
        if protocol == 'ssh':
            return command('ssh_connection', 'pqc-v2-ok\n',
                           f'debug1: kex: algorithm: {algorithm}\nAuthenticated to lab\ndebug1: Exit status 0\n',
                           ['-oStrictHostKeyChecking=yes', '-oBatchMode=yes'] +
                           (['-oKexAlgorithms='+algorithm] if requested else []))
        return command('tls_connection', 'HTTP/1.0 200 OK\n\nready\n',
                       f'Protocol version: TLSv1.3\nVerification: OK\nNegotiated TLS1.3 group: {algorithm}\n',
                       ['-verify_return_error', '-CAfile', '/lab/v2/server.pem', '-verify_hostname', 'lab.test'] +
                       (['-groups', algorithm] if requested else []))

    library_paths = ['/usr/lib/libssl.so.3', '/usr/lib/libcrypto.so.3']
    owner_refs = {p: command('library_owner', f'libssl3:amd64: {p}\n', extra=[p]) for p in library_paths}
    linkage = '\n'.join(f'lib{n}.so.3 => /usr/lib/lib{n}.so.3 (0x123)' for n in ('ssl', 'crypto'))
    runtime = put(dict(schema=2, kind='runtime',
                       binaries={b: dict(linkage=command('library_linkage', linkage, extra=[b]), owners=owner_refs)
                                 for b in ('/usr/bin/openssl', '/usr/bin/ssh', '/usr/sbin/sshd', '/usr/sbin/nginx')},
                       services={s: dict(maps=command('process_maps', '\n'.join(library_paths),
                                                      extra=['/proc/123/maps']), owners=owner_refs)
                                 for s in ('ssh', 'nginx')}))
    inventories = {}
    for phase in 'ABCD':
        algorithms = [C] if phase in 'AD' else [C, M]
        default = algorithms[-1]
        packages = record['transaction']['before' if phase in 'AD' else 'after']
        inventory = command('inventory', ''.join(f'{n}\t{v}\tinstalled\n' for n, v in packages.items()))
        inventories[phase] = inventory
        config = put({'ssh': 'original' if phase in 'AB' else 'remediated', 'synthetic': True})
        if phase == 'A':
            record['environment']['configuration'] = config
        state = dict(schema=2, kind='state', phase=phase, configuration=config, inventory=inventory,
                     ssh=dict(supported=command('ssh_supported', '\n'.join(algorithms)),
                              effective=command('ssh_effective', 'kexalgorithms '+','.join(algorithms)),
                              default=connection('ssh', default),
                              forced={a: connection('ssh', a, True) for a in algorithms}),
                     tls=dict(supported=command('tls_supported', X), default=connection('tls', X),
                              forced={X: connection('tls', X, True)}),
                     runtime=runtime)
        record['states'][phase] = put(state)
    record['transaction']['resolver'] = command('resolver',
        'Inst openssh-client [1] (2 Synthetic:noble-updates [amd64])\n',
        extra=['openssh-client:amd64=2'])
    record['transaction']['actual'] = put(dict(schema=2, kind='installed_transaction',
                                              before=inventories['A'], after=inventories['C']))
    return record, put, command


class Measurements(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record, self.put, self.command = measurements(self.root)

    def store(self):
        return Objects(self.root, self.record)

    def alter(self, phase, callback):
        data = self.store().json(self.record['states'][phase])
        callback(data)
        self.record['states'][phase] = self.put(data)

    def test_collector_rejects_unsupported_distribution_before_dpkg(self):
        with patch('v2.collect.platform.freedesktop_os_release', return_value={'ID': 'unsupported'}), \
             patch('v2.collect.subprocess.check_output') as command:
            with self.assertRaises(RuntimeError):
                distribution_identity()
            command.assert_not_called()

    def test_collector_distribution_identity(self):
        with patch('v2.collect.platform.freedesktop_os_release', return_value={'ID': 'ubuntu', 'VERSION_CODENAME': 'jammy'}), \
             patch('v2.collect.subprocess.check_output', return_value='amd64\n'):
            self.assertEqual(distribution_identity(), ('ubuntu', 'jammy', 'amd64'))

    def test_collector_refuses_host(self):
        with patch('v2.collect.subprocess.run') as run:
            with self.assertRaises(RuntimeError):
                Recorder('not-a-designated-guest')
            run.assert_not_called()

    def test_causal_package_improvement(self):
        result = four_states(self.store())
        self.assertEqual(result['outcomes'], dict(ssh='first_hybrid_capability', tls='ordinary_maintenance'))
        self.assertTrue(result['runtime_verified'])
        self.assertTrue(self.record['synthetic'])

    def test_configuration_equivalence(self):
        c = self.store().json(self.record['states']['C'])
        self.alter('D', lambda d: d.update(ssh=c['ssh']))
        self.assertEqual(four_states(self.store())['outcomes']['ssh'], 'configuration_only')

    def test_claimed_outcomes_rejected(self):
        self.alter('A', lambda d: d.update(outcomes={'ssh': 'new_pqc_capability'}))
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_missing_authentication(self):
        self.alter('C', lambda d: d['ssh'].update(default=self.command('ssh_connection',
                   'pqc-v2-ok\n', f'kex: algorithm: {M}\nExit status 0\n',
                   ['-oStrictHostKeyChecking=yes', '-oBatchMode=yes'])))
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_older_tls_explicit_availability_fallback(self):
        for phase in 'ABCD':
            def fallback(d):
                d['tls']['supported'] = self.command('tls_supported', stderr='Unknown option: -tls-groups', status=1)
                for group in ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'):
                    d['tls']['forced'][group] = self.command('tls_connection',
                        stderr=f'Call to SSL_CONF_cmd(-groups, {group}) failed', status=1,
                        extra=['-verify_return_error', '-CAfile', '/lab/v2/server.pem',
                               '-verify_hostname', 'lab.test', '-groups', group])
            self.alter(phase, fallback)
        result = four_states(self.store())
        self.assertEqual(result['outcomes']['tls'], 'ordinary_maintenance')
        self.assertEqual(len(result['states']['A']['tls']['unsupported_client_requests']), 3)

    def test_missing_tls_verification(self):
        self.alter('C', lambda d: d['tls'].update(default=self.command('tls_connection',
                   'HTTP/1.0 200 OK\n\nready\n', f'TLSv1.3\nPeer Temp Key: {X}\n')))
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_explicit_library_alias_proof(self):
        for phase in 'ABCD':
            def resolve(d):
                runtime = self.store().json(d['runtime'])
                for data in runtime['binaries'].values():
                    for path in list(data['owners']):
                        physical = path.replace('/usr/lib/', '/usr/lib/physical/')
                        data['owners'][path] = dict(
                            realpath=self.command('library_realpath', physical+'\n', extra=[path]),
                            owner=self.command('library_owner', 'libssl3:amd64: '+physical+'\n', extra=[physical]))
                d['runtime'] = self.put(runtime)
            self.alter(phase, resolve)
        self.assertTrue(four_states(self.store())['runtime_verified'])

    def test_forged_library_alias_rejected(self):
        def resolve(d):
            runtime = self.store().json(d['runtime'])
            data = next(iter(runtime['binaries'].values()))
            path = next(iter(data['owners']))
            data['owners'][path] = dict(realpath=self.command('library_realpath', '/elsewhere\n', extra=[path]),
                                       owner=data['owners'][path])
            d['runtime'] = self.put(runtime)
        self.alter('A', resolve)
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_anonymous_deleted_mapping_is_not_a_stale_crypto_library(self):
        for phase in 'ABCD':
            def anonymous(d):
                runtime = self.store().json(d['runtime'])
                maps = runtime['services']['nginx']['maps']
                receipt = self.store().json(maps)
                receipt['stdout'] += '\n/dev/zero (deleted)\n'
                runtime['services']['nginx']['maps'] = self.put(receipt)
                d['runtime'] = self.put(runtime)
            self.alter(phase, anonymous)
        self.assertTrue(four_states(self.store())['runtime_verified'])

    def test_deleted_crypto_mapping_still_blocks(self):
        def stale(d):
            runtime = self.store().json(d['runtime'])
            maps = runtime['services']['nginx']['maps']
            receipt = self.store().json(maps)
            receipt['stdout'] += '\n/usr/lib/libcrypto.so.3 (deleted)\n'
            runtime['services']['nginx']['maps'] = self.put(receipt)
            d['runtime'] = self.put(runtime)
        self.alter('A', stale)
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_wrong_inventory(self):
        self.alter('C', lambda d: d.update(inventory=self.command('inventory',
                   'openssh-client:amd64\t0\tinstalled\n')))
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_environment_configuration_binding(self):
        self.record['environment']['configuration'] = self.put({'unrelated': True})
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_wrong_configuration(self):
        self.alter('D', lambda d: d.update(configuration=self.put({'different': True})))
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_foreign_experiment(self):
        key = self.store().json(self.record['states']['A'])['inventory']
        receipt = self.store().json(key)
        receipt['experiment'] = 'guest-'+'f'*32
        self.alter('A', lambda d: d.update(inventory=self.put(receipt)))
        with self.assertRaises(ValueError):
            four_states(self.store())

    def test_unexpected_command(self):
        key = self.store().json(self.record['states']['A'])['inventory']
        receipt = self.store().json(key)
        receipt['argv'] = ['sh', '-c', 'echo spoofed']
        self.alter('A', lambda d: d.update(inventory=self.put(receipt)))
        with self.assertRaises(ValueError):
            four_states(self.store())
