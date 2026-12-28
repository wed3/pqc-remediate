"""Recompute causal results from raw command records, never claimed outcomes.

Command records still require independently verified measurement-code and runner
provenance. Parsing output is not proof that a command ran in the claimed guest.
"""

import re
import sys

from .protocol import ROOT

sys.path.insert(0, str(ROOT / 'tools/compatibility'))
from observations import classify, ML, SN, CLASSICAL


COMMANDS = {
    'inventory': ('dpkg-query', '-W', '-f=${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\n'),
    'ssh_supported': ('ssh', '-Q', 'kex'),
    'ssh_effective': ('ssh', '-G'),
    'ssh_connection': ('ssh', '-vv'),
    'tls_supported': ('openssl', 'list', '-tls1_3', '-tls-groups'),
    'tls_connection': ('openssl', 's_client'),
    'library_linkage': ('ldd',),
    'library_owner': ('dpkg-query', '-S'),
    'process_maps': ('cat',),
}


def command(objects, key, operation, success=True):
    item = objects.json(key)
    identity = objects.manifest['identity']
    if set(item) != {'schema', 'kind', 'experiment', 'operation', 'argv', 'started',
                     'completed', 'exit', 'stdout', 'stderr'}:
        raise ValueError('invalid command record')
    prefix = COMMANDS[operation]
    if (item['schema'] != 2 or item['kind'] != 'command' or item['operation'] != operation
            or item['experiment'] != identity['experiment']
            or not isinstance(item['argv'], list) or len(item['argv']) > 64
            or any(not isinstance(x, str) or len(x) > 1024 for x in item['argv'])
            or tuple(item['argv'][:len(prefix)]) != prefix
            or any(type(item[k]) is not int for k in ('started', 'completed', 'exit'))
            or not identity['started'] <= item['started'] <= item['completed'] <= identity['completed']
            or not all(isinstance(item[k], str) and len(item[k]) <= 256*1024 for k in ('stdout', 'stderr'))
            or success and item['exit'] != 0):
        raise ValueError('command identity, execution interval or outcome mismatch')
    return item


def inventory(objects, key):
    item = command(objects, key, 'inventory')
    result = {}
    for row in item['stdout'].splitlines():
        fields = row.split('\t')
        if len(fields) != 3:
            raise ValueError('invalid inventory columns')
        if fields[2] != 'installed':
            continue
        fields = fields[:2]
        if not re.fullmatch(r'[a-z0-9.+-]+:(amd64|arm64|all)', fields[0]):
            raise ValueError('invalid architecture-qualified inventory')
        name, version = fields
        if name in result or not re.fullmatch(r'[a-zA-Z0-9.+:~\-]+', version):
            raise ValueError('duplicate or invalid inventory entry')
        result[name] = version
    if not result:
        raise ValueError('empty inventory')
    return result


def ssh_result(objects, key, requested=None):
    item = command(objects, key, 'ssh_connection', success=False)
    args = item['argv']
    security = ('-oStrictHostKeyChecking=yes', '-oBatchMode=yes')
    if (not all(args.count(x) == 1 for x in security)
            or any(x.startswith(('-oStrictHostKeyChecking=', '-oBatchMode=')) and x not in security for x in args)
            or any(x in args for x in ('-o', '-J', '-W'))
            or any(x.lower().startswith(('-oproxycommand', '-oproxyjump')) for x in args)):
        raise ValueError('unauthenticated SSH host or interactive authentication')
    forced = [x for x in args if x.startswith('-oKexAlgorithms=')]
    if forced != ([] if requested is None else ['-oKexAlgorithms='+requested]):
        raise ValueError('SSH request binding mismatch')
    if item['exit']:
        if requested is not None and 'no matching key exchange method' in item['stderr']:
            return 'rejected'
        return 'failed'
    matches = re.findall(r'(?m)^.*kex: algorithm: (\S+)\s*$', item['stderr'])
    if (len(matches) != 1 or 'Authenticated to ' not in item['stderr']
            or 'Exit status 0' not in item['stderr'] or item['stdout'] != 'pqc-v2-ok\n'
            or requested is not None and matches[0] != requested):
        raise ValueError('SSH negotiation, authentication or application proof missing')
    return matches[0]


def tls_result(objects, key, requested=None):
    item = command(objects, key, 'tls_connection', success=False)
    args = item['argv']
    if (args.count('-verify_return_error') != 1 or args.count('-CAfile') != 1
            or args.count('-verify_hostname') != 1 or '-verify_quiet' in args):
        raise ValueError('verified TLS trust required')
    groups = [i for i, x in enumerate(args) if x == '-groups']
    if (requested is None and groups or requested is not None
            and (len(groups) != 1 or groups[0]+1 >= len(args) or args[groups[0]+1] != requested)):
        raise ValueError('TLS request binding mismatch')
    if item['exit']:
        if requested is not None and 'alert handshake failure' in item['stderr']:
            return 'rejected'
        return 'failed'
    matches = re.findall(r'(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key): ([^,\s]+)',
                         item['stderr'])
    if (len(matches) != 1 or 'TLSv1.3' not in item['stderr']
            or not any(x in item['stderr'] for x in ('Verification: OK', 'Verify return code: 0 (ok)'))
            or not re.search(r'HTTP/1\.[01] 200\b', item['stdout']) or 'ready' not in item['stdout']
            or requested is not None and matches[0] != requested):
        raise ValueError('TLS negotiation, certificate verification or application proof missing')
    return matches[0]


def probe(objects, data, protocol):
    required = {'supported', 'default', 'forced'} | ({'effective'} if protocol == 'ssh' else set())
    if not isinstance(data, dict) or set(data) != required or not isinstance(data['forced'], dict):
        raise ValueError('invalid protocol measurement references')
    supported = command(objects, data['supported'], protocol+'_supported')['stdout']
    supported = re.split(r'[:\s]+', supported.strip())
    if protocol == 'tls':
        aliases = {'x25519': 'X25519', 'x448': 'X448'}
        supported = [aliases.get(x, x) for x in supported]
    available = sorted(set(supported))
    known = {x.lower() for x in ML | SN | CLASSICAL}
    if not available or any(x.lower() not in known for x in available):
        raise ValueError('unknown or missing algorithm availability')
    if not set(data['forced']) <= set(available):
        raise ValueError('forced measurement outside available algorithms')
    if protocol == 'ssh':
        effective = command(objects, data['effective'], 'ssh_effective')['stdout']
        values = re.findall(r'(?m)^kexalgorithms (\S+)$', effective)
        if len(values) != 1 or not set(values[0].split(',')) <= set(available):
            raise ValueError('invalid effective SSH policy')
        parser = ssh_result
    else:
        parser = tls_result
    return dict(available=available, default=parser(objects, data['default']),
                forced={name: parser(objects, key, name) for name, key in data['forced'].items()})


def four_states(objects):
    record = objects.manifest
    states = {}
    configurations = {}
    runtimes = {}
    for phase in 'ABCD':
        item = objects.json(record['states'][phase])
        if set(item) != {'schema', 'kind', 'phase', 'configuration', 'inventory', 'ssh', 'tls', 'runtime'}:
            raise ValueError('invalid state record')
        if item['schema'] != 2 or item['kind'] != 'state' or item['phase'] != phase:
            raise ValueError('state identity mismatch')
        expected = record['transaction']['before' if phase in 'AD' else 'after']
        if inventory(objects, item['inventory']) != expected:
            raise ValueError('measured package state differs from transaction')
        # Read configuration bytes rather than trusting an undeclared digest.
        objects.read(item['configuration'])
        configurations[phase] = item['configuration']
        runtimes[phase] = runtime(objects, item['runtime'], expected)
        states[phase] = {p: probe(objects, item[p], p) for p in ('ssh', 'tls')}
    if configurations['A'] != configurations['B'] or configurations['C'] != configurations['D']:
        raise ValueError('four-state configurations are not equivalent')
    return dict(states=states, outcomes={p: classify(*(states[s][p] for s in 'ABCD'))
                                        for p in ('ssh', 'tls')}, runtimes=runtimes, runtime_verified=True)


def runtime(objects, key, packages):
    """Check live and linked SSL/crypto ownership against measured inventory."""
    item = objects.json(key)
    if set(item) != {'schema', 'kind', 'binaries', 'services'} or item['schema'] != 2 or item['kind'] != 'runtime':
        raise ValueError('invalid runtime proof')
    binaries = ('/usr/bin/openssl', '/usr/bin/ssh', '/usr/sbin/sshd', '/usr/sbin/nginx')
    if set(item['binaries']) != set(binaries) or set(item['services']) != {'ssh', 'nginx'}:
        raise ValueError('incomplete runtime scope')
    owners = {}

    def ownership(paths, references):
        if set(paths) != set(references):
            raise ValueError('incomplete library ownership')
        result = {}
        for path in paths:
            receipt = command(objects, references[path], 'library_owner')
            if receipt['argv'] != ['dpkg-query', '-S', path]:
                raise ValueError('library ownership command mismatch')
            lines = receipt['stdout'].splitlines()
            if len(lines) != 1 or ': ' not in lines[0]:
                raise ValueError('ambiguous library ownership')
            owner, reported = lines[0].split(': ', 1)
            if reported != path or owner not in packages or not owner.startswith(('libssl3:', 'libssl3t64:')):
                raise ValueError('unmanaged runtime library')
            result[path] = owner
        return result

    for binary in binaries:
        data = item['binaries'][binary]
        if set(data) != {'linkage', 'owners'}:
            raise ValueError('invalid binary linkage proof')
        receipt = command(objects, data['linkage'], 'library_linkage')
        if receipt['argv'] != ['ldd', binary] or 'not found' in receipt['stdout']:
            raise ValueError('library linkage command mismatch or missing runtime')
        paths = re.findall(r'lib(?:ssl|crypto)\.so\S* => (/\S+)', receipt['stdout'])
        if not paths or any('(deleted)' in path for path in paths):
            raise ValueError('unmeasured or deleted runtime')
        owners[binary] = ownership(paths, data['owners'])
    openssl = owners['/usr/bin/openssl']
    if (not any('/libssl.so' in path for path in openssl)
            or not any('/libcrypto.so' in path for path in openssl)
            or len(set(openssl.values())) != 1):
        raise ValueError('inconsistent OpenSSL provider ownership')
    for service, data in item['services'].items():
        if set(data) != {'maps', 'owners'}:
            raise ValueError('invalid service runtime proof')
        receipt = command(objects, data['maps'], 'process_maps')
        if (len(receipt['argv']) != 2 or not re.fullmatch(r'/proc/[1-9][0-9]{0,9}/maps', receipt['argv'][1])
                or '(deleted)' in receipt['stdout']):
            raise ValueError('unavailable or stale service runtime')
        paths = sorted(set(re.findall(r'(?m)^.*?(/\S*/lib(?:ssl|crypto)\.so\S*)\s*$', receipt['stdout'])))
        mapped = ownership(paths, data['owners'])
        if not mapped or not set(mapped.values()) <= set(openssl.values()):
            raise ValueError('service and CLI runtime differ')
        owners[service] = mapped
    return owners
