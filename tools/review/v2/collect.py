"""Fresh raw control measurements inside the designated disposable VM only.

No v1 conversion, package changes, evidence installation or production approval.
Unsupported commands are recorded with their actual failures. Operational and
independent interoperability proof remains explicitly unmeasured in this control.
"""

import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import time
import zipfile

from .protocol import ROOT, canonical, digest, validate, MAX_OBJECT, MAX_TOTAL, MAX_ARTIFACTS
from .measurements import COMMANDS


def guard(experiment, privileged=False):
    if (not __debug__ or not re.fullmatch('guest-[0-9a-f]{32}', experiment)
            or privileged and os.geteuid() != 0 or Path.cwd() != Path('/opt/pqc')
            or Path('/sys/class/dmi/id/product_serial').read_text().strip() != experiment):
        raise RuntimeError('designated disposable VM required')


class Recorder:
    def __init__(self, experiment):
        guard(experiment)
        self.experiment = experiment
        self.started = int(time.time())
        self.objects, self.artifacts = {}, {}

    def put(self, value):
        data = canonical(value)
        return self.put_bytes(data, 'application/json')

    def put_bytes(self, data, media):
        key = hashlib.sha256(data).hexdigest()
        limit = 2*1024**2 if media == 'application/json' else MAX_OBJECT
        if (not data or len(data) > limit or key not in self.objects
                and (len(self.objects) >= MAX_ARTIFACTS or sum(len(x) for x in self.objects.values())+len(data) > MAX_TOTAL)):
            raise ValueError('measurement budget exceeded')
        self.objects[key] = data
        self.artifacts[key] = dict(size=len(data), media=media)
        return key

    def run(self, operation, extra=(), input_text=''):
        args = [*COMMANDS[operation], *extra]
        started = int(time.time())
        result = subprocess.run(args, input=input_text, text=True, capture_output=True, timeout=45)
        if max(len(result.stdout), len(result.stderr)) > 256*1024:
            raise ValueError('command output budget exceeded')
        return self.put(dict(schema=2, kind='command', operation=operation, experiment=self.experiment,
                             argv=args, started=started, completed=int(time.time()), exit=result.returncode,
                             stdout=result.stdout, stderr=result.stderr))

    def inventory(self):
        key = self.run('inventory')
        rows = json.loads(self.objects[key])['stdout'].splitlines()
        packages = {}
        for row in rows:
            name, version, status = row.split('\t')
            if status == 'installed':
                if name in packages:
                    raise ValueError('duplicate inventory')
                packages[name] = version
        return key, packages

    def configuration(self):
        paths = [Path('/etc/ssh/ssh_config'), Path('/etc/ssh/sshd_config'),
                 Path('/root/.ssh/config'), Path('/etc/nginx/nginx.conf')]
        for directory in ('/etc/ssh/ssh_config.d', '/etc/ssh/sshd_config.d',
                          '/etc/nginx/conf.d', '/etc/nginx/sites-enabled'):
            paths.extend(Path(directory).glob('*.conf' if 'sites-enabled' not in directory else '*'))
        result = {}
        for path in sorted(paths):
            # Hash config bytes only; never read host keys, certificates or credentials.
            if path.is_file() and path.stat().st_size < 256*1024:
                result[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        return self.put(result)

    def file_identity(self):
        configuration=json.loads(self.objects[self.configuration()])
        return self.run('operational',['stat','-c','%n:%i:%y:%s',*sorted(configuration)])

    def runtime(self):
        def owner(path):
            realpath = self.run('library_realpath', [path])
            resolution = json.loads(self.objects[realpath])
            lines = resolution['stdout'].splitlines()
            target = lines[0] if resolution['exit'] == 0 and len(lines) == 1 and lines[0].startswith('/') else path
            return dict(realpath=realpath, owner=self.run('library_owner', [target]))
        binaries = {}
        for path in ('/usr/bin/openssl', '/usr/bin/ssh', '/usr/sbin/sshd', '/usr/sbin/nginx'):
            linkage = self.run('library_linkage', [path])
            text = json.loads(self.objects[linkage])['stdout']
            paths = re.findall(r'lib(?:ssl|crypto)\.so\S* => (/\S+)', text)
            binaries[path] = dict(linkage=linkage, owners={p: owner(p) for p in paths})
        services = {}
        for service in ('ssh', 'nginx'):
            pid = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', service],
                                          text=True, timeout=10).strip()
            if not re.fullmatch('[1-9][0-9]{0,9}', pid):
                raise ValueError('service process unavailable')
            maps = self.run('process_maps', [f'/proc/{pid}/maps'])
            text = json.loads(self.objects[maps])['stdout']
            paths = sorted(set(re.findall(r'(?m)^.*?(/\S*/lib(?:ssl|crypto)\.so\S*)\s*$', text)))
            services[service] = dict(maps=maps, owners={p: owner(p) for p in paths})
        return self.put(dict(schema=2, kind='runtime', binaries=binaries, services=services))

    def state(self, phase):
        inventory, _ = self.inventory()
        supported = self.run('ssh_supported')
        algorithms = json.loads(self.objects[supported])['stdout'].splitlines()
        known = Path('/root/v2-known-hosts')
        if not known.exists():
            known.write_text(''.join('127.0.0.1 '+p.read_text()
                                    for p in Path('/etc/ssh').glob('ssh_host_*_key.pub')))
        base = ['-oStrictHostKeyChecking=yes', '-oBatchMode=yes', '-oIdentitiesOnly=yes',
                '-oUserKnownHostsFile='+str(known), '-i', '/root/lab-user', '-oConnectTimeout=6']
        def ssh(algorithm=None):
            return self.run('ssh_connection', base + (['-oKexAlgorithms='+algorithm] if algorithm else [])
                            + ['tester@127.0.0.1', "printf 'pqc-v2-ok\\n'"])
        tls_base = ['-brief', '-ign_eof', '-connect', '127.0.0.1:8443', '-tls1_3', '-verify_return_error',
                    '-verify_hostname', 'localhost', '-CAfile', '/root/lab.pem']
        def tls(group=None):
            return self.run('tls_connection', tls_base + (['-groups', group] if group else []),
                            'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
        return self.put(dict(schema=2, kind='state', phase=phase, inventory=inventory,
            configuration=self.configuration(), runtime=self.runtime(),
            ssh=dict(supported=supported, effective=self.run('ssh_effective', ['127.0.0.1']), default=ssh(),
                     forced={a: ssh(a) for a in algorithms if a.startswith(('sntrup', 'mlkem'))
                             or a == 'curve25519-sha256'}),
            tls=dict(supported=self.run('tls_supported'), default=tls(),
                     forced={a: tls(a) for a in ('X25519', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024')})))


def distribution_identity():
    info = platform.freedesktop_os_release()
    policy = json.loads((ROOT / 'compatibility/distributions.json').read_text())
    if info.get('VERSION_CODENAME') not in policy['vendors'].get(info.get('ID'), {}).get('releases', {}):
        raise RuntimeError('unsupported guest distribution')
    arch = subprocess.check_output(['dpkg', '--print-architecture'], text=True, timeout=10).strip()
    if arch not in policy['architectures']:
        raise RuntimeError('unsupported guest architecture')
    return info['ID'], info['VERSION_CODENAME'], arch


def collect(args):
    recorder = Recorder(args.experiment)
    distro, release, architecture = distribution_identity()
    _, before = recorder.inventory()
    config = recorder.configuration()
    states = {s: recorder.state(s) for s in 'ABCD'}
    _, after = recorder.inventory()
    if before != after:
        raise ValueError('control changed packages')
    missing = lambda name: recorder.put(dict(schema=2, kind='unmeasured', requirement=name))
    policy = json.loads((ROOT / 'compatibility/distributions.json').read_text())
    record = dict(schema=2, kind='untrusted_observation', synthetic=False, production_authorized=False,
        identity=dict(repository='wed3/pqc-remediate', commit=args.commit,
                      workflow='.github/workflows/vm-acceptance.yml', run=args.run, attempt=args.attempt,
                      job=args.job, experiment=args.experiment, measurement_code=args.code,
                      policy=digest(policy), started=recorder.started, completed=int(time.time()),
                      expires=recorder.started+30*86400),
        environment=dict(distro=distro, release=release, architecture=architecture,
                         image=dict(source=args.image_source, sha256=args.image_sha256), baseline='cloud',
                         execution=args.execution, inventory=before,
                         services={n: v for n, v in before.items() if n.split(':')[0] in ('openssh-client', 'openssh-server', 'openssl', 'nginx')},
                         configuration=config),
        transaction=dict(before=before, after=after, requested=[], archives=[], baseline_archives=[],
                         resolver=missing('control has no package transaction'),
                         actual=missing('control has no package transaction'), runtime=missing('per-state runtime records only')),
        states=states, acceptance={n: missing(n) for n in ('pre_health','post_health','continuity',
            'fresh_connections','reboot','repeat','rollback','recovery','snapshot',
            'administrator_policy','cli','interoperability')},
        repositories=[], reproduction_of=None, artifacts=recorder.artifacts)
    validate(record)
    target = Path('/opt/pqc/v2-control.zip')
    with target.open('xb') as stream, zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_STORED) as archive:
        archive.writestr('manifest.json', canonical(record))
        for key, data in sorted(recorder.objects.items()):
            archive.writestr('objects/'+key, data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('experiment', 'commit', 'run', 'code', 'image-source', 'image-sha256'):
        parser.add_argument('--'+name, required=True)
    for name in ('attempt', 'job'):
        parser.add_argument('--'+name, required=True, type=int)
    parser.add_argument('--execution', choices=('kvm', 'tcg'), required=True)
    collect(parser.parse_args())


if __name__ == '__main__':
    main()
