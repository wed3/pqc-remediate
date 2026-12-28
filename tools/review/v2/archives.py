"""Retain actual signed distribution indexes and exact binary package archives.

Only policy-selected official HTTPS repositories are read. No APT configuration,
package installation, imported keys or archive extraction is used here.
"""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tempfile
import time

from .protocol import MAX_OBJECT, MAX_TOTAL
from .origin import signed_release, package_entries
from repositories import checksum, fetch, unpack, validate_release


class MissingArchives(ValueError):
    def __init__(self, packages):
        self.packages = sorted(packages)
        super().__init__('exact installed/candidate versions absent from retained signed indexes')


class Collector:
    def __init__(self, recorder, policy, distro, release, architecture, signers):
        self.recorder, self.policy = recorder, policy
        self.vendor = policy['vendors'][distro]
        if release not in self.vendor['releases'] or architecture not in policy['architectures']:
            raise ValueError('unsupported collection environment')
        if not signers:
            raise ValueError('independent distribution signer policy required')
        self.release, self.architecture, self.signers = release, architecture, signers
        self.snapshots = []

    def repository(self, suffix):
        if suffix not in self.policy['suites']:
            raise ValueError('unexpected repository suite')
        base = self.vendor.get('ports', {}).get(self.architecture,
                    self.vendor['security' if suffix == '-security' else 'archive'])
        suite = self.release+suffix
        path = 'main/binary-'+self.architecture+'/Packages'
        with tempfile.TemporaryDirectory(prefix='pqc-retain-') as directory:
            root = Path(directory)
            fetch(base+'/dists/'+suite+'/InRelease', root/'InRelease', 4*1024**2)
            signed = (root/'InRelease').read_bytes()
            measured = int(time.time())
            meta, _ = signed_release(signed, self.vendor['keyring'], self.signers, measured)
            validate_release(meta, self.vendor, self.release, self.architecture, suffix, measured, measured)
            plain, compressed = checksum(meta, path), checksum(meta, path+'.xz')
            if plain[1] > MAX_OBJECT or compressed[1] > 32*1024**2:
                raise ValueError('retained index budget exceeded')
            relative = (path.rsplit('/',1)[0]+'/by-hash/SHA256/'+compressed[0]
                        if meta.get('Acquire-By-Hash') == 'yes' else path+'.xz')
            fetch(base+'/dists/'+suite+'/'+relative, root/'Packages.xz', compressed[1])
            unpack(root/'Packages.xz', root/'Packages', compressed, plain)
            data = (root/'Packages').read_bytes()
        # All bytes are independently hash-checked before they enter the store.
        signed_key = self.recorder.put_bytes(signed, 'application/vnd.debian.inrelease')
        index = self.recorder.put_bytes(data, 'application/vnd.debian.packages')
        reference = self.recorder.put(dict(url=base, suite=suite, component='main',
                            inrelease=signed_key, indexes={path:index}))
        snapshot = dict(reference=reference, index=index, base=base, data=data)
        self.snapshots.append(snapshot)
        return reference

    def retain(self, packages):
        if not packages or len(packages) > 4096 or any(
            not re.fullmatch(r'[a-z0-9.+-]+:(amd64|arm64|all)', n)
            or n.rsplit(':',1)[1] not in (self.architecture,'all')
            or not re.fullmatch(r'[0-9][a-zA-Z0-9.+:~\-]{0,127}', v) for n,v in packages.items()):
            raise ValueError('invalid complete archive inventory')
        wanted = {(n.rsplit(':',1)[0],v,n.rsplit(':',1)[1]) for n,v in packages.items()}
        selected = {}
        for snapshot in self.snapshots:
            for key, entry in package_entries(snapshot['data'], wanted).items():
                if key in selected and any(entry.get(f) != selected[key][0].get(f)
                                          for f in ('SHA256','Size','Source')):
                    raise ValueError('conflicting signed package identities')
                selected.setdefault(key, (entry,snapshot))
        if wanted != selected.keys():
            raise MissingArchives({n for n,v in packages.items()
                if (n.rsplit(':',1)[0],v,n.rsplit(':',1)[1]) not in selected})
        if sum(int(e.get('Size','0')) for e,_ in selected.values()) > MAX_TOTAL:
            raise ValueError('complete archive set exceeds proof budget')
        result = []
        for name, version in sorted(packages.items()):
            binary, arch = name.rsplit(':',1)
            entry, snapshot = selected[binary,version,arch]
            filename = entry.get('Filename','')
            if (not re.fullmatch(r'pool/[a-zA-Z0-9+._:/-]+\.deb', filename)
                    or any(p in ('.','..') for p in filename.split('/'))
                    or str(PurePosixPath(filename)) != filename
                    or not re.fullmatch(r'[0-9a-f]{64}',entry.get('SHA256',''))
                    or not entry.get('Size','').isdecimal() or not 0 < int(entry['Size']) <= MAX_OBJECT):
                raise ValueError('unsafe or oversized signed archive locator')
            key, size = entry['SHA256'], int(entry['Size'])
            if key not in self.recorder.objects:
                with tempfile.TemporaryDirectory(prefix='pqc-deb-') as directory:
                    target = Path(directory)/'archive.deb'
                    fetch(snapshot['base']+'/'+filename, target, size)
                    data = target.read_bytes()
                if len(data) != size or hashlib.sha256(data).hexdigest() != key:
                    raise ValueError('downloaded archive does not match signed index')
                self.recorder.put_bytes(data, 'application/vnd.debian.binary-package')
            result.append(dict(package=name,version=version,sha256=key,size=size,
                               index=snapshot['index'],repository=snapshot['reference']))
        return result


def capture(recorder, requested, signers):
    """Execute independent simulation and retain full original/candidate closure.

    The caller's Recorder enforces the designated guest guard. No installation is
    performed. The returned after inventory is explicitly a prospective plan.
    """
    from .collect import distribution_identity
    from .protocol import ROOT
    from .transaction import changes
    distro, release, architecture = distribution_identity()
    if any(not re.fullmatch(r'(openssh-client|openssh-server|openssl|libssl3|libssl3t64):'+architecture, n)
           or not re.fullmatch(r'[0-9][a-zA-Z0-9.+:~\-]{0,127}', v) for n,v in requested.items()):
        raise ValueError('invalid explicit primary target')
    before_key, before = recorder.inventory()
    if not set(requested) <= before.keys():
        raise ValueError('new packages are not eligible')
    policy = json.loads((ROOT/'compatibility/distributions.json').read_text())
    collector = Collector(recorder, policy, distro, release, architecture, signers)
    for suffix in ('','-updates','-security'):
        collector.repository(suffix)
    original = collector.retain(before)
    resolver = recorder.run('resolver',[n+'='+v for n,v in sorted(requested.items())]) if requested else None
    found = {}
    if resolver is not None:
        raw = json.loads(recorder.objects[resolver])
        if raw['exit']:
            raise ValueError('independent resolver failed')
        found = changes(raw['stdout'], before, architecture)
        if any(found.get(n) != v for n,v in requested.items()):
            raise ValueError('requested exact upgrade was not resolved')
    candidates = collector.retain(found) if found else []
    _, unchanged = recorder.inventory()
    if unchanged != before:
        raise ValueError('inventory changed during archive collection/simulation')
    return dict(schema=2, kind='retained_archive_plan', experiment=recorder.experiment,
        started=recorder.started, completed=int(time.time()),
        environment=dict(distro=distro,release=release,architecture=architecture),
        inventory=before_key,before=before,after=dict(before,**found),requested=sorted(requested),resolver=resolver,
        repositories=[s['reference'] for s in collector.snapshots],provisioning_archives=original,
        baseline_archives=[a for a in original if a['package'] in found],archives=candidates)


def main():
    import argparse
    import zipfile
    from .collect import Recorder
    from .protocol import canonical
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment',required=True)
    parser.add_argument('--target',action='append',default=[],help='explicit primary PACKAGE:ARCH=VERSION')
    parser.add_argument('--signer',action='append',required=True)
    args = parser.parse_args()
    recorder = Recorder(args.experiment)
    requested = {}
    for value in args.target:
        name, sep, version = value.partition('=')
        if not sep or name in requested:
            parser.error('invalid or duplicate primary target')
        requested[name] = version
    plan = capture(recorder,requested,args.signer)
    plan['artifacts'] = recorder.artifacts
    with Path('/opt/pqc/retained-archives.zip').open('xb') as stream, zipfile.ZipFile(stream,'w') as archive:
        archive.writestr('plan.json',canonical(plan))
        for key,data in sorted(recorder.objects.items()):
            archive.writestr('objects/'+key,data)


if __name__ == '__main__':
    main()
