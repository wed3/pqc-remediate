"""Offline signed repository -> Packages -> archive verification.

Keyrings and signer fingerprints come from reviewer policy, never the manifest.
This verifies retained bytes, not resolver completeness or maintenance eligibility.
No packages are installed and no archive-supplied commands are executed.
"""

import datetime as dt
import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from .protocol import ROOT, digest

sys.path.insert(0, str(ROOT / 'tools/discovery'))
from repositories import fields, checksum, validate_release
from lifecycle import assess_support


def signed_release(data, keyring, fingerprints, measured=None):
    """Use gpgv with an explicit distribution keyring and signer allowlist."""
    if not fingerprints or any(not re.fullmatch(r'(?:[A-F0-9]{40}|[A-F0-9]{64})', x) for x in fingerprints):
        raise ValueError('independently reviewed signing identities required')
    keyring = Path(keyring)
    if not keyring.is_absolute() or not keyring.is_file():
        raise ValueError('installed distribution keyring unavailable')
    if len(data) > 4 * 1024**2:
        raise ValueError('oversized signed Release')
    with tempfile.TemporaryDirectory(prefix='pqc-origin-') as directory:
        root = Path(directory)
        source, output = root / 'InRelease', root / 'Release'
        source.write_bytes(data)
        result = subprocess.run(['gpgv', '--homedir', directory, '--keyring', str(keyring),
                                 '--status-fd', '1', '--output', str(output), str(source)],
                                capture_output=True, check=True, timeout=25)
        signers = set()
        for line in result.stdout.decode('ascii', errors='strict').splitlines():
            parts = line.split()
            if len(parts) >= 11 and parts[:2] == ['[GNUPG:]', 'VALIDSIG']:
                if measured is not None and (not parts[4].isdecimal() or not parts[5].isdecimal()
                        or int(parts[4]) > measured or int(parts[5]) and measured >= int(parts[5])):
                    raise ValueError('signature did not exist or was expired at measurement')
                # Pin the primary certificate as well as an optional signing subkey.
                signers.add(parts[11] if len(parts) > 11 else parts[2])
        if not signers or not signers <= set(fingerprints):
            raise ValueError('unexpected distribution signing identity')
        return fields(output.read_text(encoding='utf-8')), sorted(signers)


def verify_repository(objects, reference, policy, fingerprints, now, measured=None):
    """Recompute origin from retained bytes, reporting old and current validity.

    Reference JSON contains exactly the repository locator and retained signed
    Release/index object references. Plain Packages bytes avoid decompression.
    The signed SHA256 section authenticates the uncompressed index directly.
    """
    record = objects.manifest
    env = record['environment']
    repo = objects.json(reference)
    if set(repo) != {'url', 'suite', 'component', 'inrelease', 'indexes'}:
        raise ValueError('invalid repository descriptor')
    vendor = policy['vendors'][env['distro']]
    release = env['release']
    if not repo['suite'].startswith(release):
        raise ValueError('unexpected suite')
    suffix = repo['suite'][len(release):]
    if suffix not in policy['suites'] or repo['component'] != 'main':
        raise ValueError('unexpected suite or component')
    expected_url = vendor.get('ports', {}).get(env['architecture'],
                       vendor['security' if suffix == '-security' else 'archive'])
    if repo['url'] != expected_url:
        raise ValueError('unexpected repository URL')
    measured = record['identity']['completed'] if measured is None else measured
    meta, signers = signed_release(objects.read(repo['inrelease']), vendor['keyring'], fingerprints, measured)
    validate_release(meta, vendor, release, env['architecture'], suffix, measured, measured)
    current = True
    try:
        validate_release(meta, vendor, release, env['architecture'], suffix, now, now)
    except ValueError:
        current = False
    if not isinstance(repo['indexes'], dict) or not 1 <= len(repo['indexes']) <= 2:
        raise ValueError('invalid index set')
    expected_paths = {'main/binary-' + a + '/Packages' for a in (env['architecture'], 'all')}
    indexes = {}
    for path, key in repo['indexes'].items():
        if path not in expected_paths:
            raise ValueError('unexpected index path')
        expected_hash, expected_size = checksum(meta, path)
        data = objects.read(key)
        if expected_hash != key or expected_size != len(data):
            raise ValueError('signed package index mismatch')
        indexes[key] = data
    return dict(reference=reference, historical_valid=True, current_valid=current,
                signers=signers, indexes=indexes, suite=repo['suite'])



def package_entries(data, wanted):
    """Bound control-paragraph count and allocation; retain requested tuples only."""
    selected, seen = {}, set()
    paragraph, size, count = [], 0, 0
    def consume():
        nonlocal count
        if not paragraph:
            return
        count += 1
        if count > 200000:
            raise ValueError('package index entry budget exceeded')
        entry = fields(''.join(paragraph))
        key = tuple(entry.get(k) for k in ('Package', 'Version', 'Architecture'))
        if None in key or key in seen:
            raise ValueError('missing or duplicate package tuple')
        seen.add(key)
        if key in wanted:
            selected[key] = entry
    for line in io.StringIO(data.decode('utf-8')):
        if line.strip():
            size += len(line)
            if size > 128*1024 or len(paragraph) >= 2048:
                raise ValueError('package paragraph budget exceeded')
            paragraph.append(line)
        else:
            consume()
            paragraph, size = [], 0
    consume()
    return selected


def verify_archives(objects, repositories, policy, now, declared=None):
    """Verify every changed archive against its exact authenticated index entry."""
    record = objects.manifest
    env = record['environment']
    tx = record['transaction']
    by_repo = {r['reference']: r for r in repositories}
    day = dt.datetime.fromtimestamp(now, dt.timezone.utc).date().isoformat()
    results = []
    parsed = {}
    declared = ([('candidate', a) for a in tx['archives']]
                + [('baseline', a) for a in tx['baseline_archives']]) if declared is None else declared
    for phase, archive in declared:
        repo = by_repo[archive['repository']]
        index = repo['indexes'][archive['index']]
        name, arch = archive['package'].rsplit(':', 1)
        if archive['index'] not in parsed:
            wanted = {(a['package'].rsplit(':', 1)[0], a['version'], a['package'].rsplit(':', 1)[1])
                      for _, a in declared if a['index'] == archive['index']}
            parsed[archive['index']] = package_entries(index, wanted)
        entry = parsed[archive['index']].get((name, archive['version'], arch))
        if (entry is None or entry.get('SHA256') != archive['sha256']
                or entry.get('Size') != str(archive['size'])):
            raise ValueError('archive identity does not match signed index')
        data = objects.read(archive['sha256'])
        if len(data) != archive['size'] or hashlib.sha256(data).hexdigest() != entry['SHA256']:
            raise ValueError('archive hash mismatch')
        source = entry.get('Source', name).split()[0]
        family = next((k for k, v in policy['families'].items() if v['source'] == source), None)
        # Unknown resolver dependencies remain blocked; a signature is insufficient.
        support = assess_support(policy, env['distro'], env['release'], env['architecture'],
                                 repo['suite'], 'main', family or '', name, day) if family else {'eligible': False}
        results.append(dict(phase=phase, package=archive['package'], sha256=archive['sha256'],
                            historical_valid=True, current_metadata=repo['current_valid'],
                            lifecycle_eligible=support['eligible']))
    return results


def verify(objects, policy, fingerprints, now):
    if objects.manifest['identity']['policy'] != digest(policy):
        raise ValueError('changed lifecycle policy')
    from .provisioning import descriptor
    provision = descriptor(objects)
    tx = objects.manifest['transaction']
    candidate_refs = {a['repository'] for a in tx['archives']}
    baseline_refs = {a['repository'] for a in tx['baseline_archives']}
    if provision:
        baseline_refs.update(a['repository'] for a in provision['archives'])
        if set(objects.manifest['repositories']) != candidate_refs | baseline_refs:
            raise ValueError('unused or missing retained repository snapshot')
    # A current and historical snapshot of a suite may coexist. Within either
    # phase the mapping remains unambiguous; descriptors never select keyrings.
    for refs in ((candidate_refs, baseline_refs) if provision else (objects.manifest['repositories'],)):
        identities = [tuple(objects.json(key).get(k) for k in ('url', 'suite', 'component')) for key in refs]
        if len(set(identities)) != len(identities):
            raise ValueError('repeated repository suite within a phase')
    repositories = [verify_repository(objects, key, policy, fingerprints, now,
                        measured=provision['completed'] if provision and key in baseline_refs else None)
                    for key in objects.manifest['repositories']]
    # A snapshot shared by both phases must be valid at both execution times.
    for key in candidate_refs & baseline_refs if provision else ():
        verify_repository(objects, key, policy, fingerprints, now)
    archives = verify_archives(objects, repositories, policy, now)
    provision_result = None
    if provision:
        retained = verify_archives(objects, repositories, policy, now,
                                  [('provisioning', a) for a in provision['archives']])
        unchanged = set(tx['before']) - {a['package'] for a in tx['archives']}
        provision_result = dict(inventory='complete_retained_archive_coverage',
            completed=provision['completed'], archives=retained,
            unchanged_runtime_eligible=all(a['lifecycle_eligible'] for a in retained if a['package'] in unchanged))
    return dict(repositories=[{k: v for k, v in r.items() if k != 'indexes'} for r in repositories],
                archives=archives, resolver_verified=False,
                provisioning=provision_result,
                current_eligible=bool(tx['archives']) and all(a['current_metadata'] and a['lifecycle_eligible']
                    for a in archives if a['phase'] == 'candidate')
                    and provision_result is not None and provision_result['unchanged_runtime_eligible'])
