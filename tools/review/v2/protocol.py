"""Strict manifests and bounded content-addressed supporting objects.

A valid digest is not authenticated provenance. Never execute supporting data.
"""

import hashlib
import json
from pathlib import Path
import sys

import jsonschema

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools/review'))
from inputs import decode, read_file

MAX_TOTAL = 256 * 1024**2
MAX_OBJECT = 64 * 1024**2
MAX_ARTIFACTS = 4096


def canonical(value):
    def check(item):
        if item is None or type(item) in (bool, int, str):
            return
        if type(item) is list:
            for child in item:
                check(child)
            return
        if type(item) is dict and all(type(k) is str for k in item):
            for child in item.values():
                check(child)
            return
        raise ValueError('noncanonical value')
    check(value)
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def validate(record):
    schema = json.loads((ROOT / 'compatibility/evidence-v2.schema.json').read_text())
    jsonschema.validate(record, schema)
    identity = record['identity']
    if not (identity['started'] <= identity['completed'] < identity['expires']
            <= identity['started'] + 30 * 86400):
        raise ValueError('invalid observation interval')
    env, tx = record['environment'], record['transaction']
    if env['inventory'] != tx['before']:
        raise ValueError('starting inventory mismatch')
    for inventory in (env['inventory'], env['services'], tx['after']):
        if any(n.rsplit(':', 1)[1] not in (env['architecture'], 'all') for n in inventory):
            raise ValueError('inventory architecture mismatch')
    archives = tx['archives']
    names = [a['package'] for a in archives]
    changed = {n for n in tx['before'].keys() | tx['after'].keys()
               if tx['before'].get(n) != tx['after'].get(n)}
    requested = tx.get('requested', [])
    if bool(changed) != bool(requested) or not set(requested) <= changed:
        raise ValueError('explicit primary package requests missing or inconsistent')
    if len(names) != len(set(names)) or set(names) != changed:
        raise ValueError('archive list does not match complete declared transaction')
    # Removal and installation of previously absent packages need separate policy.
    if tx['before'].keys() != tx['after'].keys():
        raise ValueError('new or removed packages are not eligible')
    baseline = tx['baseline_archives']
    if (len({a['package'] for a in baseline}) != len(baseline)
            or {a['package'] for a in baseline} != changed):
        raise ValueError('baseline archive closure missing')
    for archive, inventory in [(a, tx['after']) for a in archives] + [(a, tx['before']) for a in baseline]:
        if (archive['version'] != inventory[archive['package']]
                or archive['repository'] not in record['repositories']):
            raise ValueError('archive transaction or repository mismatch')
        if record['artifacts'].get(archive['sha256'], {}).get('size') != archive['size']:
            raise ValueError('archive size missing or inconsistent')
    refs = [env['configuration'], *record['states'].values(),
            *record['acceptance'].values(), *record['repositories'],
            *(tx[k] for k in ('resolver', 'actual', 'runtime'))]
    if 'provisioning' in env:
        refs.append(env['provisioning'])
    for archive in archives + baseline:
        refs.extend(archive[k] for k in ('sha256', 'index', 'repository'))
    if not set(refs) <= record['artifacts'].keys():
        raise ValueError('missing supporting object declaration')
    # Trigger canonical type checks even for schema-permitted integer values.
    canonical(record)
    return record


class Objects:
    """Read a private immutable directory of digest-named regular files.

    No archive extraction or caller-controlled path interpolation. Limits apply
    before allocations. Callers must keep the directory free of concurrent writers.
    """

    def __init__(self, root, manifest):
        self.root = Path(root).absolute()
        if any(p.is_symlink() for p in (self.root, *self.root.parents)):
            raise ValueError('symlink proof directory')
        self.manifest = validate(manifest)
        if sum(v['size'] for v in manifest['artifacts'].values()) > MAX_TOTAL:
            raise ValueError('proof budget exceeded')

    def read(self, key):
        entry = self.manifest['artifacts'][key]
        data = read_file(self.root / key, min(entry['size'], MAX_OBJECT))
        if len(data) != entry['size'] or hashlib.sha256(data).hexdigest() != key:
            raise ValueError('supporting object size or digest mismatch')
        return data

    def json(self, key):
        if self.manifest['artifacts'][key]['media'] != 'application/json':
            raise ValueError('object is not JSON')
        value = decode(self.read(key))
        if self.read(key) != canonical(value):
            raise ValueError('supporting JSON is not canonical')
        return value

    def verify_all(self):
        for key in sorted(self.manifest['artifacts']):
            self.read(key)
