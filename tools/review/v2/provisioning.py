"""Validate retained full starting-inventory proof, separate from runner trust.

These receipts cannot establish the build time of packages already in an image.
Every retained index must be valid at the measured guest provisioning time.
"""

import json

import jsonschema

from .protocol import ROOT
from .measurements import command, inventory


def descriptor(objects):
    record = objects.manifest
    key = record['environment'].get('provisioning')
    if key is None:
        return None
    item = objects.json(key)
    definitions = json.loads((ROOT / 'compatibility/evidence-v2.schema.json').read_text())['$defs']
    schema = dict(type='object', additionalProperties=False, **{'$defs': definitions},
        required=['schema', 'kind', 'experiment', 'started', 'completed', 'image', 'inventory', 'archives'],
        properties=dict(schema={'const': 2}, kind={'const': 'provisioning'},
            experiment={'const': record['identity']['experiment']},
            started={'type': 'integer', 'minimum': 1}, completed={'type': 'integer', 'minimum': 1},
            image={'const': record['environment']['image']}, inventory={'$ref': '#/$defs/object'},
            archives=dict(type='array', minItems=1, maxItems=4096, uniqueItems=True,
                          items={'$ref': '#/$defs/archive'})))
    jsonschema.validate(item, schema)
    identity = record['identity']
    if not identity['started'] <= item['started'] <= item['completed'] <= identity['completed']:
        raise ValueError('provisioning outside measured execution')
    receipt = command(objects, item['inventory'], 'inventory')
    if not item['started'] <= receipt['started'] <= receipt['completed'] <= item['completed']:
        raise ValueError('provisioning inventory outside provisioning interval')
    before = record['transaction']['before']
    if inventory(objects, item['inventory']) != before:
        raise ValueError('full provisioning inventory differs from starting inventory')
    for state in record['states'].values():
        state_inventory = command(objects, objects.json(state)['inventory'], 'inventory')
        if state_inventory['started'] < item['completed']:
            raise ValueError('state measurement precedes provisioning')
    archives = item['archives']
    by_package = {a['package']: a for a in archives}
    if len(by_package) != len(archives) or set(by_package) != set(before):
        raise ValueError('complete provisioning archive coverage required')
    for archive in archives:
        if archive['version'] != before[archive['package']]:
            raise ValueError('provisioning archive version mismatch')
        for field in ('sha256', 'index', 'repository'):
            if archive[field] not in record['artifacts']:
                raise ValueError('undeclared provisioning archive reference')
        if (archive['repository'] not in record['repositories']
                or record['artifacts'][archive['sha256']]['size'] != archive['size']):
            raise ValueError('provisioning archive repository or size mismatch')
    if any(by_package[a['package']] != a for a in record['transaction']['baseline_archives']):
        raise ValueError('transaction baseline differs from provisioning archive')
    return item
