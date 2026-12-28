"""Restrictive local review decisions and conflict reporting. No install authority.

Decisions come from a separate reviewer-selected file, never an artifact. They
can retire or block observations; they cannot approve, extend expiry or erase
invalidity, lifecycle blocks or contradictory measurements.
"""

from collections import Counter, defaultdict
import copy

import jsonschema

from .protocol import digest
from .reproduction import binding
from .transaction import newer

HASH = {'type': 'string', 'pattern': '^[0-9a-f]{64}$'}
DECISIONS = dict(type='object', additionalProperties=False,
    required=['schema', 'kind', 'policy', 'reviewed', 'review_until', 'decisions'],
    properties=dict(schema={'const': 2}, kind={'const': 'local_review_restrictions'}, policy=HASH,
        reviewed={'type': 'integer', 'minimum': 1}, review_until={'type': 'integer', 'minimum': 1},
        decisions=dict(type='array', maxItems=512, uniqueItems=True, items={'oneOf': [
            dict(type='object', additionalProperties=False, required=['action', 'observation'],
                properties=dict(action={'enum': ['suspend', 'withdraw']}, observation=HASH)),
            dict(type='object', additionalProperties=False, required=['action', 'commit'],
                properties=dict(action={'const': 'revoke_source'},
                                commit={'type': 'string', 'pattern': '^[0-9a-f]{40}$'})),
            dict(type='object', additionalProperties=False, required=['action', 'observation', 'replacement'],
                properties=dict(action={'enum': ['supersede', 'supersede_version']}, observation=HASH, replacement=HASH))
        ]})))

# Preserve primary safety failures while adding all administrative restrictions
# in a separate list. No policy decision can turn a failure into a valid report.
BLOCKED = {'invalid_evidence', 'expired_evidence', 'blocked_security_lifecycle', 'conflicting_evidence'}
PRIORITY = {'source_revoked': 0, 'withdrawn_evidence': 1, 'suspended_evidence': 2,
            'superseded_version': 3, 'superseded_evidence': 4}


def newer_transaction(old, replacement, report):
    """Only independently verified candidate origins can retire older versions."""
    if (report['checks'].get('content_provenance') != 'verified_artifact_source'
            or not report['checks'].get('package_origin', {}).get('current_eligible')):
        raise ValueError('current independent replacement origin proof required')
    if (any(old['environment'][k] != replacement['environment'][k]
            for k in ('distro', 'release', 'architecture'))
            or old['transaction']['before'] != replacement['transaction']['before']
            or sorted(old['transaction'].get('requested', [])) != sorted(replacement['transaction'].get('requested', []))):
        raise ValueError('superseding version targets a different baseline or environment')
    a = {x['package']: x['version'] for x in old['transaction']['archives']}
    b = {x['package']: x['version'] for x in replacement['transaction']['archives']}
    if not a or a.keys() != b.keys() or a == b or any(a[k] != b[k] and not newer(b[k], a[k]) for k in a):
        raise ValueError('replacement versions must strictly advance without downgrades')


def consolidate(entries, now, policy, restrictions=None):
    """Entries are freshly reviewed objects/reports, not imported review JSON."""
    if restrictions is not None:
        jsonschema.validate(restrictions, DECISIONS)
        if (restrictions['policy'] != policy
                or not restrictions['reviewed'] <= now <= restrictions['review_until']
                or restrictions['review_until'] > restrictions['reviewed']+90*86400):
            raise ValueError('local review restrictions need current independent policy review')
    rows, stores = {}, {}
    groups = defaultdict(list)
    for objects, report in entries:
        record = objects.manifest
        key = digest(record)
        if report['observation'] != key:
            raise ValueError('review does not match observation')
        if key in rows:
            if rows[key]['review'] != report:
                raise ValueError('duplicate observation has inconsistent review')
            continue
        rows[key] = dict(observation=key, review=copy.deepcopy(report), restrictions=[],
                         historical_state=report['state'], state=report['state'])
        stores[key] = objects
        if report['state'] != 'invalid_evidence':
            comparable = binding(record, objects)
            # Reproduction requires identical source code. Conflict reporting
            # must also retain contradictions observed across code revisions.
            comparable.pop('commit')
            comparable.pop('code')
            groups[digest(comparable)].append(key)
    for group in groups.values():
        outcomes = {digest(rows[k]['review'].get('outcomes')) for k in group
                    if rows[k]['review'].get('outcomes') is not None}
        if len(outcomes) > 1:
            for key in group:
                rows[key]['state'] = 'conflicting_evidence'
                rows[key]['restrictions'].append(dict(state='conflicting_evidence',
                    peers=sorted(k for k in group if k != key)))
    for decision in restrictions['decisions'] if restrictions is not None else ():
        action = decision['action']
        if action == 'revoke_source':
            targets = [k for k, s in stores.items() if s.manifest['identity']['commit'] == decision['commit']]
        else:
            targets = [decision['observation']] if decision['observation'] in rows else []
        for key in targets:
            state = {'revoke_source': 'source_revoked', 'withdraw': 'withdrawn_evidence',
                     'suspend': 'suspended_evidence', 'supersede': 'superseded_evidence',
                     'supersede_version': 'superseded_version'}[action]
            restriction = dict(state=state)
            if action in ('supersede', 'supersede_version'):
                replacement = decision['replacement']
                if replacement == key:
                    raise ValueError('self supersession')
                # A local retirement names an actually supplied replacement.
                # It is administrative, never evidence that the replacement is
                # newer, safer, equivalent or eligible for installation.
                if replacement not in rows or rows[replacement]['state'] in BLOCKED:
                    raise ValueError('supersession requires a supplied valid nonblocked replacement')
                if action == 'supersede_version':
                    newer_transaction(stores[key].manifest, stores[replacement].manifest, rows[replacement]['review'])
                restriction['replacement'] = replacement
            rows[key]['restrictions'].append(restriction)
    # Cyclic supersession can neither identify an active replacement nor qualify.
    links = {k: {d['replacement'] for d in r['restrictions'] if 'replacement' in d} for k,r in rows.items()}
    def visit(key, active, done):
        if key in active:
            raise ValueError('cyclic local supersession')
        if key in done:
            return
        for peer in links[key]:
            visit(peer, active | {key}, done)
        done.add(key)
    done = set()
    for key in rows:
        visit(key, set(), done)
    for row in rows.values():
        if row['state'] not in BLOCKED and row['restrictions']:
            row['state'] = min((r['state'] for r in row['restrictions']), key=PRIORITY.__getitem__)
        row['restrictions'].sort(key=digest)
        row['review']['proposals'] = []
        row['review']['production_authorized'] = False
        row['review']['writer_enabled'] = False
    return dict(schema=2, reviewed=now, policy=policy, production_authorized=False,
                writer_enabled=False, proposals=[],
                restrictions='current' if restrictions is not None else 'not_supplied',
                counts=dict(sorted(Counter(r['state'] for r in rows.values()).items())),
                observations=[rows[k] for k in sorted(rows)])
