"""Exact structural reproduction matching, separate from provenance and approval."""

from .protocol import digest
from .measurements import four_states
from .transaction import verify as verify_transaction
from .provisioning import descriptor


def binding(record, objects):
    tx = record['transaction']
    environment = {k: v for k, v in record['environment'].items() if k != 'provisioning'}
    provision = descriptor(objects)
    provision_identity = None if provision is None else dict(image=provision['image'],
        archives=sorted(provision['archives'], key=lambda a: a['package']))
    return dict(commit=record['identity']['commit'], code=record['identity']['measurement_code'],
                policy=record['identity']['policy'], environment=environment, provisioning=provision_identity,
                before=tx['before'], after=tx['after'], requested=sorted(tx.get('requested', [])),
                archives=sorted(tx['archives'], key=lambda a: a['package']),
                baseline_archives=sorted(tx['baseline_archives'], key=lambda a: a['package']),
                repositories=sorted(record['repositories']))


def compare(source, reproduction):
    """Match measured bytes and identities; callers must authenticate both bundles.

    A match is never production eligibility. In particular synthetic matches are
    useful tests but remain excluded from real preparation. Copies and retries
    cannot qualify by acquiring different timestamps or run labels.
    """
    a, b = source.manifest, reproduction.manifest
    result = dict(state='reproduction_failed', matches=False, production_authorized=False,
                  source=digest(a), reproduction=digest(b), provenance='unverified', findings=[])
    try:
        source.verify_all()
        reproduction.verify_all()
        if (getattr(source, 'archive', None) and getattr(reproduction, 'archive', None)
                and source.archive['sha256'] == reproduction.archive['sha256']):
            raise ValueError('same source artifact')
        if (a['identity']['run'] == b['identity']['run']
                or a['identity']['experiment'] == b['identity']['experiment']
                or a['identity']['completed'] >= b['identity']['started']
                or b['identity']['completed'] >= a['identity']['expires']
                or b['reproduction_of'] != digest(a)
                or b['identity']['workflow'] != '.github/workflows/evidence-reproduction.yml'):
            raise ValueError('fresh linked execution not established')
        if binding(a, source) != binding(b, reproduction):
            raise ValueError('reproduction environment, source, dependency or repository binding differs')
        if a['transaction']['archives']:
            verify_transaction(source)
            verify_transaction(reproduction)
        measured, repeated = four_states(source), four_states(reproduction)
        if measured != repeated:
            result['state'] = 'conflicting_evidence'
            result['findings'].append('equivalent bound experiment produced contradictory measurements')
            return result
        a_interop = source.json(a['acceptance']['interoperability'])
        b_interop = reproduction.json(b['acceptance']['interoperability'])
        if (isinstance(a_interop,dict) and isinstance(b_interop,dict)
                and a_interop.get('kind') == b_interop.get('kind') == 'candidate_interoperability'):
            from .interoperability import verify
            first, second = verify(source), verify(reproduction)
            guests = lambda item: set(item['clients'].values()) | set(item['servers'].values())
            if guests(first) & guests(second):
                raise ValueError('reproduction reused independently provisioned endpoint guests')
        # Command records include experiment identity. Reusing any measured state
        # object across distinct guests is a copy, regardless of its run label.
        if set(a['states'].values()) & set(b['states'].values()):
            raise ValueError('reused measurement source')
        if ('provisioning' in a['environment'] and
                descriptor(source)['inventory'] == descriptor(reproduction)['inventory']):
            raise ValueError('reused provisioning command source')
        result.update(state='matching_reproduction_claim', matches=True, outcomes=measured['outcomes'])
        if a['synthetic'] or b['synthetic']:
            result['findings'].append('synthetic fixtures cannot enter production preparation')
        return result
    except (KeyError, TypeError, ValueError, OSError):
        result['findings'].append('exact independent reproduction proof did not validate')
        return result
