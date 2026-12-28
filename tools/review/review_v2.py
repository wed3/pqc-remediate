#!/usr/bin/env python3
"""Data-only v2 review. No writer, approval or production authorization interface."""

import argparse
import datetime as dt
import json
from pathlib import Path
import subprocess
import time
import zipfile

import jsonschema

from inputs import decode, read_file
from v2.protocol import Objects, ROOT, canonical, digest
from v2 import origin
from v2.bundle import Bundle
from v2.measurements import four_states
from v2.transaction import verify as verify_transaction

GAPS = (
    'independent GitHub artifact, workflow, attempt and job provenance',
    'official image identity and separately provisioned guest attestation',
    'independent complete resolver replay and actual installed inventory',
    'authenticated four-state measurement and runtime ownership verification',
    'production CLI refusal, confirmation, revalidation and recovery acceptance',
    'administrator policy, health, continuity, reboot, repeat and rollback acceptance',
    'independent authenticated cross-version SSH and verified TLS interoperability',
    'independent reproduction in a separate guest and separate workflow execution',
    'complete unchanged-runtime and provisioning archive proof',
)


def review(record, objects, now, signers=()):
    """Only verified origin results are conclusions; all other claims stay unverified."""
    result = dict(schema=2, observation=digest(record), state='invalid_evidence',
                  production_authorized=False, writer_enabled=False, proposals=[], gaps=[],
                  checks={}, synthetic=record.get('synthetic') is True)
    try:
        store = objects if isinstance(objects, Objects) else Objects(objects, record)
        if store.manifest != record:
            raise ValueError('review manifest differs from supporting bundle')
        store.verify_all()
        identity = record['identity']
        if now < identity['completed']:
            raise ValueError('future evidence')
        result['checks']['object_integrity'] = 'verified'
        result['checks']['content_provenance'] = 'unverified'
        result['expires'] = identity['expires']
        result['expires_in_seconds'] = identity['expires'] - now
        result['expiration'] = ('expired' if identity['expires'] <= now else
                                'upcoming' if identity['expires'] <= now+7*86400 else 'current')
        result['gaps'] = list(GAPS)
        try:
            measured = four_states(store)
            result['outcomes'] = measured['outcomes']
            result['checks']['measurements'] = 'recomputed_from_untrusted_command_records'
            result['checks']['runtime'] = measured['runtimes']
        except (ValueError, KeyError, TypeError, OSError, UnicodeError):
            result['checks']['measurements'] = 'missing_or_invalid_raw_records'
            result['gaps'].append('raw command/state/runtime proof did not validate')
        if record['transaction']['archives']:
            try:
                result['checks']['resolver_and_actual_transaction'] = verify_transaction(store)
            except (ValueError, KeyError, TypeError, OSError):
                result['checks']['resolver_and_actual_transaction'] = 'missing_or_invalid_raw_records'
        else:
            result['checks']['resolver_and_actual_transaction'] = 'no_package_transaction'
        if record['synthetic']:
            result['gaps'].insert(0, 'synthetic evidence is test-only and cannot be promoted')
        if identity['expires'] <= now:
            result['state'] = 'expired_evidence'
            return result
        result['state'] = 'incomplete_evidence'
        policy = json.loads((ROOT / 'compatibility/distributions.json').read_text())
        env = record['environment']
        release = policy['vendors'].get(env['distro'], {}).get('releases', {}).get(env['release'], {})
        day = dt.datetime.fromtimestamp(now, dt.timezone.utc).date().isoformat()
        current_policy = (identity['policy'] == digest(policy)
                          and policy['reviewed'] <= day <= policy['review_until']
                          and day <= release.get('standard_end', '')
                          and env['architecture'] in policy['architectures'])
        result['checks']['current_distribution_policy'] = 'eligible' if current_policy else 'blocked'
        if not current_policy:
            result['state'] = 'blocked_security_lifecycle'
            result['gaps'].append('current distribution, architecture or policy review is not eligible')
            return result
        if not signers:
            result['gaps'].insert(0, 'independently reviewed distribution signing fingerprints missing')
            return result
        chain = origin.verify(store, policy, signers, now)
        result['checks']['package_origin'] = chain
        candidates = [a for a in chain['archives'] if a.get('phase', 'candidate') == 'candidate']
        if any(not a['current_metadata'] for a in candidates):
            result['state'] = 'expired_evidence'
            result['gaps'].append('retained repository metadata is not current for a new installation')
        elif (any(not a['lifecycle_eligible'] for a in candidates)
              or chain.get('provisioning') is not None
              and not chain['provisioning']['unchanged_runtime_eligible']):
            result['state'] = 'blocked_security_lifecycle'
            result['gaps'].append('current security maintenance is not established')
        # No readiness inference from self-reported measurement or acceptance JSON.
        return result
    except (ValueError, KeyError, TypeError, OSError, UnicodeError,
            RecursionError, subprocess.SubprocessError, jsonschema.ValidationError):
        result['state'] = 'invalid_evidence'
        result['gaps'] = ['manifest or supporting proof verification failed']
        return result



def record_provenance(result, missing):
    """Record independent verifier output; never accepts imported trust fields."""
    result['checks']['github_provenance'] = 'verified' if not missing else 'unverified'
    result['gaps'].extend(missing)
    if missing:
        return
    result['checks']['content_provenance'] = 'verified_artifact_source'
    discharged = {GAPS[0]}
    if result['checks'].get('measurements') == 'recomputed_from_untrusted_command_records':
        result['checks']['measurements'] = 'recomputed_from_verified_provenance'
        discharged.add(GAPS[3])
    if isinstance(result['checks'].get('resolver_and_actual_transaction'), dict):
        discharged.add(GAPS[2])
    if result['checks'].get('package_origin', {}).get('provisioning') is not None:
        discharged.add(GAPS[8])
    result['gaps'] = [gap for gap in result['gaps'] if gap not in discharged]
    # Artifact authenticity is not operational acceptance or production approval.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--manifest', type=Path)
    source.add_argument('--bundle', type=Path, help='bounded ZIP containing manifest.json and objects/SHA256')
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--verify-github', action='store_true')
    parser.add_argument('--reproduction-bundle', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--now', type=int, default=None)
    parser.add_argument('--signer', action='append', default=[],
                        help='reviewer-trusted primary distribution signing fingerprint; never import from evidence')
    args = parser.parse_args()
    try:
        if bool(args.manifest) != bool(args.objects):
            raise ValueError('manifest and objects must be supplied together')
        paths = [p.absolute() for p in (args.manifest, args.objects, args.bundle, args.reproduction_bundle, args.output) if p is not None]
        if any(p.is_symlink() for path in paths for p in (path, *path.parents)):
            raise ValueError('symlink path')
        if any(args.output.absolute() == p or p in args.output.absolute().parents for p in paths[:-1]):
            raise ValueError('input/output overlap')
        bundle = Bundle(args.bundle) if args.bundle else None
        record = bundle.manifest if bundle else decode(read_file(args.manifest, 2*1024**2))
        if not isinstance(record, dict):
            raise ValueError('manifest must be an object')
        result = review(record, bundle if bundle else args.objects,
                        int(time.time()) if args.now is None else args.now, args.signer)
        if args.verify_github:
            if bundle is None:
                raise ValueError('GitHub provenance requires the original immutable ZIP')
            from v2.provenance import check
            missing = check(record, bundle.archive)
            record_provenance(result, missing)
        if args.reproduction_bundle:
            if bundle is None:
                raise ValueError('reproduction matching requires original immutable bundles')
            from v2.reproduction import compare
            peer = Bundle(args.reproduction_bundle)
            try:
                peer_review = review(peer.manifest, peer, int(time.time()) if args.now is None else args.now, args.signer)
                compared = compare(bundle, peer)
                if peer_review['state'] in ('invalid_evidence', 'expired_evidence', 'blocked_security_lifecycle'):
                    compared['matches'] = False
                    compared['state'] = peer_review['state']
                    compared['findings'].append('reproduction failed current clock, policy or proof review')
                if args.verify_github:
                    from v2.provenance import check
                    peer_missing = check(peer.manifest, peer.archive)
                    if not missing and not peer_missing and compared['matches']:
                        compared['provenance'] = 'verified'
                        compared['state'] = 'matching_independent_reproduction'
                        result['gaps'] = [g for g in result['gaps'] if g != GAPS[7]]
                    compared['findings'].extend(peer_missing)
                result['checks']['reproduction'] = compared
                if compared['state'] == 'conflicting_evidence':
                    result['state'] = 'conflicting_evidence'
                if args.verify_github:
                    from v2.qualification import qualify
                    qualified = qualify(bundle,peer,int(time.time()) if args.now is None else args.now,args.signer)
                    result['checks']['complete_qualification'] = qualified
                    if qualified['requirements_satisfied']:
                        result['state'] = qualified['state']
                        result['proposals'] = qualified['proposals']
                        result['gaps'] = ([] if not record['synthetic'] and not peer.manifest['synthetic'] else
                                          ['synthetic evidence is test-only and cannot be promoted'])
            finally:
                peer.close()
        if bundle:
            bundle.close()
        with args.output.open('xb') as stream:
            stream.write(canonical(result) + b'\n')
    except (ValueError, OSError, KeyError, TypeError, RecursionError, zipfile.BadZipFile, jsonschema.ValidationError):
        parser.exit(2, 'v2 input or output rejected\n')


if __name__ == '__main__':
    main()
