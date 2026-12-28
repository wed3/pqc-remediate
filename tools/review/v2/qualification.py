"""Complete independent eligibility checks and data-only production projection.

Synthetic inputs may exercise every verifier but can never yield proposals or
production eligibility. Human review remains separate from installation trust.
"""

import datetime as dt
import importlib.util
import json
import re
import subprocess
import jsonschema

from . import acceptance, operational, interoperability, origin, provenance
from .protocol import ROOT, canonical, digest
from .measurements import command, four_states
from .reproduction import compare
from .transaction import verify as transaction

IMAGES = {
    ('ubuntu','jammy'):('https://cloud-images.ubuntu.com/jammy/current/','jammy-server-cloudimg-amd64.img'),
    ('ubuntu','noble'):('https://cloud-images.ubuntu.com/noble/current/','noble-server-cloudimg-amd64.img'),
    ('ubuntu','resolute'):('https://cloud-images.ubuntu.com/resolute/current/','resolute-server-cloudimg-amd64.img'),
    ('debian','bookworm'):('https://cloud.debian.org/images/cloud/bookworm/latest/','debian-12-genericcloud-amd64.qcow2'),
    ('debian','trixie'):('https://cloud.debian.org/images/cloud/trixie/latest/','debian-13-genericcloud-amd64.qcow2')}


def image(objects):
    record = objects.manifest
    item = objects.json(objects.json(record['acceptance']['snapshot'])['image'])
    if set(item) != {'schema','kind','download','checksum_download','hash','official_hash','checksums'} or item['schema'] != 2 or item['kind'] != 'official_image':
        raise ValueError('official image proof missing')
    env = record['environment']
    base,name = IMAGES[env['distro'],env['release']]
    if env['architecture'] != 'amd64' or env['image']['source'] != base+name:
        raise ValueError('unsupported official image identity')
    download = command(objects,item['download'],'operational')
    checksum_download = command(objects,item['checksum_download'],'operational')
    hashed = command(objects,item['hash'],'operational')
    bits = 512 if env['distro']=='debian' else 256
    sums='SHA'+str(bits)+'SUMS'
    official=command(objects,item['official_hash'],'operational')
    official_digest=official['stdout'].split(' ',1)[0]
    # Official HTTPS acquisition is a runner/code trust assumption, independent
    # of imported content hashes; both runs must independently retain this proof.
    if (download['argv'] != ['curl','--proto','=https','--fail','--output',name,base+name]
            or checksum_download['argv'] != ['curl','--proto','=https','--fail','--output',sums,base+sums]
            or hashed['argv'] != ['sha256sum',name]
            or hashed['stdout'] != env['image']['sha256']+'  '+name+'\n'
            or official['argv'] != ['sha'+str(bits)+'sum',name]
            or not re.fullmatch('[0-9a-f]{'+str(bits//4)+'}',official_digest)
            or official['stdout'] != official_digest+'  '+name+'\n'
            or bits==256 and official_digest != env['image']['sha256']):
        raise ValueError('official image acquisition/hash binding mismatch')
    lines = objects.read(item['checksums']).decode('ascii').splitlines()
    matches = [line.split() for line in lines if line.split() and line.split()[-1].lstrip('*') in (name,'./'+name)]
    if len(matches) != 1 or matches[0][0] != official_digest:
        raise ValueError('official image checksum does not match measured image')
    return dict(source=base+name,sha256=env['image']['sha256'])


def measurement_requirements(objects,now,signers,policy):
    from .bundle import Bundle
    if not isinstance(objects,Bundle):
        raise ValueError('independent provenance requires the immutable original bundle')
    record = objects.manifest
    objects.verify_all()
    identity = record['identity']
    day = dt.datetime.fromtimestamp(now,dt.timezone.utc).date().isoformat()
    env = record['environment']
    release = policy['vendors'][env['distro']]['releases'][env['release']]
    if (not identity['completed'] <= now < identity['expires'] or identity['policy'] != digest(policy)
            or env['execution'] not in ('kvm','tcg')
            or not policy['reviewed'] <= day <= policy['review_until'] or day > release['standard_end']
            or env['architecture'] not in policy['architectures']):
        raise ValueError('expired, future or lifecycle-blocked evidence')
    measured = four_states(objects)
    for phase in 'ABCD':
        configuration=objects.json(objects.json(record['states'][phase])['configuration'])
        if (not isinstance(configuration,dict) or not 1 <= len(configuration) <= 256
                or not {'/etc/ssh/ssh_config','/etc/ssh/sshd_config','/etc/nginx/nginx.conf'} <= configuration.keys()
                or any(not re.fullmatch(r'/(?:etc/(?:ssh|nginx)/[a-zA-Z0-9_./-]+|root/\.ssh/config)',name)
                       or '..' in name.split('/') or not isinstance(value,str) or not re.fullmatch('[0-9a-f]{64}',value)
                       for name,value in configuration.items())):
            raise ValueError('complete bounded measured configuration identities required')
    if not set(measured['outcomes'].values()) <= {'first_hybrid_capability','hybrid_algorithm_transition',
            'preference_improvement','ordinary_maintenance','already_capable','configuration_only'}:
        raise ValueError('capability or service regression')
    if not set(measured['outcomes'].values()) & {'first_hybrid_capability','hybrid_algorithm_transition','preference_improvement'}:
        raise ValueError('no qualifying candidate package benefit')
    chain = origin.verify(objects,policy,signers,now)
    if not chain['current_eligible']:
        raise ValueError('complete current maintained archive/provisioning proof required')
    transaction(objects)
    acceptance.cli(objects)
    operational.verify_lifecycle(objects)
    interoperability.verify(objects)
    image(objects)
    return measured


def prerequisites(objects,now,signers,policy):
    measured=measurement_requirements(objects,now,signers,policy)
    missing = provenance.check(objects.manifest,objects.archive)
    if missing:
        raise ValueError('independent artifact/run/job/source provenance failed')
    return measured


def _records(objects,measured):
    """Pure format projection shared by tests and gated preparation; never writes."""
    record = objects.manifest
    env,tx,identity = record['environment'],record['transaction'],record['identity']
    transaction_set = {a['package']:dict(version=a['version'],sha256=a['sha256']) for a in tx['archives']}
    runtime = {n:v for n,v in tx['before'].items() if n.startswith(('openssl:','libssl3:','libssl3t64:'))}
    scope = objects.json(record['acceptance']['cli'])['scope']
    rows = []
    for name in sorted(tx['requested']):
        algorithm = 'mlkem768x25519-sha256' if name.startswith('openssh-') else 'X25519MLKEM768'
        protocol = 'ssh' if name.startswith('openssh-') else 'tls'
        if measured['states']['C'][protocol]['default'] != algorithm:
            raise ValueError('production consumer requires measured default target capability')
        row = dict(distro=env['distro'],codename=env['release'],package=name,version=tx['after'][name],
            sha256=transaction_set[name]['sha256'],algorithm=algorithm,supported=True,scope=scope,
            expires=identity['expires'],transaction=transaction_set,runtime=runtime,
            observation=dict(environment='qemu-amd64',tested=identity['completed'],commit=identity['commit'],run=identity['run'],
                ssh=measured['states']['C']['ssh']['default'],tls=measured['states']['C']['tls']['default'],
                before={n:tx['before'][n] for n in transaction_set}))
        if name.startswith('libssl'):
            row['openssl_version'] = next(v for n,v in tx['before'].items() if n.startswith('openssl:'))
        rows.append(row)
    spec = importlib.util.spec_from_file_location('v2_production_projection',ROOT/'linux/validate_evidence.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate(canonical(rows).decode('ascii'))
    return rows


def qualify(source,reproduction,now,signers,policy=None):
    """No imported review result, approval Boolean or gap list can grant eligibility."""
    policy = policy or json.loads((ROOT/'compatibility/distributions.json').read_text())
    result = dict(schema=2,state='incomplete_evidence',production_authorized=False,writer_enabled=False,
                  proposals=[],requirements_satisfied=False,findings=[])
    try:
        measured = prerequisites(source,now,signers,policy)
        repeated = compare(source,reproduction)
        if not repeated['matches']:
            result['state'] = repeated['state']
            raise ValueError('independent reproduction mismatch')
        prerequisites(reproduction,now,signers,policy)
        result['requirements_satisfied'] = True
        if source.manifest['synthetic'] or reproduction.manifest['synthetic']:
            result['state'] = 'complete_test_evidence'
            result['findings'].append('synthetic evidence cannot enter production preparation')
            return result
        records = _records(source,measured)
        result.update(state='ready_for_human_review',proposals=records)
        return result
    except (ValueError,KeyError,TypeError,OSError,AttributeError,UnicodeError,RecursionError,
            subprocess.SubprocessError,jsonschema.ValidationError):
        result['requirements_satisfied'] = False
        result['findings'].append('complete independent candidate qualification did not validate')
        return result
