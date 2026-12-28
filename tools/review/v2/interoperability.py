"""Candidate-bound probes against independently identified remote guest endpoints."""

import ipaddress
import re
from types import SimpleNamespace
from inputs import decode
from .protocol import canonical, digest

from .measurements import command, inventory, ssh_result, tls_result, four_states, runtime

ROLES = ('original','upgraded','reference')


def authenticated(item):
    if (item['exit'] != 0 or 'Authenticated to ' not in item['stderr'] or 'Exit status 0' not in item['stderr']
            or item['argv'].count('-oStrictHostKeyChecking=yes') != 1
            or item['argv'].count('-oBatchMode=yes') != 1
            or any(a in item['argv'] for a in ('-o','-J','-W'))
            or any(a.lower().startswith(('-oproxy','-ostricthostkeychecking=no','-ostricthostkeychecking=accept-new'))
                   for a in item['argv'])):
        raise ValueError('independent endpoint authentication missing')


def collect_pair(recorder, client_role, server_role, server):
    if client_role not in ROLES or server_role not in ROLES:
        raise ValueError('endpoint role mismatch')
    required = {'guest','host','ssh_port','tls_port','user','key','known_hosts','ca','certificate_name'}
    if (set(server) != required or not re.fullmatch('guest-[0-9a-f]{32}',server['guest'])
            or server['guest'] == recorder.experiment or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,200}',server['host'])
            or server['host'].lower() == 'localhost' or not re.fullmatch(r'[a-z][a-z0-9_-]*',server['user'])
            or any(type(server[k]) is not int or not 1 <= server[k] <= 65535 for k in ('ssh_port','tls_port'))
            or any(not re.fullmatch(r'/(?:root|opt/pqc)/[a-zA-Z0-9_./-]+',server[k])
                   or '..' in server[k].split('/') for k in ('key','known_hosts','ca'))
            or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',server['certificate_name'])):
        raise ValueError('invalid independently provisioned endpoint')
    try:
        if ipaddress.ip_address(server['host']).is_loopback:
            raise ValueError('loopback is not independent interoperability')
    except ValueError:
        if server['host'].startswith('127.'):
            raise ValueError('loopback is not independent interoperability')
    base = ['-oStrictHostKeyChecking=yes','-oBatchMode=yes','-oIdentitiesOnly=yes',
        '-oUserKnownHostsFile='+server['known_hosts'],'-oConnectTimeout=6','-i',server['key'],
        '-p',str(server['ssh_port']),server['user']+'@'+server['host']]
    identity = recorder.run('ssh_endpoint',[*base,'cat /sys/class/dmi/id/product_serial'])
    remote_inventory = recorder.run('ssh_endpoint',[*base,
        "dpkg-query -W -f='${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\n'"])
    local_inventory,_ = recorder.inventory()
    client_runtime = recorder.runtime()
    runtime_command = 'cd /opt/pqc && sudo env PYTHONPATH=tools/review python3 -B -m v2.endpoint_runtime --experiment '+server['guest']
    server_runtime_receipt = recorder.run('ssh_endpoint',[*base,runtime_command])
    runtime_raw = decode(recorder.objects[server_runtime_receipt])
    authenticated(runtime_raw)
    payload = decode(runtime_raw['stdout'].encode())
    if payload.get('experiment') != server['guest'] or set(payload.get('objects',{})) != set(payload.get('artifacts',{})):
        raise ValueError('endpoint runtime guest or payload differs')
    for key,value in payload['objects'].items():
        if recorder.put(value) != key or recorder.artifacts[key] != payload['artifacts'][key]:
            raise ValueError('endpoint runtime object digest/size mismatch')
    ssh = recorder.run('ssh_connection',[*base,"printf 'pqc-v2-ok\\n'"])
    import json
    supported = recorder.run('ssh_supported')
    algorithms = json.loads(recorder.objects[supported])['stdout'].splitlines()
    forced_ssh = {a:recorder.run('ssh_connection',[*base[:-1],'-oKexAlgorithms='+a,base[-1],"printf 'pqc-v2-ok\\n'"])
                  for a in algorithms if a.startswith(('sntrup','mlkem')) or a=='curve25519-sha256'}
    tls_base = ['-brief','-ign_eof','-connect',server['host']+':'+str(server['tls_port']),
        '-tls1_3','-verify_return_error','-verify_hostname',server['certificate_name'],'-CAfile',server['ca']]
    request = 'GET / HTTP/1.0\r\nHost: '+server['certificate_name']+'\r\n\r\n'
    tls = recorder.run('tls_connection',tls_base,request)
    forced_tls = {a:recorder.run('tls_connection',[*tls_base,'-groups',a],request)
                  for a in ('X25519','X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024')}
    result = dict(schema=2,kind='independent_endpoint_pair',client_role=client_role,server_role=server_role,
        client=recorder.experiment,server=server['guest'],client_inventory=local_inventory,
        server_identity=identity,server_inventory=remote_inventory,ssh=ssh,tls=tls,
        forced_ssh=forced_ssh,forced_tls=forced_tls)
    result.update(client_runtime=client_runtime,server_runtime=payload['root'],server_runtime_receipt=server_runtime_receipt)
    return result


def verify(objects):
    record = objects.manifest
    # Each command remains bound to the encompassing observation interval. Its
    # observer identity must be a distinct designated client, never a run label.
    item = objects.json(record['acceptance']['interoperability'])
    if set(item) != {'schema','kind','transaction','pairs'} or item['schema'] != 2 or item['kind'] != 'candidate_interoperability':
        raise ValueError('candidate-specific endpoint proof missing')
    expected = {a['package']:dict(version=a['version'],sha256=a['sha256']) for a in record['transaction']['archives']}
    if not expected or item['transaction'] != expected or not isinstance(item['pairs'],list) or len(item['pairs']) != 9:
        raise ValueError('complete candidate-specific endpoint matrix required')
    seen, clients, servers, outcomes = set(), {}, {}, []
    measured = four_states(objects)
    for reference in item['pairs']:
        pair = objects.json(reference)
        if set(pair) != {'schema','kind','client_role','server_role','client','server','client_inventory',
                          'server_identity','server_inventory','ssh','tls','forced_ssh','forced_tls',
                          'client_runtime','server_runtime','server_runtime_receipt'} or pair['schema'] != 2 or pair['kind'] != 'independent_endpoint_pair':
            raise ValueError('invalid endpoint pair')
        a,b = pair['client_role'],pair['server_role']
        if a not in ROLES or b not in ROLES or (a,b) in seen:
            raise ValueError('missing or duplicate endpoint role')
        seen.add((a,b))
        for identities,role,key in ((clients,a,'client'),(servers,b,'server')):
            identity = pair[key]
            if not re.fullmatch('guest-[0-9a-f]{32}',identity) or identities.setdefault(role,identity) != identity:
                raise ValueError('endpoint role identity drift')
        view = SimpleNamespace(manifest=dict(record,identity=dict(record['identity'],experiment=pair['client'])),
                               json=objects.json,read=objects.read)
        client_packages = inventory(view,pair['client_inventory'])
        if client_packages != record['transaction']['before' if a=='original' else 'after']:
            raise ValueError('client package transaction differs')
        runtime(view,pair['client_runtime'],client_packages)
        identity = command(view,pair['server_identity'],'ssh_endpoint')
        remote = command(view,pair['server_inventory'],'ssh_endpoint')
        for raw in (identity,remote):
            authenticated(raw)
        if (identity['argv'][-1] != 'cat /sys/class/dmi/id/product_serial'
                or identity['stdout'] != pair['server']+'\n'
                or remote['argv'][:-1] != identity['argv'][:-1]
                or remote['argv'][-1] != "dpkg-query -W -f='${Package}:${Architecture}\\t${Version}\\t${db:Status-Status}\\n'"):
            raise ValueError('remote guest identity/inventory command mismatch')
        packages = {}
        for row in remote['stdout'].splitlines():
            fields = row.split('\t')
            if len(fields) != 3 or fields[0] in packages:
                raise ValueError('remote inventory malformed')
            if fields[2] == 'installed':
                packages[fields[0]] = fields[1]
        if packages != record['transaction']['before' if b=='original' else 'after']:
            raise ValueError('remote installed package closure differs')
        remote_runtime = command(view,pair['server_runtime_receipt'],'ssh_endpoint')
        authenticated(remote_runtime)
        payload = decode(remote_runtime['stdout'].encode())
        if (remote_runtime['argv'] != [*identity['argv'][:-1],
                'cd /opt/pqc && sudo env PYTHONPATH=tools/review python3 -B -m v2.endpoint_runtime --experiment '+pair['server']]
                or set(payload) != {'schema','kind','experiment','root','artifacts','objects'}
                or payload['schema'] != 2 or payload['kind'] != 'endpoint_runtime'
                or payload['experiment'] != pair['server'] or payload['root'] != pair['server_runtime']
                or set(payload['objects']) != set(payload['artifacts'])
                or any(value.get('kind') == 'command' and not
                       remote_runtime['started'] <= value['started'] <= value['completed'] <= remote_runtime['completed']
                       for value in payload['objects'].values())
                or any(digest(value) != key or canonical(value) != objects.read(key)
                       or payload['artifacts'][key] != record['artifacts'][key] for key,value in payload['objects'].items())):
            raise ValueError('authenticated endpoint runtime payload differs from retained proof')
        server_view = SimpleNamespace(manifest=dict(record,identity=dict(record['identity'],experiment=pair['server'])),
                                      json=objects.json,read=objects.read)
        runtime(server_view,pair['server_runtime'],packages)
        ssh = ssh_result(view,pair['ssh'])
        tls = tls_result(view,pair['tls'])
        for protocol, negotiated in (('ssh',ssh),('tls',tls)):
            client_phase = 'A' if a == 'original' else 'C'
            server_phase = 'A' if b == 'original' else 'C'
            available = set(measured['states'][client_phase][protocol]['available']) & set(measured['states'][server_phase][protocol]['available'])
            if negotiated not in available or client_phase == server_phase and negotiated != measured['states'][client_phase][protocol]['default']:
                raise ValueError('independent endpoint capability/default regression')
            forced = pair['forced_'+protocol]
            client = measured['states'][client_phase][protocol]
            server = measured['states'][server_phase][protocol]
            if not isinstance(forced,dict) or not set(client['forced']) <= forced.keys():
                raise ValueError('explicit endpoint policy regression probes missing')
            for algorithm,reference in forced.items():
                result = (ssh_result if protocol=='ssh' else tls_result)(view,reference,algorithm)
                forced_raw = command(view,reference,'ssh_connection' if protocol=='ssh' else 'tls_connection',success=False)
                default_raw = command(view,pair[protocol],'ssh_connection' if protocol=='ssh' else 'tls_connection')
                normalized = list(forced_raw['argv'])
                if protocol == 'ssh':
                    normalized = [a for a in normalized if a != '-oKexAlgorithms='+algorithm]
                else:
                    index = normalized.index('-groups')
                    del normalized[index:index+2]
                if normalized != default_raw['argv']:
                    raise ValueError('forced policy probe changed endpoint or authentication settings')
                if algorithm not in client['available']:
                    if result != 'unsupported_client_request':
                        raise ValueError('unavailable client algorithm misclassified')
                else:
                    expected_result = server['forced'].get(algorithm,'rejected')
                    if result != expected_result:
                        raise ValueError('independent endpoint administrator policy regression')
        ssh_raw = command(view,pair['ssh'],'ssh_connection')
        tls_raw = command(view,pair['tls'],'tls_connection')
        destination = identity['argv'][-2]
        host = destination.split('@')[-1]
        if (ssh_raw['argv'][:-1] != identity['argv'][:-1] or ssh_raw['argv'][-1] != "printf 'pqc-v2-ok\\n'"
                or '-connect' not in tls_raw['argv']
                or tls_raw['argv'][tls_raw['argv'].index('-connect')+1].rsplit(':',1)[0] != host
                or host in ('localhost','127.0.0.1') or ssh in ('failed','rejected') or tls in ('failed','rejected')):
            raise ValueError('SSH/TLS destination binding or application acceptance failed')
        outcomes.append(dict(client=a,server=b,ssh=ssh,tls=tls))
    if len(set(clients.values()) | set(servers.values())) != 6:
        raise ValueError('independent client/server guests required')
    return dict(transaction=expected,pairs=outcomes,clients=clients,servers=servers)
