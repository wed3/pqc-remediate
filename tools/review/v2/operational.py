"""Run and verify fixed guest service recovery checks, never imported commands."""

from pathlib import Path

from .collect import guard
from .measurements import command, inventory, ssh_result, tls_result

HEALTH = {'sshd':['sshd','-t'],'nginx':['nginx','-t'],
          'ssh_active':['systemctl','is-active','ssh'],'nginx_active':['systemctl','is-active','nginx'],
          'dpkg':['dpkg','--audit'],'apt':['apt-get','check']}
HOOK = Path('/etc/apt/apt.conf.d/99pqc-candidate-fault')
HOOK_TEXT = 'DPkg::Pre-Invoke { "exit 1"; };\n'


def health(recorder):
    return recorder.put(dict(schema=2,kind='service_health',commands={
        name:recorder.run('operational',args) for name,args in HEALTH.items()}))


def verify_health(objects,reference):
    item = objects.json(reference)
    if set(item) != {'schema','kind','commands'} or item['schema'] != 2 or item['kind'] != 'service_health' or set(item['commands']) != set(HEALTH):
        raise ValueError('complete raw service health required')
    for name,args in HEALTH.items():
        raw = command(objects,item['commands'][name],'operational')
        if raw['argv'] != args or name in ('ssh_active','nginx_active') and raw['stdout'].strip() != 'active' or name=='dpkg' and raw['stdout']:
            raise ValueError('raw service or package health failed')
    return True


def service_recovery(recorder):
    guard(recorder.experiment,privileged=True)
    fault = Path('/etc/nginx/conf.d/pqc-candidate-fault.conf')
    with fault.open('x') as stream:
        stream.write('invalid_pqc_candidate_directive;\n')
    try:
        invalid = recorder.run('operational',['nginx','-t'])
        reload_failed = recorder.run('operational',['systemctl','reload','nginx'])
    finally:
        fault.unlink()
    return recorder.put(dict(schema=2,kind='service_recovery',invalid=invalid,reload=reload_failed,
                             health=health(recorder),inventory=recorder.inventory()[0],state=recorder.state('C')))


def verify_recovery(objects):
    item = objects.json(objects.manifest['acceptance']['recovery'])
    if (set(item) != {'schema','kind','invalid','reload','health','inventory','state'}
            or item['schema'] != 2 or item['kind'] != 'service_recovery'):
        raise ValueError('raw service recovery proof missing')
    for key,args in (('invalid',['nginx','-t']),('reload',['systemctl','reload','nginx'])):
        raw = command(objects,item[key],'operational',success=False)
        if raw['argv'] != args or raw['exit'] == 0:
            raise ValueError('actual invalid configuration/reload refusal required')
        if key == 'invalid' and 'invalid_pqc_candidate_directive' not in raw['stderr']:
            raise ValueError('designated service fault was not observed')
    verify_health(objects,item['health'])
    if inventory(objects,item['inventory']) != objects.manifest['transaction']['after']:
        raise ValueError('recovery changed packages')
    state = objects.json(item['state'])
    if state['phase'] != 'C' or state['configuration'] != objects.json(objects.manifest['states']['C'])['configuration']:
        raise ValueError('recovered configuration differs')
    failed = command(objects,item['reload'],'operational',success=False)
    for protocol in ('ssh','tls'):
        if command(objects,state[protocol]['default'],protocol+'_connection')['started'] < failed['completed']:
            raise ValueError('fresh recovery connection predates the failure')
    result = dict(ssh=ssh_result(objects,state['ssh']['default']),tls=tls_result(objects,state['tls']['default']))
    from .measurements import four_states
    expected = four_states(objects)['states']['C']
    if any(result[p] != expected[p]['default'] for p in ('ssh','tls')):
        raise ValueError('recovery did not restore authenticated candidate service')
    return result


def verify_lifecycle(objects):
    """Require raw continuity, reboot, repeat, config rollback and snapshot proof."""
    import hashlib
    import json
    import re
    from .interoperability import authenticated
    from .measurements import four_states
    record = objects.manifest
    acceptance = record['acceptance']
    tx = record['transaction']
    measured = four_states(objects)
    execution = objects.json(acceptance['cli'])
    applied = command(objects,execution['cases']['apply']['command'],'production_cli',success=False)
    def proof(name,fields):
        item = objects.json(acceptance[name])
        if set(item) != {'schema','kind',*fields} or item['schema'] != 2 or item['kind'] != name:
            raise ValueError('incomplete raw operational lifecycle proof')
        return item
    def fresh(item,phase):
        if (ssh_result(objects,item['ssh']) != measured['states'][phase]['ssh']['default']
                or tls_result(objects,item['tls']) != measured['states'][phase]['tls']['default']):
            raise ValueError('fresh authenticated connection differs from bound state')
    continuity = proof('continuity',{'command'})
    raw = command(objects,continuity['command'],'ssh_endpoint')
    authenticated(raw)
    if (raw['stdout'] != 'pqc-before\npqc-after\n'
            or raw['argv'][-1] != "printf 'pqc-before\\n'; read line; printf 'pqc-after\\n'"
            or not raw['started'] <= applied['started'] <= applied['completed'] <= raw['completed']):
        raise ValueError('authenticated session did not span candidate installation')
    reboot = proof('reboot',{'before','after','inventory','configuration','health','ssh','tls'})
    boots = []
    for key in ('before','after'):
        boot = command(objects,reboot[key],'operational')
        if boot['argv'] != ['cat','/proc/sys/kernel/random/boot_id'] or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n',boot['stdout']):
            raise ValueError('actual boot identity command required')
        boots.append(boot['stdout'])
    if (boots[0] == boots[1] or inventory(objects,reboot['inventory']) != tx['after']
            or reboot['configuration'] != objects.json(record['states']['C'])['configuration']
            or command(objects,reboot['before'],'operational')['completed'] > applied['started']
            or command(objects,reboot['after'],'operational')['started'] < applied['completed']):
        raise ValueError('reboot did not preserve exact installed state')
    verify_health(objects,reboot['health'])
    fresh(reboot,'C')
    repeat = proof('repeat',{'before','after','inventory'})
    stats = [command(objects,repeat[key],'operational') for key in ('before','after')]
    config = objects.json(objects.json(record['states']['C'])['configuration'])
    args = ['stat','-c','%n:%i:%y:%s',*sorted(config)]
    if (any(s['argv'] != args for s in stats) or not stats[0]['stdout']
            or stats[0]['stdout'] != stats[1]['stdout'] or inventory(objects,repeat['inventory']) != tx['after']
            or stats[0]['started'] < applied['completed']
            or stats[1]['started'] < command(objects,execution['cases']['repeat']['command'],'production_cli',success=False)['completed']):
        raise ValueError('repeat rewrote files or changed installed packages')
    rows=stats[0]['stdout'].splitlines()
    if len(rows) != len(config):
        raise ValueError('complete file identity/mtime receipts required')
    paths=[]
    for row in rows:
        fields=row.split(':',2)
        if (len(fields) != 3 or fields[0] not in config or not fields[1].isdecimal() or int(fields[1]) <= 0
                or not re.fullmatch(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} [+-]\d{4}:\d+',fields[2])):
            raise ValueError('file inode/nanosecond mtime/size output malformed')
        paths.append(fields[0])
    if set(paths) != set(config):
        raise ValueError('duplicated or missing repeat file identity')
    rollback = proof('rollback',{'command','configuration','inventory','health','ssh','tls'})
    raw = command(objects,rollback['command'],'production_cli',success=False)
    unchanged_configuration = (record['environment']['configuration'] == objects.json(record['states']['C'])['configuration'])
    restored = raw['exit'] == 0 and re.search(r'(?m)^rolled back [0-9]{8}-[0-9]{6}:',raw['stdout'])
    no_change = (unchanged_configuration and raw['exit'] == 3
                 and raw['stderr'] == 'error: no run to roll back in /var/backups/pqc-check\n')
    if (raw['argv'] != ['./linux/pqc-check.sh','--rollback','--json','/opt/pqc/candidate-run/rollback.json']
            or not (restored or no_change) or rollback['configuration'] != record['environment']['configuration']
            or inventory(objects,rollback['inventory']) != tx['after']
            or raw['started'] < command(objects,reboot['after'],'operational')['completed']):
        raise ValueError('configuration rollback did not preserve packages and restore original config')
    original_config=objects.json(record['environment']['configuration'])
    candidate_config=objects.json(objects.json(record['states']['C'])['configuration'])
    changed={path for path in original_config.keys()|candidate_config.keys()
             if original_config.get(path)!=candidate_config.get(path)}
    if (any(path.startswith('/etc/ssh/sshd_config') for path in changed) and 'sshd reloaded\n' not in raw['stdout']
            or any(path.startswith('/etc/nginx/') for path in changed) and 'nginx reloaded\n' not in raw['stdout']):
        raise ValueError('changed service configuration was not reloaded during rollback')
    verify_health(objects,rollback['health'])
    fresh(rollback,'B')
    snapshot = proof('snapshot',{'disk','inventory','configuration','image'})
    disk = command(objects,snapshot['disk'],'operational')
    from inputs import decode
    info = decode(disk['stdout'].encode())
    if (disk['argv'] != ['qemu-img','info','--output=json','-f','qcow2','restore.img']
            or info.get('format') != 'qcow2' or info.get('backing-filename') != 'boot.img'
            or disk['started'] < raw['completed']
            or inventory(objects,snapshot['inventory']) != tx['before']
            or command(objects,snapshot['inventory'],'inventory')['started'] < disk['completed']
            or snapshot['configuration'] != record['environment']['configuration']):
        raise ValueError('baseline overlay snapshot restoration not established')
    policy = proof('administrator_policy',{'read','before','after','command','report','inventory'})
    read = command(objects,policy['read'],'operational')
    attempted = command(objects,policy['command'],'production_cli',success=False)
    report = objects.json(policy['report'])
    before = objects.json(policy['before'])
    if (len(read['argv']) != 2 or read['argv'][0] != 'cat'
            or not re.fullmatch(r'/etc/ssh/sshd_config.d/[a-zA-Z0-9_.-]+\.conf',read['argv'][1])
            or not re.search(r'(?m)^KexAlgorithms\s+curve25519-sha256\s*$',read['stdout'])
            or before.get(read['argv'][1]) != hashlib.sha256(read['stdout'].encode()).hexdigest()
            or objects.json(policy['after']) != before or inventory(objects,policy['inventory']) != tx['after']
            or attempted['argv'] != ['script','-qec','./linux/pqc-check.sh --upgrade --apply --json /opt/pqc/candidate-run/administrator-policy.json','/dev/null']
            or report.get('exit_code') != attempted['exit'] or attempted['exit'] not in (0,1,2)):
        raise ValueError('administrator policy was not preserved')
    fresh(proof('fresh_connections',{'ssh','tls'}),'C')
    verify_health(objects,acceptance['pre_health'])
    verify_health(objects,acceptance['post_health'])
    verify_recovery(objects)
    return dict(continuity='observed',reboot='observed',repeat='stable',
                rollback='no_configuration_delta' if no_change else 'configuration_only',
                recovery='observed',snapshot='baseline_restored',administrator_policy='preserved')
