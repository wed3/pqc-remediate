"""Recompute production CLI execution receipts. Imported pass flags are ignored."""

from .measurements import command, inventory
from .operational import verify_health, HOOK, HOOK_TEXT


def cli(objects):
    record = objects.manifest
    tx = record['transaction']
    item = objects.json(record['acceptance']['cli'])
    if (set(item) != {'schema','kind','experiment','plan','cases','before','after','installed_transaction',
                      'scope','apply_exit','repeat_exit','pre_health','post_health','package_fault','hook_removed','recovery','repeat',
                      'state_a','state_c'} or item['schema'] != 2
            or item['kind'] != 'production_cli_execution' or item['experiment'] != record['identity']['experiment']
            or set(item['cases']) != {'initial_refusal','plan','decline','package_failure','apply','repeat'}):
        raise ValueError('incomplete production CLI execution receipts')
    if any(item[key] != record['acceptance'][key] for key in ('repeat','recovery')):
        raise ValueError('CLI execution recovery/repeat receipts differ from observation')
    if item['state_a'] != record['states']['A'] or item['state_c'] != record['states']['C']:
        raise ValueError('CLI state measurement binding differs')
    if (inventory(objects,item['before']) != tx['before'] or inventory(objects,item['after']) != tx['after']
            or item['installed_transaction'] != tx['actual']):
        raise ValueError('production CLI actual installed transaction mismatch')
    plan = item['plan']
    for name in ('before','after','requested','archives','baseline_archives'):
        if plan[name] != tx[name]:
            raise ValueError('archive collection differs from production CLI transaction')
    previous = record['identity']['started']
    reports = {}
    for label in ('initial_refusal','plan','decline','package_failure','apply','repeat'):
        case = item['cases'][label]
        if set(case) != {'command','report','before','after'}:
            raise ValueError('invalid CLI case')
        raw = command(objects,case['command'],'production_cli',success=False)
        report = objects.json(case['report'])
        target = '/opt/pqc/candidate-run/'+label.replace('_','-')+'.json'
        args = ['./linux/pqc-check.sh','--upgrade','--json',target]
        if label in ('decline','package_failure','apply','repeat'):
            args = ['script','-qec',' '.join([*args,'--apply']),'/dev/null']
        if (raw['argv'] != args or raw['started'] < previous
                or type(report.get('exit_code')) is not int or report['exit_code'] != raw['exit']):
            raise ValueError('CLI argv, chronological order or exit mismatch')
        previous = raw['completed']
        before_raw = command(objects,case['before'],'inventory')
        after_raw = command(objects,case['after'],'inventory')
        expected_before = tx['after'] if label == 'repeat' else tx['before']
        expected_after = tx['after'] if label in ('apply','repeat') else tx['before']
        if (inventory(objects,case['before']) != expected_before or inventory(objects,case['after']) != expected_after
                or before_raw['completed'] > raw['started'] or after_raw['started'] < raw['completed']):
            raise ValueError('CLI case changed unexpected packages or inventory ordering')
        reports[label] = report
        if label in ('decline','package_failure','apply','repeat') and 'Type UPGRADE to proceed with remediation:' not in raw['stdout']:
            raise ValueError('actual terminal confirmation prompt missing')
    if reports['initial_refusal']['exit_code'] != 2 or not reports['initial_refusal'].get('plan',{}).get('blocked'):
        raise ValueError('initial refusal missing')
    if reports['decline']['exit_code'] != 3:
        raise ValueError('decline did not refuse')
    failed = reports['package_failure']
    fault = command(objects,item['package_fault'],'operational')
    removed = command(objects,item['hook_removed'],'operational')
    if (failed['exit_code'] != 3 or failed.get('package_status') != 'failed'
            or fault['argv'] != ['cat',str(HOOK)] or fault['stdout'] != HOOK_TEXT
            or removed['argv'] != ['test','!','-e',str(HOOK)]):
        raise ValueError('real package failure and hook removal receipts required')
    for key in ('pre_health','post_health'):
        if record['acceptance'][key] != item[key]:
            raise ValueError('health receipt binding differs')
        verify_health(objects,item[key])
    approved = reports['plan']['plan']
    if item['scope'] != approved['scope']:
        raise ValueError('execution scope differs from the production plan')
    expected = {a['package']:dict(version=a['version'],sha256=a['sha256']) for a in tx['archives']}
    changes = approved['transaction']
    if (not expected or approved['blocked'] or len(changes) != len(expected)
            or {c['package']:dict(version=c['after'],sha256=c['sha256']) for c in changes} != expected
            or any(c['before'] != tx['before'][c['package']] or c.get('authenticated') is not True
                   or not c.get('maintenance') or any(m.get('eligible') is not True for m in c['maintenance']) for c in changes)):
        raise ValueError('CLI exact authenticated maintained plan mismatch')
    applied = reports['apply']
    if (applied.get('package_status') != 'installed' or applied.get('after') != {n:tx['after'][n] for n in expected}
            or applied['exit_code'] not in (0,2) or reports['repeat']['exit_code'] not in (0,2)
            or item['apply_exit'] != applied['exit_code'] or item['repeat_exit'] != reports['repeat']['exit_code']):
        raise ValueError('installation or repeat failed')
    if (applied.get('plan') != approved or applied.get('migration_status') not in ('verified','partial')
            or applied['exit_code'] == 2 and not (approved['scope'] == 'ssh_only' and applied['migration_status'] == 'partial')):
        raise ValueError('CLI revalidated plan or scoped migration result mismatch')
    return dict(transaction=expected,scope=approved['scope'],completed=previous,
                confirmation='terminal_prompt_observed',installation='exact_inventory_observed')
