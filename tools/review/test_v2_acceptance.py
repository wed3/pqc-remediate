"""Raw synthetic CLI transcripts; these do not establish real guest acceptance."""

import copy
from pathlib import Path
import tempfile
import unittest

from test_v2 import NOW
from test_v2_measurements import measurements
from v2.acceptance import cli
from v2.measurements import COMMANDS
from v2.protocol import Objects


def cli_receipts(record,put,epoch=NOW):
    def command(operation,stdout='',argv=None,exit=0):
        return put(dict(schema=2,kind='command',operation=operation,experiment=record['identity']['experiment'],
            started=epoch-15,completed=epoch-15,argv=list(COMMANDS[operation]) if argv is None else argv,
            exit=exit,stdout=stdout,stderr=''))
    tx = record['transaction']
    before = command('inventory',''.join(f'{n}\t{v}\tinstalled\n' for n,v in tx['before'].items()))
    after = command('inventory',''.join(f'{n}\t{v}\tinstalled\n' for n,v in tx['after'].items()))
    actual = put(dict(schema=2,kind='installed_transaction',before=before,after=after))
    tx['actual'] = actual
    approved = dict(blocked=[],scope='system',transaction=[dict(package=a['package'],before=tx['before'][a['package']],
        after=a['version'],sha256=a['sha256'],authenticated=True,maintenance=[{'eligible':True}]) for a in tx['archives']])
    reports = dict(initial_refusal=dict(exit_code=2,plan={'blocked':['missing evidence']}),
        plan=dict(exit_code=1,plan=approved),decline=dict(exit_code=3),
        package_failure=dict(exit_code=3,package_status='failed'),
        apply=dict(exit_code=0,plan=approved,package_status='installed',migration_status='verified',
                   after={a['package']:a['version'] for a in tx['archives']}),repeat=dict(exit_code=0))
    cases = {}
    for label,report in reports.items():
        args = ['./linux/pqc-check.sh','--upgrade','--json','/opt/pqc/candidate-run/'+label.replace('_','-')+'.json']
        text = ''
        if label in ('decline','package_failure','apply','repeat'):
            args = ['script','-qec',' '.join([*args,'--apply']),'/dev/null']
            text = 'Type UPGRADE to proceed with remediation: '
        cases[label] = dict(command=command('production_cli',text,args,report['exit_code']),report=put(report),
            before=after if label=='repeat' else before,after=after if label in ('apply','repeat') else before)
    from v2.operational import HEALTH, HOOK, HOOK_TEXT
    health = put(dict(schema=2,kind='service_health',commands={name:command('operational',
        'active\n' if name in ('ssh_active','nginx_active') else '',args) for name,args in HEALTH.items()}))
    for key in ('pre_health','post_health'):
        record['acceptance'][key] = health
    item = dict(schema=2,kind='production_cli_execution',experiment=record['identity']['experiment'],
        plan={k:tx[k] for k in ('before','after','requested','archives','baseline_archives')},cases=cases,
        before=before,after=after,installed_transaction=actual,scope='system',apply_exit=0,repeat_exit=0,
        pre_health=health,post_health=health,package_fault=command('operational',HOOK_TEXT,['cat',str(HOOK)]),
        hook_removed=command('operational','',['test','!','-e',str(HOOK)]),recovery=record['acceptance']['recovery'],
        repeat=record['acceptance']['repeat'],state_a=record['states']['A'],state_c=record['states']['C'])
    record['acceptance']['cli'] = put(item)
    return item


class CLIAcceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record,self.put,_ = measurements(self.root)
        self.item = cli_receipts(self.record,self.put)

    def store(self):
        self.record['acceptance']['cli'] = self.put(self.item)
        return Objects(self.root,self.record)

    def alter_report(self,label,change):
        report = self.store().json(self.item['cases'][label]['report'])
        report.update(change)
        self.item['cases'][label]['report'] = self.put(report)

    def test_complete_exact_cli_receipts(self):
        result = cli(self.store())
        self.assertEqual(result['installation'],'exact_inventory_observed')
        self.assertTrue(self.record['synthetic'])

    def test_decline_must_preserve_entire_inventory(self):
        self.item['cases']['decline']['after'] = self.item['after']
        with self.assertRaises(ValueError):
            cli(self.store())

    def test_changed_revalidated_plan_rejected(self):
        self.alter_report('apply',{'plan':{'blocked':[],'transaction':[]}})
        with self.assertRaises(ValueError):
            cli(self.store())

    def test_missing_case_or_prompt_cannot_be_replaced_by_verified_flag(self):
        del self.item['cases']['decline']
        self.item['verified'] = True
        with self.assertRaises(ValueError):
            cli(self.store())

    def test_failed_migration_not_accepted_as_installation_success(self):
        self.alter_report('apply',{'migration_status':'failed'})
        with self.assertRaises(ValueError):
            cli(self.store())

    def test_another_guest_cannot_supply_confirmation(self):
        raw = self.store().json(self.item['cases']['apply']['command'])
        raw['experiment'] = 'guest-'+'2'*32
        self.item['cases']['apply']['command'] = self.put(raw)
        with self.assertRaises(ValueError):
            cli(self.store())
