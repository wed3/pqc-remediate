"""Lifecycle restrictions cannot repair, approve or extend any observation."""

import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import jsonschema

from test_v2 import NOW, POLICY
from test_v2_measurements import measurements
from review_v2 import review
from v2.protocol import Objects, digest
from v2.lifecycle import consolidate, newer_transaction


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record, self.put, _ = measurements(self.root)
        self.objects = Objects(self.root, self.record)
        self.report = review(self.record, self.objects, NOW)
        self.key = digest(self.record)
        self.policy = digest(POLICY)
        self.decisions = dict(schema=2, kind='local_review_restrictions', policy=self.policy,
            reviewed=NOW-1, review_until=NOW+86400, decisions=[])

    def consolidate(self, entries=None):
        return consolidate(entries or [(self.objects, self.report)], NOW, self.policy, self.decisions)

    def decision(self, action, **kw):
        self.decisions['decisions'].append(dict(action=action, observation=self.key, **kw))

    def test_suspension_and_withdrawal_preserve_history_and_expiry(self):
        self.decision('suspend')
        self.decision('withdraw')
        report = self.consolidate()
        row = report['observations'][0]
        self.assertEqual(row['state'], 'withdrawn_evidence')
        self.assertEqual(row['historical_state'], self.report['state'])
        self.assertEqual(row['review']['expires'], self.record['identity']['expires'])
        self.assertEqual(len(row['restrictions']), 2)
        self.assertEqual(report['proposals'], [])
        self.assertFalse(report['production_authorized'])
        self.assertFalse(row['review']['writer_enabled'])

    def test_source_revocation_blocks_all_runs_of_exact_source(self):
        self.decisions['decisions'] = [dict(action='revoke_source',commit=self.record['identity']['commit'])]
        self.assertEqual(self.consolidate()['counts'], {'source_revoked': 1})

    def test_restrictions_cannot_repair_expired_invalid_or_lifecycle_blocked(self):
        self.decision('suspend')
        for state in ('expired_evidence','invalid_evidence','blocked_security_lifecycle','conflicting_evidence'):
            self.report['state'] = state
            with self.subTest(state=state):
                row = self.consolidate()['observations'][0]
                self.assertEqual(row['state'], state)
                self.assertTrue(row['restrictions'])

    def test_expired_future_changed_or_overlong_restriction_policy_rejected(self):
        for change in (dict(review_until=NOW-1),dict(reviewed=NOW+1),dict(policy='f'*64),
                       dict(review_until=NOW+100*86400)):
            previous = copy.deepcopy(self.decisions)
            self.decisions.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.consolidate()
            self.decisions = previous

    def test_approval_and_unknown_fields_never_accepted(self):
        for decision in (dict(action='approve', observation=self.key),
                         dict(action='withdraw',observation=self.key,expires=NOW+999999)):
            self.decisions['decisions'] = [decision]
            with self.assertRaises(jsonschema.ValidationError):
                self.consolidate()

    def test_exact_digest_decisions_do_not_affect_unrelated_records(self):
        self.decisions['decisions'] = [dict(action='withdraw', observation='f'*64)]
        row = self.consolidate()['observations'][0]
        self.assertEqual(row['state'], 'incomplete_evidence')
        self.assertEqual(row['restrictions'], [])

    def test_duplicate_artifacts_do_not_count_as_reproductions(self):
        self.assertEqual(len(self.consolidate([(self.objects,self.report)]*2)['observations']), 1)

    def test_conflicts_across_source_revisions_survive_administrative_retirement(self):
        other = self.root/'other'
        other.mkdir()
        record, put, _ = measurements(other, epoch=NOW+120, run='2', experiment='guest-'+'2'*32)
        record['identity'].update(commit='b'*40, measurement_code='c'*64)
        c = Objects(other, record).json(record['states']['C'])
        d = Objects(other, record).json(record['states']['D'])
        d['ssh'] = c['ssh']
        record['states']['D'] = put(d)
        objects = Objects(other, record)
        other_report = review(record, objects, NOW+120)
        self.decision('withdraw')
        result = self.consolidate([(self.objects,self.report),(objects,other_report)])
        self.assertEqual(result['counts'], {'conflicting_evidence': 2})
        self.assertTrue(all(r['restrictions'] for r in result['observations']))

    def test_supersession_requires_actual_nonblocked_replacement(self):
        self.decision('supersede', replacement='f'*64)
        with self.assertRaises(ValueError):
            self.consolidate()
        self.decisions['decisions'][0]['replacement'] = self.key
        with self.assertRaises(ValueError):
            self.consolidate()

    def test_no_restrictions_does_not_approve(self):
        result = consolidate([(self.objects,self.report)],NOW,self.policy)
        self.assertEqual(result['restrictions'], 'not_supplied')
        self.assertEqual(result['proposals'], [])
        self.assertEqual(result['observations'][0]['state'], 'incomplete_evidence')

    def test_explicit_supersession_and_cycles(self):
        other = self.root/'replacement'
        other.mkdir()
        record, _, _ = measurements(other, epoch=NOW+120, run='2', experiment='guest-'+'2'*32)
        objects = Objects(other, record)
        other_report = review(record,objects,NOW+120)
        peer = digest(record)
        self.decision('supersede', replacement=peer)
        entries = [(self.objects,self.report),(objects,other_report)]
        result = self.consolidate(entries)
        self.assertEqual(result['counts'], {'incomplete_evidence':1, 'superseded_evidence':1})
        self.decisions['decisions'].append(dict(action='supersede',observation=peer,replacement=self.key))
        with self.assertRaises(ValueError):
            self.consolidate(entries)

    def test_superseded_versions_require_independent_current_origin_and_version_order(self):
        replacement = copy.deepcopy(self.record)
        replacement['transaction']['archives'][0]['version'] = '3'
        report = copy.deepcopy(self.report)
        with self.assertRaises(ValueError):
            newer_transaction(self.record,replacement,report)
        report['checks'].update(content_provenance='verified_artifact_source',package_origin={'current_eligible':True})
        with patch('v2.lifecycle.newer', return_value=True) as compare:
            newer_transaction(self.record,replacement,report)
            compare.assert_called_once_with('3','2')
        with patch('v2.lifecycle.newer', return_value=False), self.assertRaises(ValueError):
            newer_transaction(self.record,replacement,report)

    def test_superseded_versions_cannot_swap_baseline_or_environment(self):
        replacement = copy.deepcopy(self.record)
        replacement['environment']['architecture'] = 'arm64'
        report = copy.deepcopy(self.report)
        report['checks'].update(content_provenance='verified_artifact_source',package_origin={'current_eligible':True})
        with self.assertRaises(ValueError):
            newer_transaction(self.record,replacement,report)
