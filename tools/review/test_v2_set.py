"""Actual batch CLI bounds, output isolation and restrictive decisions."""

import contextlib
import hashlib
import io
import json
import random
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_v2 import NOW, POLICY
from test_v2_measurements import measurements
from v2.protocol import canonical, digest
import review_v2_set


class SetCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root/'1.zip'
        self.output = self.root/'result.json'
        self.record, _, _ = measurements(self.root)
        data = random.Random(0).randbytes(8192)*20
        key = hashlib.sha256(data).hexdigest()
        (self.root/key).write_bytes(data)
        self.record['artifacts'][key] = dict(size=len(data),media='text/plain')
        with zipfile.ZipFile(self.bundle,'w',compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('manifest.json',canonical(self.record))
            for key in self.record['artifacts']:
                z.writestr('objects/'+key,(self.root/key).read_bytes())

    def invoke(self, extra=()):
        args = ['review_v2_set.py','--bundle',str(self.bundle),'--output',str(self.output),'--now',str(NOW),*extra]
        with patch.object(sys,'argv',args),contextlib.redirect_stderr(io.StringIO()):
            review_v2_set.main()

    def test_actual_batch_cli_never_promotes_synthetic_input(self):
        original = self.bundle.read_bytes()
        self.invoke()
        report = json.loads(self.output.read_bytes())
        self.assertEqual(report['counts'],{'incomplete_evidence':1})
        self.assertFalse(report['production_authorized'])
        self.assertEqual(report['proposals'],[])
        self.assertEqual(original,self.bundle.read_bytes())

    def test_collection_expansion_budget_is_shared_between_bundles(self):
        expanded = sum(v['size'] for v in self.record['artifacts'].values())
        stored = self.bundle.stat().st_size
        # Each archive fits. Their combined expansion exceeds the collection
        # budget while combined compressed input still fits.
        self.assertGreater(expanded, stored)
        budget = max(expanded, 2*stored)
        self.assertLess(budget,2*expanded)
        with patch.object(review_v2_set,'MAX_TOTAL',budget), self.assertRaises(SystemExit) as caught:
            self.invoke(['--bundle',str(self.bundle)])
        self.assertEqual(caught.exception.code,2)
        self.assertFalse(self.output.exists())

    def test_stale_restrictions_produce_no_summary_or_partial_conclusions(self):
        restrictions = self.root/'restrictions.json'
        restrictions.write_bytes(canonical(dict(schema=2,kind='local_review_restrictions',policy=digest(POLICY),
            reviewed=NOW-100,review_until=NOW-1,decisions=[])))
        with self.assertRaises(SystemExit):
            self.invoke(['--restrictions',str(restrictions)])
        self.assertFalse(self.output.exists())

    def test_output_cannot_overwrite_input_or_follow_symlinks(self):
        original = self.bundle.read_bytes()
        self.output = self.bundle
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.bundle.read_bytes(),original)
        self.output = self.root/'link'
        self.output.symlink_to(self.bundle)
        with self.assertRaises(SystemExit):
            self.invoke()
        self.assertEqual(self.bundle.read_bytes(),original)
