"""Synthetic resolver/inventory transcripts; never connected to production APT."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_v2_measurements import measurements
from v2.protocol import Objects
from v2.transaction import verify


class Transactions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record, self.put, self.command = measurements(self.root)
        self.text = 'Inst openssh-client [1] (2 Synthetic:noble-updates [amd64])\nConf openssh-client (2 Synthetic:noble-updates [amd64])\n'
        self.simulate()
        store = Objects(self.root, self.record)
        a = store.json(self.record['states']['A'])['inventory']
        c = store.json(self.record['states']['C'])['inventory']
        self.record['transaction']['actual'] = self.put(dict(schema=2, kind='installed_transaction', before=a, after=c))
        # Isolated parser tests run on CachyOS without installing dpkg. The existing
        # distribution integration suite exercises actual version ordering in CI.
        self.enterContext(patch('v2.transaction.newer', return_value=True))

    def simulate(self):
        self.record['transaction']['resolver'] = self.command('resolver', self.text,
                                     extra=['openssh-client:amd64=2'])

    def test_exact_independent_simulation(self):
        result = verify(Objects(self.root, self.record))
        self.assertEqual(result['independently_simulated'], {'openssh-client:amd64': '2'})
        self.assertEqual(result['unexpected_changes'], [])
        self.assertTrue(self.record['synthetic'])

    def test_unexpected_dependency(self):
        self.text += 'Inst dependency [1] (2 Synthetic:noble-updates [amd64])\n'
        self.simulate()
        with self.assertRaises(ValueError):
            verify(Objects(self.root, self.record))

    def test_removed_dependency(self):
        self.text += 'Remv openssl [1]\n'
        self.simulate()
        with self.assertRaises(ValueError):
            verify(Objects(self.root, self.record))

    def test_duplicate_change(self):
        self.text += self.text
        self.simulate()
        with self.assertRaises(ValueError):
            verify(Objects(self.root, self.record))

    def test_starting_version(self):
        self.text = self.text.replace('[1]', '[0]')
        self.simulate()
        with self.assertRaises(ValueError):
            verify(Objects(self.root, self.record))

    def test_wrong_architecture(self):
        self.text = self.text.replace('[amd64]', '[arm64]')
        self.simulate()
        with self.assertRaises(ValueError):
            verify(Objects(self.root, self.record))

    def test_actual_installed_mismatch(self):
        store = Objects(self.root, self.record)
        before = store.json(self.record['states']['A'])['inventory']
        self.record['transaction']['actual'] = self.put(dict(schema=2, kind='installed_transaction', before=before, after=before))
        with self.assertRaises(ValueError):
            verify(Objects(self.root, self.record))

    def test_version_ordering(self):
        with patch('v2.transaction.newer', return_value=False):
            with self.assertRaises(ValueError):
                verify(Objects(self.root, self.record))

    def test_raw_resolver_options_rejected_before_version_tool(self):
        self.text = self.text.replace('(2 Synthetic:', '(--configure Synthetic:')
        self.simulate()
        with patch('v2.transaction.newer') as compare:
            with self.assertRaises(ValueError):
                verify(Objects(self.root,self.record))
            compare.assert_not_called()
