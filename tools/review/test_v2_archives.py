"""Actual compressed-index and archive-byte collection; external transport is fake."""

import hashlib
import json
import lzma
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_v2 import NOW, POLICY
from v2.archives import Collector, MissingArchives, capture
from v2.collect import Recorder
from v2.protocol import canonical


class Archives(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.recorder = Recorder.__new__(Recorder)
        self.recorder.objects, self.recorder.artifacts = {}, {}
        self.recorder.experiment = 'guest-'+'1'*32
        self.recorder.started = NOW
        self.collector = Collector(self.recorder,POLICY,'ubuntu','noble','amd64',['A'*40])
        self.debs = {'pool/main/o/openssh/openssh-client_1_amd64.deb':b'REAL BYTES TEST ONE',
                     'pool/main/o/openssl/libssl3_1_amd64.deb':b'REAL BYTES TEST LIBRARY',
                     'pool/main/o/openssh/openssh-client_2_amd64.deb':b'REAL BYTES TEST TWO'}
        self.paragraphs = []
        for path,data in self.debs.items():
            name = path.rsplit('/',1)[1].split('_')[0]
            version = path.rsplit('/',1)[1].split('_')[1]
            self.paragraphs.append(f'Package: {name}\nVersion: {version}\nArchitecture: amd64\n'
                f'SHA256: {hashlib.sha256(data).hexdigest()}\nSize: {len(data)}\nFilename: {path}\n')
        self.prepare()
        self.enterContext(patch('v2.archives.signed_release',side_effect=lambda *args:(self.meta,['A'*40])))
        self.enterContext(patch('v2.archives.fetch',side_effect=self.fetch))
        self.enterContext(patch('v2.archives.time.time',return_value=NOW))

    def prepare(self):
        self.index = '\n'.join(self.paragraphs).encode()
        self.compressed = lzma.compress(self.index)
        path = 'main/binary-amd64/Packages'
        self.meta = dict(Origin='Ubuntu',Codename='noble',Suite='noble-updates',Architectures='amd64',Components='main',
            Date='Sun, 27 Dec 2026 00:00:00 UTC',
            SHA256=f'{hashlib.sha256(self.index).hexdigest()} {len(self.index)} {path}\n'
                   f'{hashlib.sha256(self.compressed).hexdigest()} {len(self.compressed)} {path}.xz')
        self.downloads = []

    def fetch(self,url,target,limit):
        self.downloads.append(url)
        if url.endswith('/InRelease'):
            data = b'SYNTHETIC SIGNATURE; AUTHENTICATION MOCKED IN THIS UNIT TEST'
        elif url.endswith('/Packages.xz'):
            data = self.compressed
        else:
            data = next(v for k,v in self.debs.items() if url.endswith('/'+k))
        if len(data)>limit:
            raise ValueError('size limit')
        target.write_bytes(data)

    def test_retains_full_initial_inventory_candidates_and_unchanged_library(self):
        reference = self.collector.repository('-updates')
        before = self.collector.retain({'openssh-client:amd64':'1','libssl3:amd64':'1'})
        after = self.collector.retain({'openssh-client:amd64':'2'})
        self.assertEqual(len(before),2)
        self.assertEqual(len(after),1)
        for a in before+after:
            self.assertEqual(a['repository'],reference)
            data = self.recorder.objects[a['sha256']]
            self.assertEqual(hashlib.sha256(data).hexdigest(),a['sha256'])
        self.assertIn(self.index,self.recorder.objects.values())
        self.assertTrue(all(url.startswith('https://archive.ubuntu.com/ubuntu/') for url in self.downloads))

    def test_missing_historical_version_is_explicit_and_never_substituted(self):
        self.collector.repository('-updates')
        with self.assertRaises(MissingArchives) as caught:
            self.collector.retain({'openssh-client:amd64':'0'})
        self.assertEqual(caught.exception.packages,['openssh-client:amd64'])
        self.assertFalse(any('/pool/' in url for url in self.downloads))

    def test_modified_download_rejected(self):
        self.collector.repository('-updates')
        path = next(iter(self.debs))
        self.debs[path] = b'X'*len(self.debs[path])
        with self.assertRaises(ValueError):
            self.collector.retain({'openssh-client:amd64':'1'})

    def test_modified_compressed_index_rejected(self):
        self.compressed = lzma.compress(b'altered index')
        with self.assertRaises(ValueError):
            self.collector.repository('-updates')

    def test_signed_archive_traversal_cannot_select_another_url(self):
        self.paragraphs[0] = self.paragraphs[0].replace('pool/main/o/openssh/','pool/../')
        self.prepare()
        self.collector.repository('-updates')
        with self.assertRaises(ValueError):
            self.collector.retain({'openssh-client:amd64':'1'})
        self.assertFalse(any('/pool/' in url for url in self.downloads))

    def test_repeated_collection_reuses_identical_verified_bytes(self):
        self.collector.repository('-updates')
        a = self.collector.retain({'libssl3:amd64':'1'})
        downloads = len(self.downloads)
        self.assertEqual(a,self.collector.retain({'libssl3:amd64':'1'}))
        self.assertEqual(downloads,len(self.downloads))

    def test_untrusted_or_unbounded_inventory_rejected(self):
        for inventory in ({'--option:amd64':'1'},{'openssh-client:arm64':'1'},
                          {'openssh-client:amd64':'--option'}):
            with self.subTest(inventory=inventory),self.assertRaises(ValueError):
                self.collector.retain(inventory)

    def test_capture_executes_primary_only_resolver_and_checks_inventory_stability(self):
        from v2.measurements import COMMANDS
        self.collector.repository('-updates')
        calls = []
        def run(operation,extra=()):
            calls.append((operation,list(extra)))
            stdout = ('openssh-client:amd64\t1\tinstalled\nlibssl3:amd64\t1\tinstalled\n'
                      if operation=='inventory' else 'Inst openssh-client [1] (2 Test:noble-updates [amd64])\n')
            return self.recorder.put(dict(schema=2,kind='command',operation=operation,
                argv=[*COMMANDS[operation],*extra],experiment=self.recorder.experiment,
                started=NOW,completed=NOW,exit=0,stdout=stdout,stderr=''))
        with patch.object(self.recorder,'run',side_effect=run), \
             patch('v2.collect.distribution_identity',return_value=('ubuntu','noble','amd64')), \
             patch('v2.archives.Collector',return_value=self.collector), \
             patch.object(self.collector,'repository'), patch('v2.transaction.newer',return_value=True):
            result = capture(self.recorder,{'openssh-client:amd64':'2'},['A'*40])
        self.assertEqual(result['kind'],'retained_archive_plan')
        self.assertEqual(len(result['provisioning_archives']),2)
        self.assertEqual(len(result['baseline_archives']),1)
        self.assertEqual(result['after'],{'openssh-client:amd64':'2','libssl3:amd64':'1'})
        self.assertIn(('resolver',['openssh-client:amd64=2']),calls)
