"""Offline integrity, policy and APT resolver regressions."""
from copy import deepcopy
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import jsonschema

import candidates
import discover
from discover import POLICY, ROOT
from lifecycle import assess_support
import repositories as repo
from report import action, evidence


class Policy(unittest.TestCase):
    def test_standalone_parity(self):
        script = (ROOT.parent/"linux/pqc-check.sh").read_text()
        self.assertEqual(json.loads(script.split("SUPPORT = json.loads(r'", 1)[1].split("'", 1)[0]), POLICY)
        self.assertIn(Path(__file__).with_name("lifecycle.py").read_text().split("\n\n\n")[1], script)

    def test_layers(self):
        def check(code="trixie", suite="trixie", arch="amd64", component="main", day="2026-12-27", policy=POLICY):
            return assess_support(policy, "debian", code, arch, suite, component, "openssh", "openssh-client", day)
        self.assertTrue(check()["eligible"])
        self.assertTrue(check(suite="trixie-security", arch="arm64")["eligible"])
        self.assertEqual(check(suite="snapshot")["status"], "archived")
        self.assertEqual(check("bookworm","bookworm-backports")["status"], "end_of_life")
        self.assertEqual(check("bookworm","bookworm")["distribution"], "limited_support")
        for invalid in (dict(day="2027-03-28"), dict(arch="i386"), dict(code="forky"),
                        dict(suite="bookworm"), dict(component="contrib"), dict(suite="trixie-backports")):
            self.assertFalse(check(**invalid)["eligible"])
        custom = deepcopy(POLICY)
        custom["vendors"]["debian"]["releases"]["trixie"]["exceptions"] = {"openssh-client":"end_of_life"}
        self.assertFalse(check(policy=custom)["eligible"])
        esm = assess_support(POLICY,"ubuntu","jammy","amd64","jammy","main","openssl","openssl","2027-06-01")
        self.assertFalse(esm["eligible"])
        self.assertIn("unverified", esm["extended"])

    def test_evidence(self):
        records = discover.OBSERVED
        r = records[0]
        def state(values, now=r["expires"]-1):
            return evidence(values, r["transaction"], r["runtime"], r["observation"]["before"], now, "ssh_only")
        self.assertEqual(state(records), "confirmed")
        self.assertEqual(state(records, r["expires"]), "expired")
        self.assertEqual(state(records[:1]), "unverified")
        self.assertEqual(state([dict(r,supported=False),*records]), "conflicting")
        self.assertEqual(state([dict(r,supported=False)]), "unsupported")

    def test_actions(self):
        obs = dict(ssh="hybrid_sntrup", tls="classical_only", availability="hybrid_mlkem", preference="hybrid_sntrup")
        self.assertEqual(action([],[],obs), "configuration_only")
        self.assertEqual(action([],[],dict(obs,ssh="hybrid_mlkem",tls="hybrid_mlkem")), "already_capable")
        self.assertEqual(action([],["conflict"],obs), "blocked_dependency_conflict")
        self.assertEqual(action([],[],dict(obs,availability="unknown")), "no_supported_path")


class Metadata(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.vendor = POLICY["vendors"]["debian"]

    def test_release(self):
        data = dict(Origin="Debian", Codename="trixie", Suite="stable", Components="main",
                    Architectures="arm64 amd64", Date="Sun, 27 Dec 2026 00:00:00 UTC")
        now = repo.timestamp(data["Date"])
        def verify(meta, age=0):
            return repo.validate_release(meta,self.vendor,"trixie","amd64","",now,now-age)
        self.assertEqual(verify(data), now)
        for key,value in (("Origin","Ubuntu"),("Codename","bookworm"),("Suite","oldstable"),
                          ("Components","universe"),("Architectures","arm64"),("Valid-Until",data["Date"])):
            with self.assertRaises(ValueError):
                verify({**data,key:value})
        with self.assertRaises(ValueError):
            verify(data,8*86400)

    def test_invalid_signature(self):
        bad = self.work/"InRelease"
        bad.write_text("Origin: Debian\n")
        with self.assertRaises(subprocess.CalledProcessError):
            repo.verify(bad, self.vendor["keyring"], self.work)

    def test_checksums(self):
        path = self.work/"index"
        path.write_bytes(lzma.compress(b"abc"))
        compressed = (hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size)
        plain = (hashlib.sha256(b"abc").hexdigest(),3)
        repo.unpack(path,self.work/"plain",compressed,plain)
        for a,b in ((compressed,("0"*64,3)), (("0"*64,compressed[1]),plain), (compressed,(plain[0],1))):
            with self.assertRaises(ValueError):
                repo.unpack(path,self.work/"plain",a,b)

    def test_corrupt_package_and_duplicate(self):
        ctx = dict(distro="debian",release="bookworm",arch="amd64",day="2026-12-27")
        record = dict(suite="bookworm", origin="Debian",component="main",issued=1,retrieved=2,authenticated=True)
        path = self.work/"Packages"
        base = (ROOT/"fixtures/base").read_text().replace("@ARCH@","amd64")
        def parse(text):
            path.write_text(text)
            return candidates.inventory([(record,path)],ctx,{"openssh-client"},POLICY)
        self.assertEqual(len(parse(base+"\n"+base)), 1)
        for malformed in (base.replace("SHA256: ", "SHA256: !"), base.replace("amd64","arm64"),
                          base.replace("Size:", "Size: 10\nSize:"),base+"\n"+base.replace("Size: 10","Size: 11")):
            with self.assertRaises(ValueError):
                parse(malformed)

    def test_cache_no_network(self):
        with patch.object(repo,"fetch",side_effect=AssertionError("network")):
            with self.assertRaises(FileNotFoundError):
                repo.repository(self.vendor,"trixie","amd64","",self.work,True,self.work,1)
            for name in ("InRelease","Packages.xz"):
                (self.work/"trixie"/name).write_text("invalid")
            with self.assertRaises(subprocess.CalledProcessError):
                repo.repository(self.vendor,"trixie","amd64","",self.work,True,self.work,1)

    def test_solver_conflicts_and_infrastructure_errors(self):
        resolver = candidates.Resolver(self.work, "amd64", self.vendor["keyring"])
        for code, message, kind in [(100, "unmet dependencies", candidates.DependencyConflict),
                                    (0, "Remv openssl", candidates.DependencyConflict),
                                    (100, "broken metadata", ValueError)]:
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([],code,message,"")):
                with self.assertRaises(kind) as error:
                    resolver.simulate([],["openssl"])
                self.assertIs(type(error.exception), kind)

    def test_versions(self):
        self.assertTrue(candidates.newer("1:1.0-1","9.0-9"))
        self.assertTrue(candidates.newer("1:9.2p1-2+deb12u10","1:9.2p1-2+deb12u9"))
        self.assertFalse(candidates.newer("1:10.0p1-7~bpo12+1","1:10.0p1-7"))

    def test_fixture_replay(self):
        path = self.work/"report.json"
        argv = ["discover","--offline","--fixture","--all","--output",str(path)]
        with patch.object(sys,"argv",argv), patch.object(repo,"fetch", side_effect=AssertionError("network")):
            self.assertEqual(discover.main(),0)
            first = path.read_bytes()
            self.assertEqual(discover.main(),0)
            self.assertEqual(path.read_bytes(), first)
        data = json.loads(first)
        jsonschema.validate(data,json.loads((ROOT/"report.schema.json").read_text()))
        self.assertEqual(data["coverage"]["complete"],10)
        self.assertEqual(data["coverage"]["authenticated"],0)
        for item in data["results"]:
            self.assertEqual(len({c["id"] for c in item["candidates"]}),2)
            self.assertEqual(item["authorization"],[])
            self.assertFalse(any(p["authenticated"] for p in item["packages"]))
            self.assertTrue(all(not c["production_authorized"] for c in item["candidates"]))
