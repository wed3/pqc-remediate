"""Acquisition, boundary and dry-run preparation tests without network or credentials."""

import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

from fetch import acquire
from prepare import prepare, preview
from review import digest
import test_lab


class Acquire(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "archives"
        self.data = b"opaque ZIP fixture"
        self.run = dict(repository=dict(full_name="wed3/pqc-remediate"),
                        head_repository=dict(full_name="wed3/pqc-remediate"),
                        path=".github/workflows/compatibility-testing.yml",
                        status="completed", conclusion="success")
        self.artifact = dict(id=1, name="lab-jammy-amd64", expired=False,
                             size_in_bytes=len(self.data),
                             digest="sha256:"+hashlib.sha256(self.data).hexdigest())
        self.listing = dict(total_count=1, artifacts=[self.artifact])

    def get(self, endpoint):
        return self.listing if "/artifacts?" in endpoint else self.run

    def fetch(self):
        return acquire("123", self.output, self.get, lambda *a: self.data)

    def test_opaque_acquisition(self):
        self.assertEqual(len(self.fetch()), 1)
        self.assertEqual((self.output / "1.zip").read_bytes(), self.data)

    def test_no_repeated_writes(self):
        self.fetch()
        with self.assertRaises(ValueError):
            self.fetch()

    def test_hash_mismatch(self):
        self.artifact["digest"] = "sha256:" + "0"*64
        with self.assertRaises(ValueError):
            self.fetch()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_failed_foreign_or_wrong_workflow(self):
        for key, value in (("conclusion", "failure"), ("path", "evil.yml"),
                           ("head_repository", dict(full_name="evil/fork"))):
            old = self.run[key]
            self.run[key] = value
            with self.assertRaises(ValueError):
                self.fetch()
            self.run[key] = old

    def test_listing_bounds_and_duplicate(self):
        for listing in (dict(total_count=101, artifacts=[]),
                        dict(total_count=2, artifacts=[self.artifact]*2)):
            self.listing = listing
            with self.assertRaises(ValueError):
                self.fetch()

    def test_input_not_a_command(self):
        for name in ("../123", "123;echo", "0", "1"*100):
            with self.assertRaises(ValueError):
                acquire(name, self.output, lambda *a: self.fail("API called"))


class Prepare(unittest.TestCase):
    def setUp(self):
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.r = fixture.r
        self.item = dict(record=self.r)
        self.row = dict(id=digest(self.r), category="awaiting_reproduction", provenance="verified", expires=self.r["expires"])
        self.report = dict(observations=[self.row])

    def test_no_empty_pr(self):
        result = prepare([], dict(observations=[]))
        self.assertEqual(result["proposals"], [])
        self.assertIn("No verified", preview(result))

    def test_deduplication(self):
        self.report["observations"] *= 2
        result = prepare([self.item]*2, self.report)
        self.assertEqual(len(result["reproduction_requests"]), 1)
        self.assertFalse(result["writer_enabled"])
        self.assertEqual(result["proposals"], [])
        self.assertEqual(prepare([self.item]*2, self.report), result)
        self.assertIn("No PR created", preview(result))

    def test_preview_retains_earliest_copy_expiry(self):
        self.row["expires"] = self.r["expires"] - 60
        result = prepare([self.item], self.report)
        self.assertEqual(result["reproduction_requests"][0]["expires"], self.row["expires"])

    def test_unverified_not_staged(self):
        self.row["provenance"] = "unverified"
        self.assertEqual(prepare([self.item], self.report)["reproduction_requests"], [])

    def test_fixture_not_staged(self):
        self.r["synthetic"] = True
        self.row["id"] = digest(self.r)
        self.assertEqual(prepare([self.item], self.report)["reproduction_requests"], [])

    def test_limit(self):
        items, rows = [], []
        for i in range(5):
            record = copy.deepcopy(self.r)
            record["scenario"]["transaction"] = str(i)*64
            items.append(dict(record=record))
            rows.append(dict(self.row, id=digest(record)))
        result = prepare(items, dict(observations=rows))
        self.assertEqual((len(result["reproduction_requests"]), result["deferred"]), (2, 3))


if __name__ == "__main__":
    unittest.main()

class Reproduction(unittest.TestCase):
    def test_exact_fresh_transaction_required(self):
        from reproduce import match
        s = dict(eligible=True, transaction="a"*64, distro="debian13", arch="amd64",
                 baseline="services", stock={"openssl":"1"}, changes={"openssl":{"after":"2"}})
        self.assertEqual(match(s, [s]), s)
        for key, value in (("transaction", "b"*64), ("changes", {}), ("stock", {}), ("arch", "arm64")):
            with self.assertRaises(ValueError):
                match(s, [dict(s, **{key:value})])
        with self.assertRaises(ValueError):
            match(s, [s, s])

class ProductionIsolation(unittest.TestCase):
    def test_review_never_writes_production_inputs_or_imported_code(self):
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[2]
        protected = [root / "linux/pqc-check.sh", root / "linux/evidence.schema.json",
                     root / "compatibility/distributions.json"]
        before = {p: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in protected}
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input"
            source.mkdir()
            (source / "payload.py").write_text("raise SystemExit('must not execute')")
            result = subprocess.run([sys.executable, "-B", str(root / "tools/review/review.py"),
                                     "--input", str(source), "--output", str(Path(tmp) / "output")],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("must not execute", result.stderr)
        self.assertEqual(before, {p: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
                                  for p in protected})

class Arm64Assessment(unittest.TestCase):
    def test_kvm_tools_and_firmware_are_only_candidates_not_acceptance(self):
        import importlib.util
        file = Path(__file__).resolve().parents[1] / "lab/arm64_feasibility.py"
        spec = importlib.util.spec_from_file_location("arm64_feasibility", file)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        ready = module.assess("aarch64", "kvm", dict(qemu=True), ["firmware.fd"])
        self.assertTrue(ready["candidate"])
        self.assertEqual(ready["boot_test"], "not_run")
        self.assertFalse(module.assess("x86_64", "kvm", dict(qemu=True), ["firmware.fd"])["candidate"])
        self.assertFalse(module.assess("aarch64", "tcg", dict(qemu=True), ["firmware.fd"])["candidate"])
        self.assertFalse(module.assess("aarch64", "kvm", dict(qemu=False), ["firmware.fd"])["candidate"])
