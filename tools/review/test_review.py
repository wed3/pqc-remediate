"""Offline adversarial regressions; all positive measurements are synthetic fixtures."""

import copy
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compatibility"))
import test_lab
from test_lab import NOW, sample, X, M, S
from observations import outcomes
from inputs import collect, decode
from review import review, markdown
from provenance import check, REPO, WORKFLOW


class Review(unittest.TestCase):
    def setUp(self):
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.r = copy.deepcopy(fixture.r)
        self.root = fixture.root

    def item(self, r=None):
        return dict(name="observations/report.json", record=r or self.r, archive=None)

    def row(self, record=None, now=NOW):
        return review([self.item(record)], now)["observations"][0]

    def test_offline_maintenance(self):
        row = self.row()
        self.assertEqual(row["category"], "ordinary_maintenance")
        self.assertEqual(row["provenance"], "unverified")
        self.assertFalse(row["production_authorized"])

    def test_configuration_only(self):
        for k in "AB":
            self.r[k]["ssh"] = sample(X, S)
        for k in "CD":
            self.r[k]["ssh"] = sample(S, X)
        self.r["outcomes"] = outcomes(self.r)
        self.assertEqual(self.row()["category"], "configuration_only")

    def test_claim_spoof(self):
        self.r["outcomes"]["ssh"] = "new_pqc_capability"
        self.assertEqual(self.row()["category"], "invalid")

    def test_altered_hash(self):
        self.r["scenario"]["changes"]["openssl"]["sha256"] = "0" * 64
        self.assertEqual(self.row()["category"], "invalid")

    def test_expiry(self):
        self.assertEqual(self.row(now=self.r["expires"])["category"], "expired")

    def test_future(self):
        self.assertEqual(self.row(now=NOW-1)["category"], "invalid")

    def test_policy_deadline(self):
        self.assertFalse(__import__("review").lifecycle(self.r["scenario"], NOW + 100*86400))

    def test_duplicate(self):
        report = review([self.item(), self.item()], NOW)
        self.assertEqual((report["unique_observations"], report["duplicates"]), (1, 1))

    def test_conflicting(self):
        other = copy.deepcopy(self.r)
        for k in "ABCD":
            other[k]["ssh"] = sample(S, X)
        other["outcomes"] = outcomes(other)
        report = review([self.item(), self.item(other)], NOW)
        self.assertEqual(report["counts"]["conflicting"], 2)

    def test_synthetic_rejection(self):
        self.r["synthetic"] = True
        self.assertEqual(self.row()["category"], "insufficient_evidence")

    def test_gain_requires_reproduction_and_cli_acceptance(self):
        for key in "BC":
            self.r[key]["ssh"] = sample(M, X)
        self.r["outcomes"] = outcomes(self.r)
        row = self.row()
        self.assertEqual(row["category"], "awaiting_reproduction")
        self.assertEqual(row["finding"], "package_gains")
        self.assertTrue(any("administrator" in f for f in row["findings"]))
        self.assertFalse(row["independent_corroboration"])

    def test_changed_run_not_corroboration(self):
        for key in "BC":
            self.r[key]["ssh"] = sample(M, X)
        self.r["outcomes"] = outcomes(self.r)
        second = copy.deepcopy(self.r)
        second["workflow"] = "12345"
        report = review([self.item(), self.item(second)], NOW, True, lambda *a: [])
        self.assertEqual(report["proposals"], 0)
        self.assertEqual(report["unique_observations"], 1)
        self.assertFalse(any(r["independent_corroboration"] for r in report["observations"]))

    def test_deterministic(self):
        self.assertEqual(review([self.item()], NOW), review([self.item()], NOW))
        self.assertIn("proposals: 0", markdown(review([self.item()], NOW)))

    def test_input_only_data(self):
        path = self.root / "data"
        path.mkdir()
        (path / "record.json").write_text(json.dumps(self.r))
        self.assertEqual(len(collect(path)), 1)
        (path / "payload.py").write_text("raise RuntimeError('never execute')")
        with self.assertRaises(ValueError):
            collect(path)

    def archive(self, entries):
        path = self.root / "1.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            for key, content in entries:
                z.writestr(key, content)
        return path

    def test_valid_archive(self):
        rows = collect(self.archive([("observations/r.json", json.dumps(self.r))]))
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]["archive"]["sha256"]), 64)

    def test_bad_paths(self):
        for name in ("../r.json", "/r.json", "a/../r.json", "a\\r.json", "C:r.json", "a//r.json"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                collect(self.archive([(name, "{}")]))

    def test_duplicate_members(self):
        with self.assertRaises(ValueError):
            collect(self.archive([("r.json", "{}"), ("r.json", "{}")]))

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            decode(b'{"x":1,"x":2}')

    def test_nonfinite_and_depth(self):
        for data in (b'{"x":NaN}', b'{"x":1e999}', b'['*40+b'0'+b']'*40):
            with self.assertRaises(ValueError):
                decode(data)

    def test_bomb(self):
        with self.assertRaises(ValueError):
            collect(self.archive([("summary.md", "0"*1000000)]))

    def test_symlinks(self):
        path = self.root / "link"
        path.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            collect(path)
        info = zipfile.ZipInfo("r.json")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(ValueError):
            collect(self.archive([(info, "target")]))


class Provenance(unittest.TestCase):
    def setUp(self):
        self.r = dict(workflow="123", commit="a"*40, run_attempt=1, timestamp=1)
        self.archive = dict(name="456.zip", sha256="b"*64)
        self.run = dict(repository=dict(full_name=REPO), head_repository=dict(full_name=REPO),
                        path=WORKFLOW, head_branch="main", event="schedule", head_sha="a"*40,
                        status="completed", conclusion="success", run_attempt=1,
                        run_started_at="1970-01-01T00:00:00Z", updated_at="1970-01-01T00:00:03Z")
        self.artifact = dict(workflow_run=dict(id=123, head_sha="a"*40), expired=False,
                             digest="sha256:"+"b"*64, created_at="1970-01-01T00:00:02Z")
        self.jobs = dict(total_count=2, jobs=[dict(name=n, conclusion="success", status="completed",
                         run_id=123, head_sha="a"*40) for n in ("report", "laboratory (debian)")])

    def get(self, endpoint):
        if "/jobs?" in endpoint:
            return self.jobs
        return self.artifact if "artifacts/" in endpoint else self.run

    def test_independent_binding(self):
        self.assertEqual(check(self.r, self.archive, self.get), [])

    def test_spoofing(self):
        for key, value in (("head_sha", "c"*40), ("head_branch", "evil"), ("path", "evil.yml"),
                           ("conclusion", "failure"), ("run_attempt", 2)):
            old = self.run[key]
            self.run[key] = value
            self.assertTrue(check(self.r, self.archive, self.get))
            self.run[key] = old

    def test_digest(self):
        self.artifact["digest"] = "sha256:"+"c"*64
        self.assertTrue(check(self.r, self.archive, self.get))

    def test_missing_attempt(self):
        del self.r["run_attempt"]
        self.assertTrue(check(self.r, self.archive, self.get))

    def test_incomplete_jobs(self):
        self.jobs["total_count"] = 101
        self.assertTrue(check(self.r, self.archive, self.get))

    def test_local_cannot_verify(self):
        self.assertTrue(check(self.r, None, self.get))


if __name__ == "__main__":
    unittest.main()

class Budgets(unittest.TestCase):
    def test_zip_directory_count_preflight(self):
        import struct
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bomb.zip"
            path.write_bytes(struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 65535, 65535, 0, 0, 0))
            with self.assertRaises(ValueError):
                collect(path)

    def test_malformed_and_oversized_json(self):
        from inputs import MAX_FILE
        for raw in (b'{', b' '*(MAX_FILE+1), b'"\xff"'):
            with self.assertRaises(ValueError):
                decode(raw)

    def test_archive_member_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "many.zip"
            with zipfile.ZipFile(path, "w") as z:
                for i in range(513):
                    z.writestr(str(i)+".md", "")
            with self.assertRaises(ValueError):
                collect(path)

    def test_nested_archive_and_fifo(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested.zip"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("nested.zip", b"zip")
            with self.assertRaises(ValueError):
                collect(path)
            fifo = Path(tmp) / "fifo.json"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                collect(fifo)

class Historical(unittest.TestCase):
    def test_retained_measurement_digest_is_explicit_and_not_authority(self):
        from review import HISTORICAL_CODE
        self.assertGreaterEqual(len(HISTORICAL_CODE), 1)
        self.assertIn("954c5603a70b29291733debd2065e76aefc38eb3", HISTORICAL_CODE)

    def test_conflicting_separate_runs(self):
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        a = fixture.r
        b = copy.deepcopy(a)
        b["workflow"] = "12345"
        b["A"]["ssh"] = b["D"]["ssh"] = sample(S, X)
        b["B"]["ssh"] = b["C"]["ssh"] = sample(S, X)
        b["outcomes"] = outcomes(b)
        report = review([dict(name="a", record=a, archive=None), dict(name="b", record=b, archive=None)], NOW)
        self.assertEqual(report["counts"]["conflicting"], 2)

class Labels(unittest.TestCase):
    def test_timestamp_only_copy_is_one_report(self):
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        second = copy.deepcopy(fixture.r)
        second["timestamp"] += 5
        second["expires"] += 5
        report = review([dict(name="a", record=fixture.r, archive=None),
                         dict(name="b", record=second, archive=None)], NOW+10)
        self.assertEqual((report["unique_observations"], report["duplicates"]), (1,1))

    def test_suspended_backports_never_pass_current_lifecycle(self):
        from review import lifecycle
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        s = copy.deepcopy(fixture.r["scenario"])
        s.update(distro="debian12", release="bookworm")
        s["changes"]["openssl"]["sources"][0]["suite"] = "bookworm-backports"
        self.assertFalse(lifecycle(s, NOW))

class Compression(unittest.TestCase):
    def test_lzma_archive_is_rejected_before_decompression(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lzma.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_LZMA) as z:
                z.writestr("summary.md", "small but unsupported compression")
            with self.assertRaises(ValueError):
                collect(path)

class Retirement(unittest.TestCase):
    def test_explicit_retirement_cannot_promote_or_override_expiry(self):
        from review import digest
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        item = dict(name="r", record=fixture.r, archive=None)
        key = digest(fixture.r)
        report = review([item], NOW, superseded=[key])
        self.assertEqual(report["observations"][0]["category"], "superseded")
        self.assertEqual(report["proposals"], 0)
        with self.assertRaises(ValueError):
            review([item], fixture.r["expires"], superseded=[key])
        with self.assertRaises(ValueError):
            review([item], NOW, superseded=["0"*64])

class IndependentRuns(unittest.TestCase):
    def test_fresh_matching_vm_reproduction_is_distinct_but_not_production_authority(self):
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        source = fixture.r
        for key in "BC":
            source[key]["ssh"] = sample(M, X)
        source["outcomes"] = outcomes(source)
        source.update(workflow="123", environment="kvm", continuity=True, persistent=True,
                      idempotent=True, snapshot_restored=True, experiment="guest-"+"1"*32,
                      profile={}, boot="first", reboot=dict(source["C"], state=source["after"],
                      boot="second", profile={}, services={}))
        repeat = copy.deepcopy(source)
        repeat.update(workflow="456", reproduction_of="123", experiment="guest-"+"2"*32)
        items = [dict(name="source", record=source, archive=None),
                 dict(name="repeat", record=repeat, archive=None)]
        report = review(items, NOW, True, lambda *a: [])
        self.assertTrue(any(r.get("independent_corroboration") for r in report["observations"]))
        self.assertEqual(report["proposals"], 0)
        self.assertFalse(report["production_authorized"])
        repeat["experiment"] = source["experiment"]
        report = review(items, NOW, True, lambda *a: [])
        self.assertFalse(any(r.get("independent_corroboration") for r in report["observations"]))

class FailedMeasurements(unittest.TestCase):
    def test_successful_loopback_probes_cannot_hide_service_or_infrastructure_failure(self):
        fixture = test_lab.Records()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        record = fixture.r
        for key in "BC":
            record[key]["ssh"] = sample(M, X)
        record["outcomes"] = outcomes(record)
        for status, category, expected in (("infrastructure_failure", "infrastructure", "insufficient_evidence"),
                                           ("service_regression", "negative", "regressions")):
            record.update(status=status, category=category)
            result = review([dict(name="failed", record=record, archive=None)], NOW, True, lambda *a: [])
            self.assertEqual(result["observations"][0]["category"], expected)
            self.assertEqual(result["proposals"], 0)
