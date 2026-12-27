import copy
import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import jsonschema
import virtual
from combine import combine
from evidence import code_hash, recent, validate
from generate_scenarios import generate, identifier, POLICY
from guest import simulate
from observations import classify, enforcement, finalize, hybrid, proposal, summary

X = "curve25519-sha256"
M = "mlkem768x25519-sha256"
S = "sntrup761x25519-sha512@openssh.com"
DAY = dt.date.fromisoformat(POLICY["reviewed"])
NOW = int(dt.datetime.combine(DAY, dt.time(), dt.timezone.utc).timestamp())
SHA = "1" * 40


def sample(default, *other):
    available = [default, *other]
    return dict(default=default, available=available, forced={k: k for k in available})


class Classification(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c, self.d = sample(X), sample(M, X), sample(M, X), sample(X)

    def test_gain(self):
        self.assertEqual(classify(self.a, self.b, self.c, self.d), "new_pqc_capability")

    def test_equivalent_configuration(self):
        self.assertEqual(classify(sample(X, M), self.b, self.c, self.b), "configuration_only")

    def test_sntrup_preference_without_upgrade(self):
        original = sample(X, S)
        preferred = sample(S, X)
        self.assertEqual(classify(original, original, preferred, preferred), "configuration_only")
        self.assertEqual(classify(*[original] * 4), "already_capable")

    def test_transition(self):
        self.assertEqual(classify(sample(S), self.b, self.c, sample(S)), "hybrid_algorithm_transition")

    def test_preference(self):
        a = sample(X, M)
        self.assertEqual(classify(a, self.b, self.c, a), "preference_improvement")

    def test_regression(self):
        self.assertEqual(classify(self.b, self.a, self.c, self.d), "capability_regression")

    def test_unknown(self):
        for group in ("mlkem-future", "unrecognized"):
            self.assertEqual(hybrid(group), "unknown")
            self.assertEqual(classify(*[sample(group)] * 4), "inconclusive")

    def test_unavailable(self):
        for index in range(4):
            states = [self.a, self.b, self.c, self.d]
            states[index] = sample(None)
            self.assertEqual(classify(*states), "inconclusive")

    def test_failure(self):
        self.assertEqual(classify(self.a, self.b, sample("failed"), self.d), "service_regression")

    def test_unverified(self):
        self.c["forced"][M] = "rejected"
        self.assertEqual(classify(self.a, self.b, self.c, self.d), "inconclusive")

    def test_enforcement(self):
        strict = sample(M, X)
        strict["forced"][X] = "rejected"
        self.assertFalse(enforcement(self.b, strict))
        strict["deny"] = X
        self.assertTrue(enforcement(self.b, strict))
        strict["forced"][M] = "failed"
        self.assertFalse(enforcement(self.b, strict))


def report():
    v, c, a, n = "debian", "trixie", "amd64", "openssl"
    repos = []
    vendor = POLICY["vendors"][v]
    for suffix in POLICY["suites"]:
        repos.append(
            dict(
                suite=c + suffix,
                signed_suite="stable" + suffix,
                authenticated=True,
                origin=vendor["backports_origin" if suffix == "-backports" else "origin"],
                component="main",
                url=vendor["security" if suffix == "-security" else "archive"],
                sha256="a" * 64,
            )
        )
    stock = {n: "1"}
    h = "b" * 64
    key = identifier([v, c, a, c + "-updates", n, "2", h])
    pkg = dict(
        id=key,
        binary=n,
        architecture=a,
        source=n,
        version="2",
        size=1,
        relationships={},
        sha256=h,
        repository=c + "-updates",
        origin="Debian",
        component="main",
        issued="",
        authenticated=True,
        maintenance=dict(
            status="supported",
            suite_support="",
            distribution="",
            architecture="",
            package="",
            extended="",
            eligible=True,
        ),
        evidence="unverified",
    )
    change = dict(binary=n, before="1", after="2", sha256=h, package_ids=[key], maintained=True)
    plan = dict(
        id=identifier([v, c, a, stock, [(n, "2", h)]]),
        family=n,
        runtime_id=identifier(stock),
        changes=[change],
        tests=[],
        expected="",
        probe="",
        action="",
        evidence="unverified",
        production_authorized=False,
        maintenance_verified=True,
    )
    row = dict(
        distro=v,
        release=c,
        arch=a,
        day=str(DAY),
        repositories=repos,
        packages=[pkg],
        stock=stock,
        candidates=[plan],
        coverage={},
        observations=dict(
            availability="",
            ssh="",
            tls="",
            preference="",
            enforcement="",
            ssh_signature="",
            tls_signature="",
        ),
        history={},
        authorization=[],
        action="",
    )
    return dict(schema=1, coverage={}, results=[row], fixture=False, comparison=False)


class Records(unittest.TestCase):
    def setUp(self):
        s = generate(report(), today=DAY)[0]
        libs = {k: {"libssl.so": "libssl3"} for k in ("/usr/bin/openssl", "/usr/sbin/nginx")}
        stage = dict(ssh=sample(X), tls=sample("X25519"), libraries=libs)
        r = dict(
            status="measured",
            before={"openssl": "1"},
            after={"openssl": "2"},
            attempted=True,
            installed=True,
            image="image",
            guest="amd64",
            code_hash=code_hash(),
            **{k: copy.deepcopy(stage) for k in "ABCD"}
        )
        self.r = finalize(s, r, SHA, "amd64", NOW)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / (s["id"] + ".json")
        self.path.write_text(json.dumps(self.r))

    def test_maintenance(self):
        validate(self.r, NOW)
        summary([self.r], self.root)
        totals = json.loads((self.root / "summary.json").read_text())
        self.assertEqual((totals["ordinary_maintenance"], totals["proposed"]), (1, 0))
        self.r.update(
            environment="tcg", idempotent=True, snapshot_restored=True, persistent=True, continuity=True
        )
        self.assertFalse(proposal(self.r))

    def test_cache(self):
        s = self.r["scenario"]
        self.assertTrue(recent(self.root, s, NOW, "image"))
        self.assertFalse(recent(self.root, s, NOW, "different"))
        with patch("evidence.code_hash", return_value="changed"):
            self.assertFalse(recent(self.root, s, NOW, "image"))
        s["repositories"]["trixie"]["sha256"] = "c" * 64
        self.assertFalse(recent(self.root, s, NOW, "image"))

    def test_unsubstantiated_claims(self):
        for key in ("restricted_configuration", "enforcement_improvement"):
            with self.assertRaises(ValueError):
                validate(dict(self.r, **{key: ["ssh"]}), NOW)

    def test_configuration_cannot_propose(self):
        for stage, value in zip("ABCD", (sample(X, M), sample(M, X), sample(M, X), sample(M, X))):
            self.r[stage]["ssh"] = value
        self.r.update(
            environment="kvm", snapshot_restored=True, continuity=True, persistent=True, idempotent=True
        )
        self.assertFalse(proposal(self.r))

    def test_independent_control(self):
        s = generate(report(), "updated", DAY)[0]
        r = finalize(
            s,
            dict(
                status="control",
                guest="amd64",
                before=self.r["before"],
                A=self.r["A"],
                D=self.r["D"],
                image="image",
                code_hash=code_hash(),
            ),
            SHA,
            "amd64",
            NOW,
        )
        validate(r, NOW)
        with self.assertRaises(jsonschema.ValidationError):
            validate(dict(r, B=r["A"]), NOW)

    def test_invalid(self):
        for k, v in (
            ("trusted", True),
            ("production_authorized", True),
            ("guest", "arm64"),
            ("after", {}),
            ("outcomes", {}),
        ):
            with self.assertRaises((ValueError, jsonschema.ValidationError)):
                validate(dict(self.r, **{k: v}), NOW)

    def test_expired(self):
        with self.assertRaises(ValueError):
            validate(self.r, self.r["expires"])

    def test_hash(self):
        self.r["scenario"]["changes"]["openssl"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            validate(self.r, NOW)

    def test_lifecycle(self):
        self.r["scenario"]["changes"]["openssl"]["sources"][0]["suite"] = "bookworm-backports"
        with self.assertRaises(ValueError):
            validate(self.r, NOW)

    def test_selection(self):
        for paths in ([], [self.path, self.path]):
            with self.assertRaises(ValueError):
                combine(paths, SHA, self.r["workflow"], NOW)

    def test_controls(self):
        data = report()
        data["results"][0]["candidates"] = []
        for name in ("updated", "cloud"):
            s = generate(data, name, DAY)[0]
            self.assertFalse(s["eligible"] or s["changes"])

    def test_origin(self):
        data = report()
        data["results"][0]["repositories"][0]["url"] = "https://example.org"
        with self.assertRaises(ValueError):
            generate(data, today=DAY)

    def test_simulation(self):
        with self.assertRaises(ValueError):
            simulate("Remv libssl3", {})

    def test_tcg(self):
        with patch("builtins.open", side_effect=PermissionError):
            self.assertEqual(virtual.host.backend(), "tcg")

    def test_reboot_is_not_repeat(self):
        r = dict(self.r, profile={}, boot="old", idempotent=False)
        reboot = dict(r["C"], boot="new", profile={}, services={}, state=r["after"])
        self.assertTrue(virtual.persistent(r, reboot))
        self.assertFalse(proposal(r))
        self.assertFalse(virtual.persistent(r, dict(reboot, boot="old")))
