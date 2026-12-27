"""Only the review tool requires jsonschema. Production uses the embedded checker."""
import importlib.util
import json
from pathlib import Path
import time
import unittest

import jsonschema

spec = importlib.util.spec_from_file_location("review", Path(__file__).resolve().parents[1] / "validate_evidence.py")
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


class EvidenceSchema(unittest.TestCase):
    def setUp(self):
        package = "openssh-client:amd64"
        identity = dict(version="1:10.0-2", sha256="1"*64)
        self.item = dict(package=package, **identity, supported=True, distro="debian", codename="trixie",
                         algorithm="mlkem768x25519-sha256", expires=int(time.time()) + 600,
                         transaction={package: identity}, runtime={"libssl3t64:amd64": "3.5"})

    def test_strict(self):
        self.assertEqual(review.validate(json.dumps([self.item])), [self.item])
        for change in (dict(expires=1), dict(transaction={}), dict(sha256="0"*64),
                       dict(runtime=None), dict(supported=1), dict(package="missingarch")):
            with self.assertRaises((ValueError, jsonschema.ValidationError)):
                review.validate(json.dumps([{**self.item, **change}]))

    def test_legacy_and_conflicts(self):
        legacy = {k: v for k, v in self.item.items() if k not in ("transaction", "expires", "runtime")}
        self.assertEqual(review.validate(json.dumps([legacy]), legacy=True), [legacy])
        with self.assertRaises(ValueError):
            review.validate(json.dumps([legacy]))
        with self.assertRaises(ValueError):
            review.validate(json.dumps([self.item, dict(self.item, supported=False)]))

    def test_observation_consistency(self):
        obs = dict(environment="qemu-amd64", commit="0"*40, run="1", tested=int(time.time()),
                   ssh=self.item["algorithm"], tls="X25519", before={self.item["package"]: "1"})
        record = dict(self.item, scope="ssh_only", observation=obs)
        self.assertEqual(review.validate(json.dumps([record])), [record])
        for change in (dict(before={}), dict(ssh="curve25519-sha256"),
                       dict(tested=obs["tested"]+86400), dict(tested=1)):
            with self.assertRaises(ValueError):
                review.validate(json.dumps([dict(record, observation=dict(obs, **change))]))
