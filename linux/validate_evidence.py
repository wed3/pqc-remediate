"""Validate evidence without installing or trusting it."""
import argparse
import json
from pathlib import Path
import time

import jsonschema

HERE = Path(__file__).resolve().parent


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate field")
    return dict(pairs)


def validate(text, legacy=False):
    records = json.loads(text, object_pairs_hook=unique)
    schema = json.loads((HERE / "evidence.schema.json").read_text())
    jsonschema.validate(records, schema)
    seen = {}
    for item in records:
        key = tuple(item[k] for k in ("distro", "codename", "package", "version", "sha256", "algorithm"))
        if seen.setdefault(key, item["supported"]) != item["supported"]:
            raise ValueError("conflicting results")
        if legacy and "transaction" not in item:
            continue
        if item.get("expires", 0) <= time.time():
            raise ValueError("expired or missing transaction evidence")
        if item["transaction"].get(item["package"]) != dict(version=item["version"], sha256=item["sha256"]):
            raise ValueError("transaction identity mismatch")
        if "observation" in item:
            obs = item["observation"]
            if obs["tested"] > time.time() or not 0 < item["expires"] - obs["tested"] <= 30*86400:
                raise ValueError("invalid observation window")
            if set(obs["before"]) != set(item["transaction"]):
                raise ValueError("incomplete starting versions")
            if item.get("scope") == "ssh_only" and (
                    item["algorithm"] != "mlkem768x25519-sha256" or obs["ssh"] != item["algorithm"]
                    or not item["package"].startswith(("openssh-client:", "openssh-server:"))
                    or not item["runtime"]):
                raise ValueError("inconsistent SSH observation")
        if item["package"].startswith("libssl") and not item.get("openssl_version"):
            raise ValueError("missing CLI version")
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("file", nargs="?", type=Path)
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    text = (args.file.read_text() if args.file else
            (HERE / "pqc-check.sh").read_text().split("BUNDLED_JSON = r'", 1)[1].split("'", 1)[0])
    print(len(validate(text, args.legacy)), "valid records")
