"""Portable observations. This format is intentionally rejected by the CLI."""

import json
import os
from collections import Counter
from pathlib import Path


def hybrid(group):
    return "mlkem" if "mlkem" in group.lower() else "sntrup" if "sntrup" in group else "classical"


def classify(a, b, c):
    if any(not x.get("default") or x["default"] == "rejected" for x in (a, b, c)):
        return "service_regression"
    old, new = [set(map(hybrid, x["available"])) for x in (a, b)]
    if old - new:
        return "capability_regression"
    if "mlkem" in new - old:
        if hybrid(c["default"]) != "mlkem":
            return "inconclusive"
        return "hybrid_algorithm_transition" if "sntrup" in old else "new_mlkem_capability"
    if "sntrup" in new - old:
        return "new_pqc_capability"
    if hybrid(a["default"]) != hybrid(b["default"]):
        return "preference_improvement" if hybrid(b["default"]) == "mlkem" else "capability_regression"
    if hybrid(b["default"]) != "mlkem" and hybrid(c["default"]) == "mlkem":
        return "configuration_only"
    if any(value == "rejected" and a["forced"].get(key) == key for key, value in b["forced"].items()):
        return "enforcement_improvement"
    return "already_capable" if "mlkem" in old else "no_cryptographic_change"


def runtime_ok(state):
    libs = state["libraries"]
    return bool(libs.get("/usr/bin/openssl") and libs.get("/usr/sbin/nginx")) and all(
        owner in ("libssl3", "libssl3t64") for links in libs.values() for owner in links.values()
    )


def finalize(s, r, commit, host, now):
    r.update(
        schema=1,
        scenario=s,
        commit=commit,
        host=host,
        workflow=os.getenv("GITHUB_RUN_ID", "local"),
        timestamp=now,
        expires=now + 30 * 86400,
        trusted=False,
        production_authorized=False,
        environment=r.get("environment", "native_container" if r.get("guest") else "metadata_only"),
        reboot=r.get("reboot"),
        continuity=r.get("continuity"),
        idempotent=r.get("idempotent"),
        limitations=[
            "synthetic release closure differs from real image",
            "isolated nginx and SSH profiles",
            (
                "no reboot or systemd in containers"
                if not r.get("environment")
                else "replays loopback profiles after reboot"
            ),
        ],
    )
    if r["status"] in ("measured", "control"):
        r["outcomes"] = {k: classify(*(r[stage][k] for stage in "ABC")) for k in ("ssh", "tls")}
        if not all(runtime_ok(r[k]) for k in "ABCD"):
            r.update(status="inconclusive", reason="unexpected library ownership")
        for value in ("service_regression", "capability_regression", "inconclusive"):
            if value in r["outcomes"].values():
                r.update(status=value, reason=value)
        if r["status"] == "measured" and set(r["outcomes"].values()) <= {
            "already_capable",
            "no_cryptographic_change",
        }:
            r["classification"] = "ordinary_maintenance"
    r["category"] = {
        "measured": "transaction",
        "control": "configuration",
        "infrastructure_failure": "infrastructure",
    }.get(r["status"], "negative")
    return r


def summary(rows, out):
    totals = Counter(
        discovered=len(rows),
        production_authorized=0,
        vm_verified=0,
        proposed=0,
        eligible=0,
        attempted=0,
        installed=0,
        failed_installations=0,
    )
    lines = [
        "Release | Arch | Family | Baseline | Result | SSH A/B/C | TLS A/B/C | Reason",
        "---|---|---|---|---|---|---|---",
    ]
    for r in rows:
        s = r["scenario"]
        totals[r["status"]] += 1
        totals["eligible"] += s["eligible"]
        totals["attempted"] += bool(r.get("attempted"))
        totals["installed"] += bool(r.get("installed"))
        totals["failed_installations"] += bool(r.get("attempted") and not r.get("installed"))
        totals["vm_verified"] += bool(
            r.get("snapshot_restored") and r.get("idempotent") and r["status"] == "measured"
        )
        totals["proposed"] += r["status"] == "measured"
        if r["status"] == "measured":
            totals.update(set(r["outcomes"].values()))
            if "classification" in r:
                totals[r["classification"]] += 1
        fields = [s["release"], s["arch"], s["family"], s["baseline"], r["status"]]
        for k in ("ssh", "tls"):
            fields.append("/".join(str(r.get(step, {}).get(k, {}).get("default", "-")) for step in "ABC"))
        fields.append(r.get("reason", "").replace("\n", " ")[:180])
        lines.append(" | ".join(fields))
        if os.getenv("GITHUB_ACTIONS"):
            print("::notice::" + json.dumps([fields, r.get("outcomes"), r.get("installed"), r.get("detail")]))
    lines += ["", json.dumps(totals, sort_keys=True)]
    (out / "summary.json").write_text(json.dumps(totals, sort_keys=True))
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
