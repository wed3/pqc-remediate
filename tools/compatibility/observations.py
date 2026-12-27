"""Portable observations. This format is intentionally rejected by the CLI."""

import json
import os
from collections import Counter

ML = {"mlkem768x25519-sha256", "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"}
SN = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
CLASSICAL = {
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "x25519",
    "x448",
    "p-256",
    "p-384",
    "p-521",
    "prime256v1",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    *("ecdh-sha2-nistp" + bits for bits in ("256", "384", "521")),
    *(
        "diffie-hellman-" + k
        for k in (
            "group1-sha1",
            "group14-sha1",
            "group14-sha256",
            "group16-sha512",
            "group18-sha512",
            "group-exchange-sha1",
            "group-exchange-sha256",
        )
    ),
}
RANK = {"classical": 0, "sntrup": 1, "mlkem": 2}
BENEFITS = {"new_pqc_capability", "hybrid_algorithm_transition", "preference_improvement"}


def hybrid(group):
    if not group:
        return "unavailable"
    name = group.lower()
    if name in ("failed", "rejected"):
        return "negotiation_failure"
    for kind, names in (("sntrup", SN), ("mlkem", ML), ("classical", CLASSICAL)):
        if name in names:
            return kind
    return "unknown"


def negotiated(x):
    return {
        hybrid(k) for k, v in x["forced"].items() if k in x["available"] and v == k and hybrid(k) in RANK
    }


def classify(a, b, c, d):
    states = a, b, c, d
    defaults = [hybrid(x.get("default")) for x in states]
    if any(group in ("unknown", "unavailable") for group in defaults) or defaults[0] not in RANK:
        return "inconclusive"
    if "negotiation_failure" in defaults[1:]:
        return "service_regression"
    for x in states:
        if (
            x.get("default") not in x["available"]
            or x["forced"].get(x["default"]) != x["default"]
            or any(hybrid(k) not in RANK for k in x["available"])
            or any(v not in (k, "rejected") or k not in x["available"] for k, v in x["forced"].items())
            or any(hybrid(k) in ("sntrup", "mlkem") and k not in x["forced"] for k in x["available"])
        ):
            return "inconclusive"
    old, new, configured, original = map(negotiated, states)
    i, j, k, l = map(RANK.get, defaults)
    if (
        i > j
        or l > k
        or k < j
        or l < i
        or "mlkem" in (old - new) | (original - configured)
        or ("sntrup" in old - new and "mlkem" not in new)
    ):
        return "capability_regression"
    # Compare the package effect at both fixed configurations. A policy
    # may hide an existing algorithm without removing it from the client.
    if l > i and l >= max(j, k):
        return "configuration_only"
    if k > max(i, l) and defaults[2] not in old | original:
        if defaults[2] in map(hybrid, a["available"]):
            return "inconclusive"
        return "hybrid_algorithm_transition" if "sntrup" in old | original else "new_pqc_capability"
    if j > i and j > l:
        return "preference_improvement"
    if old != new or configured != original or k != l:
        return "inconclusive"
    return "already_capable" if old.intersection({"sntrup", "mlkem"}) else "ordinary_maintenance"


def enforcement(before, strict):
    # Only the explicit hybrid-only probe has a deny policy.
    deny = strict.get("deny")
    return bool(
        deny in ("curve25519-sha256", "X25519")
        and before["forced"].get(deny) == deny
        and strict["forced"].get(deny) == "rejected"
        and hybrid(strict["default"]) == "mlkem"
        and strict["default"] in strict["available"]
        and strict["forced"].get(strict["default"]) == strict["default"]
    )


def outcomes(r):
    if r["status"] == "control":
        return {p: classify(r["A"][p], r["A"][p], r["D"][p], r["D"][p]) for p in ("ssh", "tls")}
    return {p: classify(*(r[x][p] for x in "ABCD")) for p in ("ssh", "tls")}


def proposal(r):
    return (
        r["status"] == "measured"
        and r.get("snapshot_restored") is True
        and r.get("persistent") is True
        and r.get("idempotent") is True
        and r.get("continuity") is True
        and r["environment"] in ("tcg", "kvm")
        and bool(BENEFITS.intersection(outcomes(r).values()))
    )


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
        run_attempt=int(os.getenv("GITHUB_RUN_ATTEMPT", "1")),
        timestamp=now,
        expires=now + 30 * 86400,
        trusted=False,
        production_authorized=False,
        environment=r.get("environment", "native_container" if r.get("guest") else "metadata_only"),
        reboot=r.get("reboot"),
        continuity=r.get("continuity"),
        idempotent=r.get("idempotent"),
        limitations=[
            "instrumented cloud image" if s["baseline"] == "cloud" else "synthetic package baseline",
            "isolated nginx and SSH profiles, not CLI remediation",
            (
                "no reboot or systemd in containers"
                if not r.get("environment")
                else "replays loopback profiles after reboot"
            ),
        ],
    )
    if os.getenv("PQC_REPRO_SOURCE_RUN"):
        r["reproduction_of"] = os.environ["PQC_REPRO_SOURCE_RUN"]
    if r["status"] in ("measured", "control"):
        r["outcomes"] = outcomes(r)
        if "strict" in r:
            r["enforcement_improvement"] = [
                p for p in ("ssh", "tls") if enforcement(r["B"][p], r["strict"][p])
            ]
        if "restricted" in r:
            r["restricted_configuration"] = {
                p: classify(r["restricted"][p], r["restricted"][p], r["D"][p], r["D"][p])
                for p in ("ssh", "tls")
            }
        if not all(runtime_ok(r[k]) for k in ("AD" if r["status"] == "control" else "ABCD")):
            r.update(status="inconclusive", reason="unexpected library ownership")
        for value in ("service_regression", "capability_regression", "inconclusive"):
            if value in r["outcomes"].values():
                r.update(status=value, reason=value)
                break
        if r["status"] == "measured" and set(r["outcomes"].values()) <= {
            "already_capable",
            "ordinary_maintenance",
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
        "Release | Arch | Family | Baseline | Result | SSH A/B/C/D | TLS A/B/C/D | Reason",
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
        totals["proposed"] += proposal(r)
        if r["status"] in ("measured", "control"):
            totals.update(set(r["outcomes"].values()) - {"ordinary_maintenance"})
            for protocol in ("ssh", "tls"):
                if r.get("restricted_configuration", {}).get(protocol) == "configuration_only":
                    totals["restricted_configuration_" + protocol] += 1
                if protocol in r.get("enforcement_improvement", []):
                    totals["enforcement_" + protocol] += 1
            if r["status"] == "measured" and set(r["outcomes"].values()) <= {
                "ordinary_maintenance",
                "already_capable",
            }:
                totals["ordinary_maintenance"] += 1
        fields = [s["release"], s["arch"], s["family"], s["baseline"], r["status"]]
        for k in ("ssh", "tls"):
            fields.append("/".join(str(r.get(step, {}).get(k, {}).get("default", "-")) for step in "ABCD"))
        fields.append(r.get("reason", "").replace("\n", " ")[:180])
        lines.append(" | ".join(fields))
        if os.getenv("GITHUB_ACTIONS"):
            print(
                "::notice::"
                + json.dumps(
                    [
                        fields,
                        r.get("outcomes"),
                        r.get("installed"),
                        r.get("detail"),
                        r.get("restricted_configuration"),
                        r["environment"],
                        proposal(r),
                    ]
                ).replace("%", "%25")
            )
    lines += ["", json.dumps(totals, sort_keys=True)]
    (out / "summary.json").write_text(json.dumps(totals, sort_keys=True))
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    if os.getenv("GITHUB_ACTIONS"):
        print("::notice::" + json.dumps(dict(totals=totals)))
    print("\n".join(lines))
