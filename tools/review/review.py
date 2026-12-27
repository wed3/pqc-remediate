#!/usr/bin/env python3
"""Deterministic offline review. Never emits production authorization or executes input."""

import argparse
from collections import defaultdict
import datetime as dt
import hashlib
import json
import re
from pathlib import Path
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/compatibility"))
import jsonschema
from evidence import validate
from generate_scenarios import DATA, POLICY, load
from observations import BENEFITS, outcomes
from lifecycle import assess_support
from inputs import collect
import provenance

# Reviewed measurement protocol shipped at v0.1.2; this is not a trust grant.
HISTORICAL_CODE = {"954c5603a70b29291733debd2065e76aefc38eb3":
                   "5700188e690d2e04a2b69c849e68936d869f1d9e5b733444636aca228febe515",
                   "3901699f317bed45164a033ba2d9cfec80695f2a":
                   "6eb43b8106a71e4b44753d0e72ac0fb1a88448e9d9b9e3d1dd572578ac9e8a3a"}

CATEGORIES = ("invalid", "expired", "conflicting", "superseded", "lifecycle_blocked",
              "ordinary_maintenance", "already_capable", "configuration_only", "package_gains",
              "hybrid_transitions", "regressions", "insufficient_evidence",
              "awaiting_reproduction", "ready_for_human_review")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode()).hexdigest()


def lifecycle(scenario, now):
    day = dt.datetime.fromtimestamp(now, dt.timezone.utc).date().isoformat()
    v = "debian" if scenario["distro"].startswith("debian") else "ubuntu"
    if not POLICY["reviewed"] <= day <= POLICY["review_until"]:
        return False
    for n, change in scenario["changes"].items():
        if not change["sources"]:
            return False
        for source in change["sources"]:
            status = assess_support(POLICY, v, scenario["release"], scenario["arch"],
                                    source["suite"], "main", scenario["family"], n, day)
            if not status["eligible"]:
                return False
    # A configuration control still needs a supported distribution and architecture.
    release = POLICY["vendors"][v]["releases"][scenario["release"]]
    return (day <= release["standard_end"] and scenario["arch"] in POLICY["architectures"])


def inspect(item, now, verify=False, verifier=provenance.check):
    record = item["record"]
    result = dict(id=digest(record), category="invalid", findings=[], outcomes={},
                  expires=record.get("expires"), sources=[item["name"]],
                  archives=[item["archive"]] if item["archive"] else [],
                  provenance="unverified", production_authorized=False)
    try:
        jsonschema.validate(record, load(DATA / "schemas/observation.json"))
        jsonschema.validate(record["scenario"], load(DATA / "schemas/scenario.json"))
        # Recompute from measured states before consulting the claimed result.
        measured = all(k in record for k in "AD")
        if measured:
            result["outcomes"] = outcomes(record)
        validate(record, record["timestamp"], expected_code_hash=HISTORICAL_CODE.get(record["commit"]))
        if record["timestamp"] > now:
            raise ValueError("future observation")
        current_lifecycle = lifecycle(record["scenario"], now)
        result["checks"] = dict(schema="valid", clock="expired" if record["expires"] <= now else "current",
            lifecycle="supported" if current_lifecycle else "blocked",
            transaction_versions="internally_consistent", original_archive_hashes="missing",
            downloaded_archive_hashes="internally_consistent_claims", signed_origin="not_independently_verified",
            runtime_ownership="internally_consistent_claims" if measured else "unmeasured",
            service_health="independent_acceptance_missing", negotiation="reported" if measured else "unmeasured",
            ssh_continuity="reported" if record.get("continuity") is True else "missing",
            reboot="reported" if record.get("persistent") is True else "missing",
            idempotency="reported" if record.get("idempotent") is True else "missing",
            recovery="snapshot_claim_only" if record.get("snapshot_restored") is True else "missing")
        if measured:
            result["defaults"] = {p: {k: record.get(k, {}).get(p, {}).get("default") for k in "ABCD"}
                                  for p in ("ssh", "tls")}
        result["changes"] = {n: {k: x[k] for k in ("before", "after", "sha256")}
                             for n, x in record["scenario"]["changes"].items()}
        result.update(transaction=record["scenario"]["transaction"],
                      scenario=record["scenario"]["id"], commit=record["commit"],
                      run=record["workflow"], environment=record["environment"],
                      timestamp=record["timestamp"])
        missing = (verifier(record, item["archive"]) if verify
                   else ["independent GitHub provenance not verified (offline)"])
        result["provenance"] = "verified" if not missing else "unverified"
        result["findings"].extend(missing)
        if re.fullmatch(r"[1-9][0-9]{0,19}", record["workflow"]):
            result["source_url"] = f"https://github.com/{provenance.REPO}/actions/runs/{record['workflow']}"
        if record["expires"] <= now:
            result["category"] = "expired"
        elif not current_lifecycle or record["status"] == "blocked_security_lifecycle":
            result["category"] = "lifecycle_blocked"
        elif record.get("synthetic") is True or record.get("fixture") is True:
            result["category"] = "insufficient_evidence"
            result["findings"].append("synthetic results are test-only")
        elif record["status"] not in ("measured", "control"):
            result["category"] = ("regressions" if record["status"] in (
                "service_regression", "capability_regression") else "insufficient_evidence")
        elif not measured:
            result["category"] = "insufficient_evidence"
        else:
            values = set(result["outcomes"].values())
            if values & {"service_regression", "capability_regression"}:
                result["category"] = "regressions"
            elif "inconclusive" in values:
                result["category"] = "insufficient_evidence"
            elif values & BENEFITS:
                result["category"] = ("hybrid_transitions" if "hybrid_algorithm_transition" in values
                                      else "package_gains")
                result["findings"] += promotion_gaps(record)
            elif "configuration_only" in values:
                result["category"] = "configuration_only"
            elif "already_capable" in values:
                result["category"] = "already_capable"
            else:
                result["category"] = "ordinary_maintenance"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError,
            OverflowError, jsonschema.ValidationError):
        # Do not render input-controlled exception text into Markdown or Actions logs.
        result["findings"].append("schema, clock, policy, code, transaction or measurement validation failed")
        if set(result["outcomes"].values()) & {"service_regression", "capability_regression"}:
            result["category"] = "regressions"
    return result


def promotion_gaps(record):
    gaps = []
    if record["environment"] not in ("kvm", "tcg"):
        gaps.append("fresh disposable VM verification missing")
    for key in ("continuity", "persistent", "idempotent", "snapshot_restored"):
        if record.get(key) is not True:
            gaps.append(key + " verification missing")
    # v1 loopback profiles and snapshot restoration do not exercise CLI rollback,
    # administrator overrides or independent cross-version clients. Self-reported
    # extension fields cannot upgrade this legacy measurement protocol.
    gaps += ["production CLI recovery and administrator-policy acceptance missing",
             "complete dependency archive hashes and independent signed-origin verification missing",
             "independent client/server interoperability and service-health acceptance missing"]
    return gaps


def review(items, now, verify=False, verifier=provenance.check, *, superseded=()):
    rows, records, measurements = {}, {}, {}
    for item in items:
        key = digest(item["record"])
        if key in rows:
            rows[key]["sources"].append(item["name"])
            if item["archive"] and item["archive"] not in rows[key]["archives"]:
                rows[key]["archives"].append(item["archive"])
            continue
        inspected = inspect(item, now, verify, verifier)
        # Changing only run/time labels cannot turn a copy into fresh evidence.
        semantic = digest({k: v for k, v in item["record"].items()
                           if k not in ("workflow", "run_attempt", "timestamp", "expires", "limitations")})
        if inspected["category"] != "invalid" and semantic in measurements:
            original = rows[measurements[semantic]]
            original["sources"].append(item["name"])
            if item["archive"] and item["archive"] not in original["archives"]:
                original["archives"].append(item["archive"])
            original["expires"] = min(original["expires"], inspected["expires"])
            if inspected["category"] == "expired":
                original["category"] = "expired"
                if "checks" in original:
                    original["checks"]["clock"] = "expired"
            continue
        rows[key] = inspected
        if inspected["category"] != "invalid":
            measurements[semantic] = key
        records[key] = item["record"]
    identities = defaultdict(list)
    for row in rows.values():
        if "scenario" in row:
            identities[(row["run"], row["scenario"], row["environment"])].append(row)
    for group in identities.values():
        if len(group) > 1:
            for row in group:
                row["category"] = "conflicting"
                row["findings"].append("conflicting records for one run/scenario/environment")
    # Reports from separate runs can still disagree about the same experiment.
    # Retain both and block review instead of choosing the newest claim.
    comparable = defaultdict(list)
    for row in rows.values():
        if "scenario" in row and row["outcomes"]:
            comparable[(row["scenario"], row["environment"])].append(row)
    for group in comparable.values():
        if len({digest(r["outcomes"]) for r in group}) > 1:
            for row in group:
                row["category"] = "conflicting"
                row["findings"].append("contradictory outcomes across reports of the same experiment")
    # No newer timestamp silently supersedes a contradictory measurement. An
    # explicit trusted review is required to retire a record.
    for key in superseded:
        if key not in rows or rows[key]["category"] in ("invalid", "conflicting", "expired", "lifecycle_blocked"):
            raise ValueError("retirement requires an exact valid nonblocked report digest")
        rows[key]["category"] = "superseded"
        rows[key]["findings"].append("explicit local review retirement; no trust or expiry extension")
    promising = [r for r in rows.values() if r["category"] in ("package_gains", "hybrid_transitions")]
    for row in promising:
        record = records[row["id"]]
        peers = []
        for other in promising:
            candidate = records[other["id"]]
            if (other["id"] != row["id"] and other["run"] != row["run"]
                    and other["transaction"] == row["transaction"]
                    and candidate["scenario"]["stock"] == record["scenario"]["stock"]
                    and candidate.get("before") == record.get("before")
                    and candidate.get("after") == record.get("after")
                    and other["outcomes"] == row["outcomes"]
                    and other["environment"] in ("kvm", "tcg")
                    and other["provenance"] == row["provenance"] == "verified"):
                # Legacy records cannot distinguish copied measurements or a reboot
                # from a freshly provisioned independent experiment.
                peers.append(other["id"])
        row["matching_separate_runs"] = sorted(peers)
        independent = [key for key in peers if (
            records[key].get("reproduction_of") == record["workflow"]
            and records[key].get("experiment") != record.get("experiment")
            and all(isinstance(records[k].get("experiment"), str)
                    and re.fullmatch("guest-[0-9a-f]{32}", records[k]["experiment"])
                    for k in (key, row["id"]))
            and records[key]["image"] == record["image"]
            and records[key]["code_hash"] == record["code_hash"])]
        row["independent_corroboration"] = bool(independent)
        row["findings"].append("matching independent VM run observed" if independent
                               else "fresh independent reproduction not established")
        row["finding"] = row["category"]
        row["category"] = "awaiting_reproduction"
    result = sorted(rows.values(), key=lambda r: r["id"])
    counts = {category: sum(r["category"] == category for r in result) for category in CATEGORIES}
    return dict(schema=1, reviewed_at=now, policy_deadline=POLICY["review_until"],
                bookworm_backports="suspended", input_observations=len(items),
                unique_observations=len(result), duplicates=len(items) - len(result), counts=counts,
                finding_counts={key: sum(r.get("finding", r["category"]) == key for r in result) for key in CATEGORIES},
                proposals=0, production_authorized=False, observations=result)


def markdown(report):
    lines = ["# Compatibility review", "", "All observations remain untrusted for production.",
             "", f"Policy deadline: {report['policy_deadline']}. Bookworm backports: suspended.",
             f"Inputs: {report['input_observations']}; unique: {report['unique_observations']}; "
             f"copies: {report['duplicates']}; proposals: 0.", ""]
    lines += [f"- {key}: {value}" for key, value in report["counts"].items() if value]
    lines += ["", "| Observation | Finding | SSH | TLS | Provenance |", "|---|---|---|---|---|"]
    for row in report["observations"]:
        lines.append("| " + " | ".join([row["id"][:12], row["category"],
                     row["outcomes"].get("ssh", "unknown"), row["outcomes"].get("tls", "unknown"),
                     row["provenance"]]) + " |")
    lines += ["", "See review.json for verification gaps. No administrator evidence was generated."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--now", type=int, default=None, help="fixed Unix review time for offline replay")
    parser.add_argument("--verify-github", action="store_true", help="read independent metadata using gh")
    parser.add_argument("--supersede", action="append", default=[], metavar="SHA256",
                        help="explicitly retire an exact report; never overrides blockers")
    args = parser.parse_args()
    try:
        if any(p.is_symlink() for p in (args.output.absolute(), *args.output.absolute().parents)):
            raise ValueError("unsafe output")
        source, target = args.input.resolve(), args.output.resolve()
        if source == target or source in target.parents or target in source.parents:
            raise ValueError("input/output overlap")
        report = review(collect(args.input), args.now if args.now is not None else int(time.time()),
                        args.verify_github, superseded=args.supersede)
        args.output.mkdir(parents=True, exist_ok=True)
        for name, content in (("review.json", json.dumps(report, sort_keys=True, indent=2) + "\n"),
                              ("review.md", markdown(report))):
            path = args.output / name
            if path.is_symlink() or path.exists():
                raise ValueError("output already exists; use a fresh directory")
            with path.open("x") as stream:
                stream.write(content)
    except (OSError, ValueError, RecursionError, zipfile.BadZipFile, RuntimeError) as exc:
        parser.exit(2, "review rejected input or output: " + type(exc).__name__ + "\n")


if __name__ == "__main__":
    main()
