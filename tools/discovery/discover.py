#!/usr/bin/env python3
"""Inventory official repository metadata. No production authorization output."""
import argparse
import datetime
import json
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from candidates import scenarios, identifier
from repositories import repository
from report import action, classify


ROOT = Path(__file__).resolve().parents[2] / "compatibility"
POLICY = json.loads((ROOT/"distributions.json").read_text())
OBSERVED = json.loads((ROOT/"history/bookworm.json").read_text())


def history(ctx, now):
    if (ctx["distro"], ctx["release"], ctx["arch"]) != ("debian", "bookworm", "amd64"):
        return {}
    first = OBSERVED[0]
    return dict(id=identifier(first["transaction"]), transaction=first["transaction"], runtime=first["runtime"],
                scope=first["scope"],
                observation=first["observation"], expiry=first["expires"], records=len(OBSERVED),
                evidence="expired" if now >= first["expires"] else "confirmed",
                status="historical", maintenance="end_of_life", production_authorized=False)


def discover(args, vendor, code, arch):
    definition = POLICY["vendors"][vendor]
    now = 1798416000 if args.fixture else int(time.time())
    day = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date().isoformat()
    ctx = dict(distro=vendor, release=code, arch=arch, day=day)
    result = dict(**ctx, version=definition["releases"][code]["version"], repositories=[],
                  packages=[], candidates=[], conflicts=[], stock={}, history={} if args.fixture else history(ctx, now),
                  authorization=[], observations={field: "unknown" for field in
                  ("ssh", "tls", "availability", "preference", "enforcement", "ssh_signature", "tls_signature")})
    cache = args.cache/vendor/code/arch
    if args.keyrings:
        definition = dict(definition, keyring=str(args.keyrings.resolve()/Path(definition["keyring"]).name))
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        work = Path(tmp)
        indexes = []
        for suffix in POLICY["suites"]:
            try:
                if args.fixture:
                    repo = dict(origin="synthetic", suite=code+suffix, component="main", authenticated=False,
                                issued=now, retrieved=now, url="https://fixture.invalid/repo")
                    path = work/("fixture.invalid_repo_dists_"+code+suffix+"_main_binary-"+arch+"_Packages")
                    path.write_text((ROOT/"fixtures"/(suffix.lstrip("-") or "base")).read_text().replace("@ARCH@", arch))
                else:
                    repo, path = repository(definition, code, arch, suffix, cache, args.offline, work, now)
                indexes.append((repo, path))
                result["repositories"].append(repo)
            except (ValueError, KeyError, OSError, subprocess.SubprocessError, EOFError, lzma.LZMAError) as exc:
                result.setdefault("errors", []).append(dict(suite=code+suffix, reason=reason(exc)))
        if result.get("errors"):
            result["action"] = "unknown"
            return result
        try:
            rows, stock, plans, conflicts = scenarios(indexes, ctx, POLICY, work, definition["keyring"])
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
            return dict(result, errors=[dict(reason=reason(exc))], action="unknown")
        result["runtime_id"] = identifier(stock)
        result.update(packages=sorted(rows, key=lambda r: r["id"]), stock=stock, candidates=plans, conflicts=conflicts)
        # A binary-level observation is a lead only. Evidence on a plan
        # separately requires matching the full transaction and runtime.
        if result["history"]:
            hist = result["history"]
            for package in rows:
                identity = hist["transaction"].get(package["binary"]+":"+arch)
                if identity == dict(version=package["version"], sha256=package["sha256"]):
                    package["historical_transaction_id"] = hist["id"]
        for plan in plans:
            classify(plan, ctx, stock, [] if args.fixture else OBSERVED, now)
        result["action"] = action(plans, conflicts, result["observations"])
        result["baseline_tests"] = dict(runtime_id=result["runtime_id"], action="unknown",
                                        tests=["availability", "effective configuration", "SSH and TLS negotiation",
                                               "test configuration_only if already_capable"])
        return result


def reason(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        return Path(exc.cmd[0]).name + " failed " + str(exc.returncode)
    if isinstance(exc, ValueError):
        return str(exc)[:120]
    return type(exc).__name__


def summary(result):
    packages, plans = result["packages"], result["candidates"]
    hist = result["history"]
    return dict(authenticated=sum(r["authenticated"] for r in result["repositories"]),
                packages=len(packages), candidates=len(plans), tested=sum(c["evidence"] == "confirmed" for c in plans),
                untested=sum(c["evidence"] == "unverified" for c in plans),
                lifecycle_blocks=sum(not c["maintenance_verified"] for c in plans),
                unsupported=sum(not p["maintenance_verified"] for p in plans)+len(result["conflicts"])+int(result["action"] == "no_supported_path"),
                expired_records=hist.get("records", 0) if hist.get("evidence") == "expired" else 0,
                configuration_only=int(result["action"] == "configuration_only"),
                historical_transactions=int(bool(hist)), authorized=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--distro", choices=POLICY["vendors"])
    parser.add_argument("--release")
    parser.add_argument("--arch", choices=POLICY["architectures"])
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--fixture", action="store_true")
    parser.add_argument("--cache", type=Path, default=Path.home()/".cache/pqc-discovery")
    parser.add_argument("--keyrings", type=Path, help="directory of previously trusted vendor keyrings")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    if args.all == bool(args.distro or args.release or args.arch):
        parser.error("select --all or a distribution, release and architecture")
    matrix = [(v, c, a) for v, vendor in POLICY["vendors"].items() for c in vendor["releases"]
              for a in POLICY["architectures"] if args.all or (v,c,a) == (args.distro,args.release,args.arch)]
    if not matrix:
        parser.error("unsupported or incomplete selection")
    os.umask(0o077)
    previous = set()
    if args.previous:
        try:
            if args.previous.stat().st_size > 32*1024**2:
                parser.error("previous report too large")
            old = json.loads(args.previous.read_text())
            if old["schema"] != 1 or old["fixture"] != args.fixture:
                parser.error("incompatible previous report")
            previous = {p["id"] for row in old["results"] for p in row["packages"]}
        except (OSError, KeyError, ValueError, TypeError):
            parser.error("invalid previous discovery report")
    report = dict(schema=1, fixture=args.fixture, comparison=bool(args.previous), results=[])
    print("Distribution | Arch | SSH | TLS | Action | Authenticated | Packages | Candidates | Blocked | Evidence | Maintenance | Authorized")
    if args.fixture:
        print("Synthetic fixture, no authenticated packages or authorizations")
    for selection in matrix:
        result = discover(args, *selection)
        stats = result["coverage"] = summary(result)
        result["new_inventory_ids"] = sorted(p["id"] for p in result["packages"] if p["id"] not in previous)
        stats["new_inventory"] = len(result["new_inventory_ids"])
        result["lifecycle_findings"] = {p["id"]:p["maintenance"]["status"] for p in result["packages"]
                                        if p["source"] in POLICY["families"] and not p["maintenance"]["eligible"]}
        report["results"].append(result)
        maintenance = sorted({p["maintenance"]["status"] for p in result["packages"]
                              if p["source"] in POLICY["families"]})
        states = sorted({plan["evidence"] for plan in result["candidates"]})
        print(f'{selection[1]} | {selection[2]} | unknown | unknown | {result["action"]} | '
              f'{stats["authenticated"]} | {stats["packages"]} | {stats["candidates"]} | {stats["lifecycle_blocks"]} | {",".join(states) or "unknown"} | {",".join(maintenance) or "unknown"} | 0')
        if result.get("errors"):
            print(result["errors"], file=sys.stderr)
        if os.getenv("GITHUB_ACTIONS") == "true":
            print("::notice::" + json.dumps(dict(target=selection, coverage=stats, errors=result.get("errors", []),
                  plans=[[c["family"], c["action"], len(c["changes"])] for c in result["candidates"]])))
    report["coverage"] = {k: sum(r["coverage"][k] for r in report["results"]) for k in stats}
    report["coverage"]["targets"] = len(report["results"])
    report["coverage"]["complete"] = sum(not r.get("errors") for r in report["results"])
    if args.output:
        try:
            with tempfile.NamedTemporaryFile("w", dir=args.output.parent, delete=False) as tmp:
                json.dump(report, tmp, indent=2, sort_keys=True)
                tmp.write("\n")
            os.replace(tmp.name, args.output)
        except OSError:
            parser.error("cannot write discovery report")
    return int(any(row.get("errors") for row in report["results"]))


if __name__ == "__main__":
    sys.exit(main())
