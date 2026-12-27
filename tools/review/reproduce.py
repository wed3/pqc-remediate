#!/usr/bin/env python3
"""Reproduce a verified promising transaction using fresh discovery and fixed VM code."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from fetch import acquire
from inputs import collect
from prepare import prepare
from review import ROOT, review


def match(request, scenarios):
    matches = [s for s in scenarios if s["eligible"] and s["arch"] == "amd64"
               and all(s[k] == request[k] for k in ("transaction", "distro", "arch", "baseline", "stock", "changes"))]
    if len(matches) != 1:
        raise ValueError("fresh signed discovery no longer matches the exact transaction")
    return matches[0]


def main():
    from generate_scenarios import generate, load
    import datetime as dt

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-run", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--execute", action="store_true", help="only on disposable Actions runners")
    args = parser.parse_args()
    if args.source_run == os.getenv("GITHUB_RUN_ID"):
        parser.error("reproduction must use a separate run")
    if args.execute and (os.getenv("GITHUB_ACTIONS") != "true" or os.getuid() == 0):
        parser.error("execution requires an unprivileged disposable Actions runner")
    args.output.mkdir(parents=True, exist_ok=False)
    acquire(args.source_run, args.output / "archives")
    items = collect(args.output / "archives")
    report = review(items, int(time.time()), verify=True)
    prepared = prepare(items, report)
    (args.output / "requests.json").write_text(json.dumps(prepared, indent=2))
    # Strip API credentials before starting discovery, containers or guests.
    environment = {k: v for k, v in os.environ.items() if k in (
        "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "CI", "GITHUB_ACTIONS", "GITHUB_SHA",
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "PQC_VM_STATE")}
    results = []
    for i, request in enumerate(prepared["reproduction_requests"]):
        code = {"debian12": ("debian", "bookworm"), "debian13": ("debian", "trixie"),
                "ubuntu2204": ("ubuntu", "jammy"), "ubuntu2404": ("ubuntu", "noble"),
                "ubuntu2604": ("ubuntu", "resolute")}[request["distro"]]
        result = dict(id=request["id"], status="dry_run")
        if args.execute:
            discovery = args.output / f"discovery-{i}.json"
            subprocess.run([sys.executable, "-B", str(ROOT / "tools/discovery/discover.py"),
                            "--distro", code[0], "--release", code[1], "--arch", "amd64",
                            "--output", str(discovery)], check=True, timeout=600, env=environment)
            scenario = match(request, generate(load(discovery), request["baseline"], dt.date.today()))
            destination = args.output / f"vm-{i}"
            expected = args.output / f"expected-before-{i}.json"
            expected.write_text(json.dumps(request["before"], sort_keys=True))
            environment["PQC_REPRO_SOURCE_RUN"] = args.source_run
            subprocess.run([sys.executable, "-B", str(ROOT / "tools/compatibility/execute.py"),
                            "--report", str(discovery), "--baseline", request["baseline"],
                            "--scenario-id", scenario["id"], "--vm", "--expected-before", str(expected), "--output", str(destination)],
                           check=True, timeout=5400, env=environment)
            result["status"] = "measured_untrusted"
        results.append(result)
    (args.output / "reproduction.json").write_text(json.dumps(dict(
        schema=1, source_run=args.source_run, run=os.getenv("GITHUB_RUN_ID", "local"),
        results=results, production_authorized=False), indent=2))


if __name__ == "__main__":
    main()
