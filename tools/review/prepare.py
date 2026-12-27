#!/usr/bin/env python3
"""Dry-run only: derive bounded, deduplicated review requests from original observations."""

import argparse
import json
from pathlib import Path
import re
import time

from inputs import collect
from review import digest, review

MAX_REQUESTS = 2


def prepare(items, report):
    records = {digest(x["record"]): x["record"] for x in items}
    requests = {}
    for row in report["observations"]:
        if row["category"] != "awaiting_reproduction" or row["provenance"] != "verified":
            continue
        record = records[row["id"]]
        s = record["scenario"]
        if s["arch"] != "amd64" or not s["changes"] or record.get("synthetic") or record.get("fixture"):
            continue
        # Structured fixed-schema values only. Never accept a path, command,
        # branch name, package spec or PR body from the imported observation.
        request = dict(transaction=s["transaction"], distro=s["distro"], arch=s["arch"],
                       baseline=s["baseline"], source_commit=record["commit"],
                       source_run=record["workflow"], expires=record["expires"],
                       changes=s["changes"], stock=s["stock"], before=record["before"], production_authorized=False)
        key = digest([s["transaction"], s["arch"], s["baseline"]])
        requests.setdefault(key, request)
    chosen = sorted(requests.items())[:MAX_REQUESTS]
    return dict(schema=1, dry_run=True, writer_enabled=False, proposals=[],
                reproduction_requests=[dict(id=k, **v) for k, v in chosen],
                deferred=max(0, len(requests)-MAX_REQUESTS))


def preview(prepared):
    lines = ["# PR preparation (dry run)", "", "No PR created. No production evidence changes.", ""]
    for r in prepared["reproduction_requests"]:
        # All rendered identifiers have already passed the lab schemas.
        assert re.fullmatch("[0-9a-f]{64}", r["transaction"])
        lines += [f"## Reproduce {r['transaction']}", "",
                  f"Source: https://github.com/wed3/pqc-remediate/actions/runs/{r['source_run']}",
                  f"Commit: `{r['source_commit']}`; expires: {r['expires']}.",
                  "Exact change and full starting inventory: staged requests.json.",
                  "A/B/C/D: recomputed package gain over configuration alone.",
                  "Maintenance: current policy passed; Bookworm backports remain suspended.",
                  "Reproduction: required in fresh disposable VMs on separate runs.",
                  "Limitations: legacy observations lack CLI recovery, complete dependency hashes",
                  "and independent interoperability acceptance. No evidence patch is staged.", ""]
    if not prepared["reproduction_requests"]:
        lines.append("No verified package gains eligible for reproduction or a PR preview.")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--verify-github", action="store_true")
    args = parser.parse_args()
    items = collect(args.input)
    prepared = prepare(items, review(items, int(time.time()), args.verify_github))
    if args.output.exists() or any(p.is_symlink() for p in (args.output.absolute(), *args.output.absolute().parents)):
        parser.exit(2, "output must be fresh\n")
    args.output.mkdir(parents=True)
    (args.output / "requests.json").write_text(json.dumps(prepared, indent=2, sort_keys=True) + "\n")
    (args.output / "pr-preview.md").write_text(preview(prepared))
