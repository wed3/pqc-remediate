#!/usr/bin/env python3
"""Acquire bounded archives as opaque data. Does not extract or process imported content."""

import argparse
import hashlib
import json
from pathlib import Path
import re

from github import api, read
from inputs import MAX_TOTAL
from provenance import REPO, WORKFLOW, REPRODUCTION


def acquire(run_id, output, get=api, download=read):
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run_id):
        raise ValueError("invalid run ID")
    run = get(f"actions/runs/{run_id}")
    if (run["repository"]["full_name"] != REPO or run["head_repository"]["full_name"] != REPO
            or run["path"] not in (WORKFLOW, REPRODUCTION) or run["status"] != "completed"
            or run["conclusion"] != "success"):
        raise ValueError("not a successful compatibility run in the expected repository")
    listing = get(f"actions/runs/{run_id}/artifacts?per_page=100")
    if not 0 < listing["total_count"] == len(listing["artifacts"]) <= 32:
        raise ValueError("artifact listing incomplete or excessive")
    selected = [a for a in listing["artifacts"] if re.fullmatch(
        r"lab-(bookworm|trixie|jammy|noble|resolute)-(amd64|arm64)", a["name"])
        or run["path"] == REPRODUCTION and a["name"] == "independent-reproduction"]
    if not selected or len({a["name"] for a in selected}) != len(selected):
        raise ValueError("missing or duplicate lab archives")
    if (any(a["expired"] or not 0 < a["size_in_bytes"] <= MAX_TOTAL for a in selected)
            or sum(a["size_in_bytes"] for a in selected) > MAX_TOTAL):
        raise ValueError("expired or oversized archive collection")
    if output.exists() or any(p.is_symlink() for p in (output.absolute(), *output.absolute().parents)):
        raise ValueError("output must be fresh and contain no symlink parents")
    output.mkdir(parents=True, mode=0o700)
    manifest = []
    total = 0
    for a in sorted(selected, key=lambda a: a["id"]):
        if type(a["id"]) is not int or a["id"] <= 0:
            raise ValueError("invalid artifact ID")
        data = download(f"actions/artifacts/{a['id']}/zip", min(MAX_TOTAL - total, a["size_in_bytes"]))
        total += len(data)
        sha = hashlib.sha256(data).hexdigest()
        if len(data) != a["size_in_bytes"] or a["digest"] != "sha256:" + sha:
            raise ValueError("archive digest or size mismatch")
        (output / (str(a["id"]) + ".zip")).write_bytes(data)
        manifest.append(dict(id=a["id"], sha256=sha, size=len(data)))
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(acquire(args.run, args.output), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError):
        parser.exit(2, "archive acquisition failed; no review or promotion performed\n")
