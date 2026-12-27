"""Combine only this run's validated observations from native and virtual shards."""

import os
import time
from pathlib import Path
from evidence import validate
from generate_scenarios import load, require
from observations import summary


def combine(paths, commit, workflow, now):
    seen = {}
    for path in paths:
        r = validate(load(path), now)
        s = r["scenario"]
        require(r["commit"] == commit and r["workflow"] == workflow, "foreign result")
        key = s["id"], "virtual" in path.parts
        require(key not in seen, "duplicate or conflicting observation")
        seen[key] = r
    require(seen, "no matching scenarios across matrix")
    return list(seen.values())


if __name__ == "__main__":
    paths = sorted(
        p for p in Path("results").glob("lab-*/observations/**/*.json") if p.name != "summary.json"
    )
    rows = combine(paths, os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"], int(time.time()))
    summary(rows, Path("."))
    require(any(r["status"] in ("control", "measured", "deferred") for r in rows), "nothing executable")
