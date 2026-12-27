"""Derive inert lab requests. No report is an authentication authority."""

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
import jsonschema

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / "tools/discovery"))
from candidates import identifier
from lifecycle import assess_support

DATA = ROOT / "compatibility"
POLICY = json.loads((DATA / "distributions.json").read_text())
BASELINES = ("minimal", "services", "updated", "previous", "cloud")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def load(path):
    def unique(items):
        require(len(items) == len(dict(items)), "duplicate key")
        return dict(items)

    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= 32 * 1024**2, "oversized input"
    )
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def generate(report, baseline="services", today=None):
    today = today or dt.datetime.now(dt.timezone.utc).date()
    jsonschema.validate(report, load(DATA / "report.schema.json"))
    require(not report["fixture"] and baseline in BASELINES and report["results"], "invalid report")
    validator = jsonschema.Draft202012Validator(load(DATA / "schemas/scenario.json"))
    seen = {}
    for row in report["results"]:
        v, c, a = [row[k] for k in ("distro", "release", "arch")]
        vendor = POLICY["vendors"][v]
        version = vendor["releases"][c]["version"]
        require(
            not row.get("errors") and 0 <= (today - dt.date.fromisoformat(row["day"])).days <= 7,
            "failed or stale discovery",
        )
        stock = row["stock"]
        for n, b in stock.items():
            require(
                re.fullmatch("[a-z0-9][a-z0-9.+-]*", n) and re.fullmatch("[0-9][A-Za-z0-9.+:~-]*", b),
                "invalid baseline",
            )
        repos = {}
        for r in row["repositories"]:
            suffix = r["suite"][len(c) :]
            url = vendor.get("ports", {}).get(a, vendor["security" if suffix == "-security" else "archive"])
            require(
                r["authenticated"] is True
                and r["suite"] == c + suffix
                and suffix in POLICY["suites"]
                and r["signed_suite"] == vendor["releases"][c].get("alias", c) + suffix
                and r["url"] == url
                and r["component"] == "main"
                and r["origin"] == vendor["backports_origin" if suffix == "-backports" else "origin"],
                "untrusted repository",
            )
            repos[r["suite"]] = r
        require(len(repos) == len(POLICY["suites"]) == len(row["repositories"]), "incomplete repositories")
        packages = {p["id"]: p for p in row["packages"]}
        require(len(packages) == len(row["packages"]), "duplicate package")
        controls = baseline in ("cloud", "updated")
        plans = [dict(family="configuration", changes=[])] if controls else row["candidates"]
        for plan in plans:
            family = plan["family"]
            definition = None if controls else POLICY["families"][family]
            changes = {}
            selected = []
            for change in plan["changes"]:
                n, b, h = change["binary"], change["after"], change["sha256"]
                require(
                    re.fullmatch("[a-z0-9][a-z0-9.+-]*", n)
                    and n not in changes
                    and change["before"] == stock.get(n)
                    and re.fullmatch("[0-9][A-Za-z0-9.+:~-]*", b),
                    "invalid change",
                )
                sources = []
                for key in change["package_ids"]:
                    p = packages[key]
                    suite = p["repository"]
                    require(
                        key == identifier([v, c, a, suite, n, b, h])
                        and p["binary"] == n
                        and p.get("arch", a) == a
                        and p.get("release", c) == c
                        and p.get("distro", v) == v
                        and p["version"] == b
                        and p["sha256"] == h
                        and p["authenticated"] is True
                        and p["architecture"] in (a, "all")
                        and p["component"] == "main"
                        and p["origin"] == repos[suite]["origin"],
                        "invalid provenance",
                    )
                    status = assess_support(
                        POLICY, v, c, a, suite, "main", p["source"], n, today.isoformat()
                    )
                    sources.append(status)
                changes[n] = dict(before=stock.get(n), after=b, sha256=h, sources=sources)
                selected.append((n, b, h))
            tid = identifier([v, c, a, stock, sorted(selected)])
            require(
                controls
                or plan["id"] == tid
                and plan["runtime_id"] == identifier(stock)
                and set(changes).intersection(definition["binaries"]),
                "transaction drift",
            )
            eligible = not controls and all(s["eligible"] for x in changes.values() for s in x["sources"])
            sid = identifier([tid, baseline])
            scenario = dict(
                schema=1,
                id=sid,
                transaction=tid,
                distro=v + version.replace(".", ""),
                release=c,
                arch=a,
                baseline=baseline,
                stock=stock,
                changes=changes,
                eligible=eligible,
                family=family,
                repositories=repos,
                policy=identifier(POLICY),
                runtime=["libcrypto", "libssl"],
                tests=[
                    "simulate",
                    "authenticate",
                    "install",
                    "ownership",
                    "ssh",
                    "tls",
                    "continuity",
                    "reboot",
                    "restore",
                ],
                resources={"cpus": 2, "memory_mib": 3072},
                production_authorized=False,
            )
            validator.validate(scenario)
            require(seen.setdefault(sid, scenario) == scenario, "ambiguous scenario")
    return list(sorted(seen.values(), key=lambda s: s["id"]))


def options():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=Path("discovery.json"))
    parser.add_argument("--baseline", choices=BASELINES, default="services")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--distro")
    parser.add_argument("--arch", choices=POLICY["architectures"])
    parser.add_argument("--scenario-id")
    return parser


def select(args):
    return [
        s
        for s in generate(load(args.report), args.baseline)
        if all(
            not val or val == s[k]
            for k, val in [("id", args.scenario_id), ("distro", args.distro), ("arch", args.arch)]
        )
    ]


if __name__ == "__main__":
    print(json.dumps(select(options().parse_args()), indent=2, sort_keys=True))
