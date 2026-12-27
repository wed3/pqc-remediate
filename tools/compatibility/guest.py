"""Only copied to disposable lab environments. Never invoked by the product."""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
from measure import initialize, output, probe, run
from lifecycle import assess_support


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def state():
    rows = output("dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Status}\\n")
    return {n: v for n, v, s in (line.split("\t") for line in rows.splitlines()) if s == "installed"}


def simulate(text, expected):
    rows = re.findall(r"^Inst ([a-z0-9.+-]+)(?::\w+)? (?:\[[^]]+\] )?\(([^ ]+)", text, re.M)
    check(
        not re.search("^(Remv|Purg) ", text, re.M)
        and len(rows) == len(expected) == len(re.findall("^Inst ", text, re.M))
        and dict(rows) == expected,
        "unexpected dependency changes " + str(rows),
    )


def verified(cache, s, policy, arch):
    day = dt.datetime.now(dt.timezone.utc).date().isoformat()
    vendor = "debian" if s["distro"].startswith("debian") else "ubuntu"
    expected = {}
    for n, x in s["changes"].items():
        check(n in policy["families"][s["family"]]["binaries"], "unexpected package")
        pkg = cache[n]
        v = pkg.candidate
        check(
            v
            and v.version == x["after"]
            and pkg.installed
            and pkg.installed.version == x["before"]
            and pkg.is_upgradable,
            "candidate drift",
        )
        check(
            v.architecture in (arch, "all") and v.record["SHA256"] == x["sha256"],
            "package hash or architecture mismatch",
        )
        origins = [o for o in v.origins if o.site]
        check(
            origins
            and all(
                o.trusted and o.origin == policy["vendors"][vendor]["origin"] and o.component == "main"
                for o in origins
            ),
            "failed authentication",
        )
        for origin in origins:
            suites = [
                r["suite"]
                for r in x["sources"]
                if s["repositories"][r["suite"]]["signed_suite"] == origin.archive
            ]
            check(
                suites
                and all(
                    assess_support(policy, vendor, s["release"], arch, suite, "main", v.source_name, n, day)[
                        "eligible"
                    ]
                    for suite in suites
                ),
                "unsupported lifecycle or suite",
            )
        expected[n] = v.version
    return expected


def services():
    from measure import mapped

    result = {}
    for unit in ("ssh", "nginx"):
        run("systemctl", "is-active", unit)
        pid = output("systemctl", "show", "-p", "MainPID", "--value", unit)
        result[unit] = mapped(pid)
    return result


def lab(s, r):
    import apt

    vm = not Path("/.dockerenv").exists()
    check(Path.cwd() == Path("/lab"), "outside lab")
    if vm:
        check(
            re.fullmatch("guest-[0-9a-f]{32}", sys.argv[1])
            and Path("/sys/class/dmi/id/product_serial").read_text().strip() == sys.argv[1],
            "guest identity",
        )
        r["running_before"] = services()
    arch = output("dpkg", "--print-architecture")
    check(s["arch"] == arch and s["eligible"], "invalid target")
    r.update(guest=arch, before=state(), stage="baseline")
    initialize()
    r["A"] = probe()
    if s["baseline"] == "services":
        r["restricted"] = probe(legacy=True)
    r["D"] = probe(True)
    if s["baseline"] in ("updated", "cloud"):
        r.update(status="control", reason=s["baseline"] + " configuration control", C=r["D"], B=r["A"])
        return
    policy = json.loads(Path("distributions.json").read_text())
    r["stage"] = "availability"
    for name, x in s["changes"].items():
        check(r["before"].get(name) == x["before"], "release revision unavailable")
    r["stage"] = "authentication"
    cache = apt.Cache()
    expected = verified(cache, s, policy, arch)
    r["stage"] = "simulation"
    cmd = [
        "apt-get",
        "--no-install-recommends",
        "--no-remove",
        "-y",
        "install",
        *[n + "=" + v for n, v in expected.items()],
    ]
    simulate(output(*cmd, "-s"), expected)
    r["stage"] = "authentication"
    run("apt-get", "clean")
    run(*cmd, "--download-only", timeout=300)
    files = list(Path("/var/cache/apt/archives").glob("*.deb"))
    check(
        len(files) == len(expected)
        and {hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        == {x["sha256"] for x in s["changes"].values()},
        "download digest mismatch",
    )
    verified(cache, s, policy, arch)
    simulate(output(*cmd, "-s"), expected)
    r.update(stage="install", attempted=True)
    run(*cmd, "--no-download", timeout=300)
    r["after"] = state()
    check(r["after"] == dict(r["before"], **expected), "installed state drift")
    run("apt-get", "check")
    check(not output("dpkg", "--audit"), "dpkg health")
    r.update(installed=True, stage="services")
    if vm:
        r["running_after"] = services()
        run("systemctl", "restart", "ssh", "nginx")
        r["restarted"] = services()
        check("deleted" not in str(r["restarted"]), "stale service library")
    r["B"] = probe()
    r["C"] = probe(True)
    r["strict"] = probe(True, True)
    r["repeat"] = probe(True)
    r.update(status="measured", stage="complete")


if __name__ == "__main__":
    os.environ.update(DEBIAN_FRONTEND="noninteractive", LC_ALL="C")
    result = {"status": "infrastructure_failure", "stage": "startup"}
    try:
        lab(json.load(sys.stdin), result)
    except Exception as error:
        result.update(
            status={
                "authentication": "blocked_authentication",
                "availability": "unavailable_packages",
                "simulation": "incompatible_transaction",
                "install": "incompatible_transaction",
                "services": "service_regression",
            }.get(result["stage"], "infrastructure_failure"),
            reason=str(error)[:250],
        )
        if isinstance(error, sp.CalledProcessError):
            result["detail"] = error.stderr[-300:]
    print(json.dumps(result, sort_keys=True))
