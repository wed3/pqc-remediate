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
                    assess_support(
                        policy, vendor, s["release"], arch, suite, "main", v.source_name, n, day
                    )["eligible"]
                    for suite in suites
                ),
                "unsupported lifecycle or suite",
            )
        expected[n] = v.version
    return expected


def services():
    from measure import mapped, owner

    run("sshd", "-t")
    run("nginx", "-t")

    result = {}
    for unit in ("ssh", "nginx"):
        run("systemctl", "is-active", unit)
        pid = output("systemctl", "show", "-p", "MainPID", "--value", unit)
        paths = mapped(pid)
        check(paths or unit == "ssh", "missing live TLS libraries")
        result[unit] = {path: owner(path.removesuffix(" (deleted)")) for path in paths}
        check(all(x in ("libssl3", "libssl3t64") for x in result[unit].values()), "unexpected live library")
    return result


def fingerprint():
    return {
        str(p): [p.stat().st_ino, p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()]
        for directory in ("/lab/applied", "/etc/ssh", "/etc/nginx", "/var/backups/pqc-check")
        for p in Path(directory).rglob("*")
        if p.is_file() and not p.is_symlink()
    }


def stable():
    return dict(
        packages=state(),
        files=fingerprint(),
        services=services(),
        units=output("systemctl", "show", "ssh", "nginx", "-p", "InvocationID"),
        dpkg=Path("/var/log/dpkg.log").stat().st_size,
    )


def repeat(r, cmd):
    # Reapply exact package targets and the isolated server profile in the trial overlay.
    first = probe(True, saved=True)
    before = stable()
    if cmd:
        simulate(output(*cmd, "-s"), {})
        run(*cmd, "--no-download")
    second = probe(True, saved=True)
    r["idempotent"] = before == stable() and first == second == r.get("C", r["D"])
    check(r["idempotent"], "repeat changed lab state")
    r["profile"] = fingerprint()
    r["boot"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()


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
    check(s["arch"] == arch and (s["eligible"] or s["baseline"] in ("updated", "cloud")), "invalid target")
    r.update(guest=arch, before=state(), stage="baseline")
    for line in Path("pins").read_text().splitlines():
        n, sep, v = line.partition("=")
        if n:
            check(n in r["before"] and (not sep or r["before"][n] == v), "baseline pin mismatch")
    check(
        all(n in r["before"] for n in ("nginx", "openssh-client", "openssh-server", "openssl")),
        "missing instruments",
    )
    if s["baseline"] == "updated":
        simulate(output("apt-get", "-s", "--with-new-pkgs", "upgrade"), {})
    if s["baseline"] == "minimal":
        check("nginx" not in Path("initial").read_text().splitlines(), "already provisioned")
    if s["baseline"] == "services":
        check("ca-certificates" in r["before"] and "curl" in r["before"], "missing service clients")
    initialize()
    r["A"] = probe()
    if s["baseline"] == "services":
        r["restricted"] = probe(legacy=True)
    r["D"] = probe(True)
    if s["baseline"] in ("updated", "cloud"):
        if vm:
            repeat(r, None)
        r.update(status="control", reason=s["baseline"] + " configuration control")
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
    if vm:
        repeat(r, cmd)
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
