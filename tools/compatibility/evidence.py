"""Validate untrusted lab records. No production evidence is emitted."""

import datetime as dt
import hashlib
import jsonschema
from generate_scenarios import ROOT, DATA, POLICY, identifier, load, require, assess_support
from observations import outcomes, runtime_ok, enforcement, classify

DAY = 86400


def code_hash():
    roots = [ROOT / "tools/compatibility", ROOT / "tools/discovery", DATA / "schemas"]
    return identifier(
        {
            str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
            for root in roots
            for p in root.iterdir()
            if p.suffix in (".py", ".sh", ".json")
        }
    )


def validate(record, now, *, expected_code_hash=None):
    jsonschema.validate(record, load(DATA / "schemas/observation.json"))
    s = record["scenario"]
    jsonschema.validate(s, load(DATA / "schemas/scenario.json"))
    require(
        record["timestamp"] <= now < record["expires"] <= record["timestamp"] + 30 * DAY,
        "expired or future observation",
    )
    require(
        s["policy"] == identifier(POLICY) and record["code_hash"] == (expected_code_hash or code_hash()), "changed policy or code"
    )
    vendor = "debian" if s["distro"].startswith("debian") else "ubuntu"
    code, arch = s["release"], s["arch"]
    config = POLICY["vendors"][vendor]
    release = config["releases"][code]
    require(s["distro"] == vendor + release["version"].replace(".", ""), "wrong distribution")
    require(set(s["repositories"]) == {code + x for x in POLICY["suites"]}, "missing suite")
    for suite, repo in s["repositories"].items():
        suffix = suite[len(code) :]
        require(
            repo["suite"] == suite
            and repo["component"] == "main"
            and repo["signed_suite"] == release.get("alias", code) + suffix
            and repo["origin"] == config["backports_origin" if suffix == "-backports" else "origin"]
            and repo["url"]
            == config.get("ports", {}).get(
                arch, config["security" if suffix == "-security" else "archive"]
            ),
            "repository mismatch",
        )
    changes = s["changes"]
    control = s["baseline"] in ("cloud", "updated")
    require(control == (not changes) == (s["family"] == "configuration"), "invalid control")
    tid = identifier(
        [vendor, code, arch, s["stock"], sorted((n, x["after"], x["sha256"]) for n, x in changes.items())]
    )
    require(
        tid == s["transaction"] and s["id"] == identifier([tid, s["baseline"]]),
        "transaction digest mismatch",
    )
    status = record["status"]
    if status not in ("measured", "control"):
        require(record["category"] in ("negative", "infrastructure"), "wrong category")
        return record
    require(
        control == (status == "control")
        and record["category"] == ("configuration" if control else "transaction"),
        "wrong category",
    )
    require(record["host"] == record["guest"] == arch and record["image"], "architecture or image mismatch")
    if control:
        require(
            not s["eligible"] and not record.get("installed") and not record.get("attempted"),
            "control installed transaction",
        )
    else:
        require(s["eligible"], "blocked candidate")
        expected = dict(record["before"])
        day = dt.datetime.fromtimestamp(now, dt.timezone.utc).date().isoformat()
        for n, x in changes.items():
            require(
                x["before"] and expected.get(n) == s["stock"].get(n) == x["before"] != x["after"],
                "starting version mismatch",
            )
            for source in x["sources"]:
                support = assess_support(
                    POLICY, vendor, code, arch, source["suite"], "main", s["family"], n, day
                )
                require(support["eligible"] and source == support, "unsupported package")
            expected[n] = x["after"]
        require(record["after"] == expected, "transaction mismatch")
    for key in ("AD" if control else "ABCD"):
        require(runtime_ok(record[key]), "library ownership")
    if "restricted" in record:
        expected_control = {}
        for p in ("ssh", "tls"):
            a, d = record["restricted"][p], record["D"][p]
            expected_control[p] = classify(a, a, d, d)
        require(expected_control == record.get("restricted_configuration"), "invalid restricted result")
    else:
        require("restricted_configuration" not in record, "missing restricted probe")
    if "strict" in record:
        allowed = [p for p in ("ssh", "tls") if enforcement(record["B"][p], record["strict"][p])]
        require(allowed == record.get("enforcement_improvement"), "unverified enforcement")
    else:
        require("enforcement_improvement" not in record, "missing strict probe")
    result = outcomes(record)
    require(
        result == record["outcomes"]
        and not set(result.values()) & {"inconclusive", "service_regression", "capability_regression"},
        "conflicting outcomes",
    )
    if record["environment"] in ("tcg", "kvm"):
        from virtual import persistent

        require(
            all(record[k] is True for k in ("continuity", "persistent", "idempotent", "snapshot_restored"))
            and persistent(record, record["reboot"]),
            "incomplete VM observation",
        )
    else:
        require(record["environment"] == "native_container" and s["baseline"] != "cloud", "missing runtime")
    return record


def cache_inputs(s):
    # Ignore retrieval timestamps, retain every index digest including dependencies.
    return dict(s, repositories={k: v["sha256"] for k, v in s["repositories"].items()})


def recent(directory, s, now, image):
    try:
        if directory.is_symlink():
            return False
        old = validate(load(directory / (s["id"] + ".json")), now)
        return (
            old["status"] == "measured"
            and old["expires"] > now + 7 * DAY
            and old["environment"] == "native_container"
            and old["image"] == image
            and cache_inputs(old["scenario"]) == cache_inputs(s)
        )
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        RecursionError,
        jsonschema.ValidationError,
    ):
        return False
