"""Validate lab observations and scheduling hints. Never emit CLI evidence."""

import jsonschema
from generate_scenarios import DATA, POLICY, identifier, load, require

DAY = 86400


def validate(record, now):
    jsonschema.validate(record, load(DATA / "schemas/observation.json"))
    s = record["scenario"]
    jsonschema.validate(s, load(DATA / "schemas/scenario.json"))
    require(
        record["timestamp"] <= now < record["expires"] <= record["timestamp"] + 30 * DAY,
        "expired or future observation",
    )
    require(s["policy"] == identifier(POLICY), "changed policy")
    if record["status"] == "measured":
        require(
            s["eligible"] and record["host"] == record["guest"] == s["arch"],
            "architecture or maintenance mismatch",
        )
        expected = dict(record["before"])
        for n, x in s["changes"].items():
            require(expected.get(n) == x["before"], "starting version mismatch")
            expected[n] = x["after"]
        require(record["after"] == expected, "transaction mismatch")
        if record["environment"] in ("tcg", "kvm"):
            require(
                record["continuity"]
                and record["reboot"]
                and record["idempotent"]
                and record["snapshot_restored"],
                "incomplete VM observation",
            )
        else:
            require(record["environment"] == "native_container", "missing runtime")
    return record


def recent(directory, s, now):
    """Cache hits can defer a run, never confer successful status."""
    path = directory / (s["id"] + ".json")
    if not path.exists():
        return False
    try:
        old = validate(load(path), now)
        return (
            old["scenario"]["id"] == s["id"]
            and old["status"] == "measured"
            and old["expires"] > now + 7 * DAY
            and old["environment"] == "native_container"
        )
    except (OSError, KeyError, TypeError, ValueError, jsonschema.ValidationError):
        return False
