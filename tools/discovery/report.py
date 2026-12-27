"""Read-only matching against historical observations. Never grant authorization."""


def evidence(records, transaction, runtime, start, now, scope):
    matches = [r for r in records if r["transaction"] == transaction and r["runtime"] == runtime
               and r["observation"]["before"] == start and r["scope"] == scope]
    if not matches:
        return "unverified"
    if len({r["supported"] for r in matches}) != 1:
        return "conflicting"
    if any(r["expires"] <= now for r in matches):
        return "expired"
    if not matches[0]["supported"]:
        return "unsupported"
    if {r["package"] for r in matches} != {"openssh-client:amd64", "openssh-server:amd64"}:
        return "unverified"
    if not all(r["algorithm"] == r["observation"]["ssh"] == "mlkem768x25519-sha256"
               and transaction.get(r["package"]) == dict(version=r["version"], sha256=r["sha256"])
               and r["observation"]["tested"] <= now for r in matches):
        return "unverified"
    return "confirmed"


def classify(plan, ctx, stock, records, now):
    arch = ":" + ctx["arch"]
    transaction = {p["binary"]+arch: dict(version=p["after"], sha256=p["sha256"]) for p in plan["changes"]}
    start = {p["binary"]+arch: p["before"] for p in plan["changes"]}
    runtime = {n+arch: v for n,v in stock.items() if n == "openssl" or n.startswith("libssl")}
    applicable = [r for r in records if (r["distro"], r["codename"]) == (ctx["distro"], ctx["release"])]
    plan["evidence"] = evidence(applicable, transaction, runtime, start, now, "ssh_only")
    if plan["evidence"] == "confirmed" and plan["maintenance_verified"]:
        plan["production_block"] = "no_production_authorization"


def action(plans, conflicts, observations):
    if plans:
        return plans[0]["action"]
    if conflicts:
        return "blocked_dependency_conflict"
    if observations["availability"] == "hybrid_mlkem":
        if observations["ssh"] == observations["tls"] == "hybrid_mlkem":
            return "already_capable"
        if observations["preference"] in ("classical_only", "hybrid_sntrup"):
            return "configuration_only"
    return "no_supported_path"
