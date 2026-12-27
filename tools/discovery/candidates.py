"""Bounded resolver scenarios. Only apt-get --simulate is exposed here."""
import hashlib
import itertools
from functools import lru_cache
import json
import re
import subprocess

from lifecycle import assess_support
from repositories import fields


def identifier(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@lru_cache(maxsize=256)
def newer(a, b):
    result = subprocess.run(["dpkg", "--compare-versions", a, "gt", b], timeout=5)
    if result.returncode not in (0, 1):
        raise ValueError("invalid Debian version")
    return result.returncode == 0


def inventory(indexes, ctx, names, policy):
    rows = {}
    for repo, path in indexes:
        with path.open("rb") as handle:
            paragraph = []
            # A final blank line is optional in Debian control files.
            for line in itertools.chain(handle, (b"\n",)):
                if line.strip():
                    paragraph.append(line)
                    continue
                if not paragraph:
                    continue
                raw = b"".join(paragraph)
                paragraph.clear()
                if not raw.startswith(b"Package: "):
                    raise ValueError("invalid package stanza")
                if raw.split(b"\n", 1)[0][9:].decode() not in names:
                    continue
                item = fields(raw.decode())
                name, version, arch = item["Package"], item["Version"], item["Architecture"]
                source = item.get("Source", name).split()[0]
                if (arch not in (ctx["arch"], "all") or not re.fullmatch("[a-z0-9.+-]+", source)
                        or not re.fullmatch("[0-9][a-zA-Z0-9.+:~-]*", version)
                        or not re.fullmatch("[0-9a-f]{64}", item["SHA256"]) or int(item["Size"]) <= 0):
                    raise ValueError("invalid package identity")
                key = (repo["suite"], name, version)
                rel = {k: item[k] for k in ("Depends", "Pre-Depends", "Breaks", "Replaces", "Conflicts", "Provides")
                       if k in item}
                support = assess_support(policy, ctx["distro"], ctx["release"], ctx["arch"], repo["suite"],
                                         repo["component"], source, name, ctx["day"])
                row = dict(**ctx, repository=repo["suite"], origin=repo["origin"], component=repo["component"],
                           authenticated=repo["authenticated"], issued=repo["issued"], discovered_at=repo["retrieved"],
                           source=source, binary=name, version=version,
                           architecture=arch, sha256=item["SHA256"], size=int(item["Size"]), relationships=rel,
                           maintenance=support, evidence="unverified")
                row["id"] = identifier([ctx["distro"], ctx["release"], ctx["arch"], *key, row["sha256"]])
                if rows.setdefault(key, row) != row:
                    raise ValueError("conflicting package identity")

    return list(rows.values())


class DependencyConflict(ValueError):
    """An unsatisfiable scenario, distinct from an unavailable resolver."""


class Resolver:
    def __init__(self, work, arch, keyring):
        self.work = work
        self.status = work/"status"
        self.status.touch()
        if not re.fullmatch(r"/[a-zA-Z0-9./_+-]+", keyring):
            raise ValueError("invalid keyring path")
        self.keyring = keyring
        self.config = work/"apt.conf"
        if not re.fullmatch(r"/[a-zA-Z0-9./_-]+", str(work)):
            raise ValueError("invalid resolver scratch directory")
        self.config.write_text(f'''Dir::Etc "{work}";
Dir::Etc::parts "-";
Dir::Etc::main "-";
Dir::Etc::sourcelist "sources.list";
Dir::Etc::sourceparts "-";
Dir::State "{work}";
Dir::State::status "{self.status}";
Dir::State::lists "{work}";
Dir::Cache "{work}";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Dir::Log "{work}";
APT::Architecture "{arch}";
APT::Architectures {{ "{arch}"; }};
''')

    def simulate(self, repos, targets):
        (self.work/"sources.list").write_text("".join(
            f'deb [signed-by={self.keyring}] {r["url"]} {r["suite"]} main\n' for r in repos))
        run = subprocess.run(["/usr/bin/apt-get", "-s", "--no-remove",
                              "--no-install-recommends", "install", *targets],
                             env={"APT_CONFIG": str(self.config), "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                             timeout=90, capture_output=True, text=True)
        if run.returncode:
            if any(marker in run.stdout + run.stderr for marker in
                   ("unmet dependencies", "held broken packages", "pkgProblemResolver", "Conflicting decisions")):
                raise DependencyConflict("unsatisfiable dependencies")
            raise ValueError("APT simulation failed")
        result = {}
        for line in run.stdout.splitlines():
            if line.startswith("Remv "):
                raise DependencyConflict("resolver proposed removal")
            if line.startswith("Inst "):
                match = re.match(r"Inst ([a-z0-9.+-]+)(?::\w+)? (?:\[[^]]+\] )?\(([^ ]+)", line)
                if not match or match[1] in result:
                    raise ValueError("ambiguous APT result")
                result[match[1]] = match[2]
        return result

    def seed(self, index, versions):
        # Only the solver-selected stock closure is represented as installed.
        with index.open("rb") as stream, self.status.open("wb") as output:
            pending = dict(versions)
            stanza = []
            for line in itertools.chain(stream, (b"\n",)):
                if line.strip():
                    stanza.append(line)
                    continue
                if stanza and stanza[0][9:].strip().decode() in pending:
                    raw = b"".join(stanza)
                    item = fields(raw.decode())
                    if pending[item["Package"]] == item["Version"]:
                        output.write(raw+b"Status: install ok installed\n\n")
                        del pending[item["Package"]]
                stanza.clear()
            if pending:
                raise ValueError("incomplete stock closure")


def scenarios(indexes, ctx, policy, work, keyring):
    repos = [r for r, _ in indexes]
    resolver = Resolver(work, ctx["arch"], keyring)
    targets = [n for f in policy["families"].values() for n in f["requires"]]
    stock = resolver.simulate(repos[:1], targets)
    if not set(targets).issubset(stock):
        raise ValueError("incomplete release inventory")
    resolver.seed(indexes[0][1], stock)
    names = set(stock).union(*(f["binaries"] for f in policy["families"].values()))
    plans, conflicts = [], []
    for family, definition in policy["families"].items():
        requested = sorted(set(definition["binaries"]) & stock.keys())
        for backports in (False, True):
            selection = repos[:-1] if not backports else repos
            if backports:
                # Use a single coordinated family from this pocket when available.
                available = inventory(indexes[-1:], ctx, set(requested), policy)
                if not any(newer(p["version"], stock[p["binary"]]) for p in available):
                    continue
                versions = {}
                for p in available:
                    n, v = p["binary"], p["version"]
                    if newer(v, versions.get(n, stock[n])):
                        versions[n] = v
                args = [n+"="+versions[n] for n in sorted(versions)]
            else:
                args = requested
            try:
                changes = resolver.simulate(selection, args)
            except DependencyConflict:
                conflicts.append(dict(family=family, action="blocked_dependency_conflict", backports=backports))
                continue
            if changes:
                names.update(changes)
                plans.append((family, changes, selection))
    rows = inventory(indexes, ctx, names, policy)
    unique = {}
    for family, changes, selected in plans:
        transaction = []
        for name, version in sorted(changes.items()):
            matches = [p for p in rows if p["binary"] == name and p["version"] == version
                       and p["repository"] in {r["suite"] for r in selected}]
            if not matches or len({p["sha256"] for p in matches}) != 1:
                raise ValueError("unresolved or ambiguous package digest")
            if name in stock and not newer(version, stock[name]):
                raise ValueError("non-upgrade transaction")
            transaction.append(dict(binary=name, before=stock.get(name), after=version,
                                    package_ids=sorted(p["id"] for p in matches), sha256=matches[0]["sha256"],
                                    maintained=all(p["maintenance"]["eligible"] for p in matches)))
        key = identifier([ctx["distro"], ctx["release"], ctx["arch"], stock,
                          [(c["binary"], c["after"], c["sha256"]) for c in transaction]])
        maintained = all(c["maintained"] for c in transaction)
        unique[key] = dict(id=key, family=family, changes=transaction, maintenance_verified=maintained,
                           runtime_id=identifier(stock), testing_only=True,
                           production_block="blocked_missing_evidence" if maintained else "blocked_security_lifecycle",
                           action="package_upgrade_candidate" if maintained else "blocked_security_lifecycle",
                           evidence="unverified", expected="unknown", probe=policy["families"][family]["probe"],
                           tests=["availability", "configuration", "negotiation", "enforcement", "reboot", "rollback"],
                           production_authorized=False)
    def priority(plan):
        return (not plan["maintenance_verified"], len(plan["changes"]), plan["family"], plan["id"])
    return rows, stock, sorted(unique.values(), key=priority), conflicts
