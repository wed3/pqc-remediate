# Pacman dependency planning on Arch systems

This experimental extension to [PQC-Readiness](https://github.com/stylersnico/PQC-Readiness)
provides read-only installed-package inventory and local upgrade candidates for
Arch and pacman-based derivatives declaring `arch` in `ID_LIKE`. Detection also
requires pacman tools and a usable installed package database. The actual
`ID` and `VERSION_ID` remain in JSON; an executable alone does not select Arch.
The planner stays embedded in `pqc-check.sh` for standalone deployment.

## Requirements and usage

Use the distribution's Python 3, `pacman`, `pacman-conf` and `vercmp`. No Python
packages or additional services are required. The Arch development host and an
official Arch container exercise native queries. Other derivatives and
architectures have not been independently validated.

```sh
./linux/pqc-check.sh
./linux/pqc-check.sh --upgrade --dry-run
./linux/pqc-check.sh --upgrade --json plan.json
```

The first command remains the ordinary audit. Upgrade planning selects pacman
automatically and reads existing local databases. It never refreshes metadata,
downloads packages, resolves dependencies, invokes helpers or queries external
package services. No package databases, caches, keyrings, locks, mirror lists or
configuration files are changed. Existing locks are never removed. Requested
JSON output is written separately. Root is unnecessary; inaccessible process
mappings and sshd configuration limit runtime observations.

`--upgrade --apply` refuses with exit code 3 before inventory or configuration
work. Automatic pacman transactions are unsupported. Existing configuration-only
`--apply` remains separate. Never use it as a package upgrade mechanism.
`--exit-zero` masks findings 1 and 2, never refusal 3.

## Candidates and restrictions

Arch is a rolling-release distribution. Partial upgrades are unsupported. When
updates are available, use your normal full-system upgrade procedure and rerun
the audit afterward. The planner does not recommend isolated OpenSSL, OpenSSH
or other system package upgrades and never performs a full-system upgrade.
An available candidate alone does not mean an update is required for PQC.

`pacman-conf` resolves included configuration and reports repository order,
architectures, `IgnorePkg`, `IgnoreGroup` and repository `Usage`. Each relevant
installed package is queried with `pacman -Qi`; `pacman -Si repo/name` reads
candidates from each configured repository, including custom repositories.
The first repository containing the name wins regardless of version. Lower
priority versions never override it. Architecture and repository upgrade usage
restrictions are reported, alongside matching ignore patterns for package names
and installed or candidate groups. These observations do not authorize changes
or establish that a candidate is installable. See the
[pacman configuration manual](https://man.archlinux.org/man/pacman.conf.5).

`vercmp` uses native epoch, pkgver and pkgrel ordering. Reports retain equal and
older repository versions as well as newer ones. `pacman -Qm` identifies packages
absent from visible sync databases; their origin stays unknown, including when
metadata is missing. Foreign does not mean AUR. No helpers or PKGBUILDs execute.
Installed repository provenance is unknown even when a matching candidate exists.

Missing configured databases produce a blocker. Database modification ages over
48 hours produce a diagnostic hint, not a freshness guarantee or expiration
policy. Even newer databases may be stale. No refresh is attempted. A candidate
may be absent, incompatible or uninstallable. Replacements, conflicts, dependency
additions and removals are not resolved; `plan.transaction` remains empty and
`transaction_simulation` is `unavailable`. Planning returns 1 for these limits,
2 for missing metadata and 3 for runtime errors or refused execution.

## Inventory and measured capability

`plan.packages` covers OpenSSH, OpenSSL (including `openssl-1.1` when installed),
nginx, apache, HAProxy, Caddy, GnuTLS, libssh, libssh2 and curl. Missing packages
have explicit entries. `pacman -Qo` also identifies observed SSL/crypto library
owners for relevant running processes and the OpenSSL command; owners extend
the inventory where needed. This is not a complete dependency graph.

OpenSSH packages its client and server together. Its measured client and server
capabilities are recorded separately, with unknown server capability when the
configuration or privileges prevent measurement. Existing SSH and OpenSSL probes
measure installed ML-KEM capability; package versions never establish it.
Candidate capability remains `unverified`. Updates to measured capable components
are `ordinary`; candidates for measured gaps are `pqc_unverified`; inconclusive
cases are `unknown`. Other package capabilities stay unknown unless measured.

Installed packages do not establish running service behavior. Runtime mappings
may be inaccessible or stale after updates. No successful endpoint negotiation
or migration is claimed by candidate discovery. JSON includes `backend`,
`distribution`, `read_only`, metadata limits, restrictions and runtime owners.
