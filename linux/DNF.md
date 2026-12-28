# DNF dependency planning on RPM systems

This experimental extension to [PQC-Readiness](https://github.com/stylersnico/PQC-Readiness)
provides read-only installed-package inventory and cached upgrade candidates.
The planner is embedded in `pqc-check.sh` for standalone deployment.

## Tested distributions

| Distribution | Interface | Validation |
| --- | --- | --- |
| Fedora 45 | DNF5 | Official Fedora container, x86_64 |
| AlmaLinux 9 | DNF4 | Official AlmaLinux container, x86_64 |
| AlmaLinux 10 | DNF4 | Official AlmaLinux container, x86_64 |

These tests cover native RPM output, cached DNF queries, version comparison,
JSON, missing metadata and execution refusal. They do not establish service
interoperability or successful PQC migration. The GitHub Actions container
matrix repeats these checks. Image tags follow distribution maintenance updates.

RHEL, Rocky Linux and CentOS Stream are recognized for experimental planning,
but have not been tested. Compatibility is not established. Subscription-managed
RHEL repositories may be invisible with plugins disabled. Other architectures,
custom repository plugins and DNF implementations outside major versions 4 and 5
are not tested. APT selection on Debian and Ubuntu remains separate.

## Dependencies and usage

Use the distribution's Python 3, RPM CLI and `python3-rpm` bindings. DNF4 needs
its `repoquery` command (some distributions package it in `dnf-plugins-core`);
DNF5 provides its own `repoquery`. No pip dependencies are needed. Package
manager major versions are detected from the RPM owning the resolved executable,
including `dnf` aliases. Unowned wrappers cannot establish the interface version.

```sh
./linux/pqc-check.sh
./linux/pqc-check.sh --upgrade --dry-run
./linux/pqc-check.sh --upgrade --json plan.json
```

The first command remains the ordinary audit. Upgrade planning selects DNF on
recognized RPM distributions and reads existing local metadata with `--cacheonly`.
It never refreshes metadata, downloads RPMs, invokes a package transaction or
changes repositories, package manager configuration, services or crypto policy.
DNF logs and transient state go to a temporary directory; repository cache
building and plugins are disabled. Requested JSON reports are written separately.
Missing or inaccessible metadata is reported; refresh it separately through
normal administration if desired. Non-root access to system caches, sshd and
process mappings may be incomplete.

`--upgrade --apply` returns usage/runtime error 3 before inventory or configuration
work: automatic DNF transactions are unsupported. A separate configuration-only
`--apply` remains available through the existing audit flow. `--exit-zero` masks
findings 1 and 2, never error 3.

## Report fields and limits

The existing JSON envelope includes `backend` (`dnf4` or `dnf5`), checks, summary
and exit code. `plan.packages` records installed name, epoch, version, release,
architecture and RPM vendor. Installed repository provenance is unknown; vendor
is not repository authentication. Missing optional packages have explicit entries.
Installed rows use `name:architecture` keys to preserve multilib inventory.

Candidates include repository IDs and use native librpm epoch/version/release
comparison. DNF4 and DNF5 use different plugin flags and repository query tags.
Only matching installed names and architectures are compared. Replacements,
architecture changes, modular filtering and obsoletes need administrator review.
`plan.runtime_libraries` records observed SSL/crypto library paths and RPM owners
where readable, including the OpenSSL command's linked libraries.

`candidate_capability` stays `unverified`. Measured installed capability comes
from the existing SSH and OpenSSL probes, never version thresholds: distribution
backports can provide capabilities independently of upstream version numbers.
Updates to already capable components are `ordinary`; candidates for measured
gaps are `pqc_unverified`. An inconclusive or inapplicable probe is `unknown`.
No candidate is authorized for installation.

`plan.constraints` records visible exclusions, include filters, metadata settings
and versionlock files. Repoquery does not enforce versionlocks. Plugin defaults,
custom lock paths and repository overrides may further restrict candidates.
`plan.metadata` reports readable cache ages. `possibly_stale` means older than
48 hours, a diagnostic hint rather than the configured expiry. Freshness and
complete enabled-repository coverage remain unknown, even after a successful
query: cache-only queries can accept expired metadata. Custom cache paths may
not appear in the age observations.

`plan.transaction` is empty and `transaction_simulation` is `unavailable`.
Candidate discovery does not prove installability or resolve dependency additions,
removals, conflicts, weak dependencies or module changes. These limits appear in
both human and JSON reports. Planning returns 1 for these uncertainties, or 2
when metadata queries or required comparisons are blocked. Error 3 covers runtime
failures and refused execution.

## Crypto policies

`plan.crypto_policy` records system policy files, FIPS indicators, effective SSH
client settings for localhost, readable sshd settings and relevant OpenSSL
configuration directives. OpenSSL capability probes use the active configuration.
The report warns when FIPS indicators or effective SSH lists may explain missing
ML-KEM. Policy effects remain unknown: distributions, providers, service overrides,
configuration includes and per-host SSH settings differ. A container's FIPS kernel
indicator may reflect its host. No policy or FIPS setting is changed.
