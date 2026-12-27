# Compatibility data

[Run discovery](../docs/compatibility-discovery.md) on a maintainer machine.
The standalone Linux script never reads a discovery report. Neither an
inventory entry nor a successful test is a production authorization.

## Data model

JSON is the review and interchange format. The [report schema](report.schema.json)
versions exports. IDs are SHA-256 over sorted, compact JSON identities,
independent of the acquisition timestamp. They identify records and do not
authenticate a report.

| Data | Location and references |
| --- | --- |
| Inventory | Each target has repositories keyed by suite. Package IDs include vendor, release, target architecture, suite, binary name, version and SHA-256. |
| Capability | Observations distinguish availability, preference, enforcement, negotiated exchanges and signature types. Unknown fields stay unknown. |
| Transaction | A candidate ID binds vendor, codename, architecture, stock versions and sorted exact changes including destination hashes. Each change references matching package IDs. |
| Runtime | One stock closure per target. The runtime ID refers to the digest of this exact binary-to-version map. All proposals reference it. |
| Maintenance | [Policy](distributions.json) and [implementation](../tools/discovery/lifecycle.py) are mirrored in the standalone script. Tests enforce parity. Each inventory row records the assessment layers. |
| Evidence and provenance | [Historical observations](history/bookworm.json) preserve the original bytes. Reports project their shared transaction, runtime, run, commit, observation, scope and expiry once. |
| Authorization | Always empty in discovery. Only separately reviewed production evidence, live maintenance checks, authentication, resolution and confirmation can authorize changes. |

The archived records use the earlier [evidence schema](../linux/evidence.schema.json).
Their repeated fields preserve the reviewed digest. For new observations,
reference one transaction and runtime per result, with separate provenance per
run. Retain negative and conflicting observations. Never deduplicate by
upstream version. A package link into history does not attest to compatibility
with the current runtime.

At the current scale JSON is small enough to diff and regenerate deterministically.
SQLite would help with cross-run joins, indexing large inventories and concurrent
queries, but would add migrations and opaque review diffs. If needed, build
a disposable SQLite index from these IDs and export sorted JSON. Do not
distribute an executable database or its contents as trusted input.

## Maintaining policy

Review by 27 March 2027 UTC. The production policy closes package transitions
outside the reviewed window. Update the policy and the embedded SUPPORT
literal together. Review exact source families, binaries, optional package
exceptions, component, release aliases, architecture, dates, keys and origins.
An optional release `exceptions` map overrides package status by binary name.
Require a separate review for new archive layouts, signing roots, support
entitlements or inherited derivative channels. Never assume parent support.
For a new release of an existing vendor, add its definition, update the manual
selection list, tests and support dates, then run signed online and offline
discovery. Any production change needs a separate code review.

Dates use [Debian releases](https://www.debian.org/releases/),
[Debian LTS](https://wiki.debian.org/LTS), [Debian backports](https://backports.debian.org/Instructions/)
and [Ubuntu's lifecycle](https://ubuntu.com/about/release-cycle), reviewed
27 December 2026. Ubuntu publishes month-level cutoffs. Policy conservatively
ends standard support at the preceding month's end. No [Ubuntu Pro](https://ubuntu.com/security/esm)
entitlement is presumed. Bookworm has limited LTS coverage and no LTS
backports coverage. Unknown package coverage, including additional dependencies,
blocks the entire proposed transition. Policy expiry is independent of an
observation's expiry and of a repository signature.
