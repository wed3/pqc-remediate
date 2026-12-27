# Discovering compatibility candidates

Use a Linux maintainer machine with Python 3.11+, APT, dpkg, curl, CA
certificates, sqv or gpgv, and trusted Debian and Ubuntu archive keyrings.
Use a normal user account. The offline test suite also requires jsonschema.
No token, control service, running VM or target-architecture emulator is needed.

```sh
python3 tools/discovery/discover.py --all
python3 tools/discovery/discover.py --distro debian --release bookworm --arch amd64
python3 tools/discovery/discover.py --distro ubuntu --release noble --arch arm64
python3 tools/discovery/discover.py --all --output discovery-results.json
python3 tools/discovery/discover.py --all --offline
python3 tools/discovery/discover.py --all --offline --fixture --output synthetic.json
python3 tools/discovery/discover.py --all --cache ./indexes --keyrings ./keys --previous discovery-results.json --output next.json
```

By default the tool uses `~/.cache/pqc-discovery` and the vendor keyrings in
`/usr/share/keyrings`. An alternate trusted keyring directory must contain
`debian-archive-keyring.gpg` and/or `ubuntu-archive-keyring.gpg`. Get these
through a trusted distribution channel. Do not use keys advertised by the
metadata under review. Keep the private cache and output separate from system
APT directories. Allow about 1 GiB of temporary and cache space for the matrix.

Exit 0 means the selected discovery completed, including expected policy
blocks. Exit 1 means incomplete authentication, metadata or resolver failure.
Inspect each target's errors. Exit 2 means an invalid invocation, comparison
input or output destination. A missing offline cache fails without downloading.
Fixture mode runs the real native APT simulator on synthetic control files,
reports zero authenticated indexes and cannot authorize changes.

## What is measured

1. Discover the release, security, updates and official backports pockets
   for main on each architecture. Debian uses deb.debian.org. Ubuntu uses
   archive.ubuntu.com and security.ubuntu.com for amd64 and ports.ubuntu.com
   for arm64. Discovery never enables these sources on a production host.
2. Verify the signed InRelease using the selected archive keyring. Check
   origin, suite alias, codename, component, architecture, date and Valid-Until
   when present. Check SHA-256 and size on compressed and expanded Packages
   indexes. Dynamic pockets and cached copies are limited to seven days.
   Frozen release indexes use the signed release identity, a ten-year maximum
   age and the same seven-day cache limit. There is no unsigned fallback.
   Each target uses four bounded downloads of each type (4 MiB InRelease,
   32 MiB compressed index and 192 MiB expanded index per suite).
   Package hashes come from signed indexes. No package payload is downloaded.
3. Model one minimal installation of the required OpenSSH trio and OpenSSL from
   the base release. APT selects dependencies. The simulator seeds a private
   dpkg status file and uses separate lists, sources and configuration. It
   runs only `apt-get -s`, with removals and recommends excluded. It then
   probes one coordinated update per family and an explicit newer backport
   where available. The stock closure, added dependencies, changed versions,
   hashes and relationships describe that model only. A real host may differ.
4. Check security maintenance independently for every destination, including
   dependencies. Prioritize supported scenarios and smaller closures. A
   security blocker takes precedence over any cryptographic benefit. Continue
   normal distribution security updates outside the PQC planner.
5. Compare archived evidence against exact starting versions, runtime and all
   candidate identities. The report lists untested candidates even if they
   could be ordinary maintenance updates. A configuration-only opportunity
   requires measured support. Version metadata cannot establish availability,
   negotiated algorithms, preference, enforcement or authentication signatures.
6. Isolated testing must establish those properties and validate the entire
   transaction before separate human review. Discovery performs neither
   guest testing nor authorization. See the [data model](../compatibility/README.md).

The [daily job](../.github/workflows/compatibility-discovery.yml) is scheduled
at 04:37 UTC on the default branch. Manual selection uses release and architecture.
Feature-branch pushes touching discovery trigger validation. Matrix jobs are
independent. Each publishes one report, retains it for 14 days and caches only
the preceding report for comparison. A missing previous report lists all
inventory IDs as new. A comparison affects only change reporting. Repeated
offline reads of the same cache on the same UTC day are deterministic.
No scheduled VM matrix or evidence promotion is involved.

## Coverage observed 27 December 2026

Counts below are **per architecture**, identical on amd64 and arm64 in this
run. Each row represents two independently resolved targets. Package counts
are suite-specific version records for the selected families and dependencies.
The same binary can appear in multiple pockets.

| Release | Architectures | SSH / TLS | Records | Simulations | Maintenance | Evidence and recommended action |
| --- | --- | --- | ---: | ---: | --- | --- |
| Debian 12 Bookworm | amd64, arm64 | unknown / unknown | 141 | 2 | LTS limited, backports ended | Neither eligible. Keep managed stock updates. |
| Debian 13 Trixie | amd64, arm64 | unknown / unknown | 96 | 2 | Main supported, backport unconfirmed | Test OpenSSL. Block SSH backport. |
| Ubuntu 22.04 Jammy | amd64, arm64 | unknown / unknown | 144 | 2 | Main supported | Test both families before standard support ends. |
| Ubuntu 24.04 Noble | amd64, arm64 | unknown / unknown | 121 | 2 | Main supported | Check whether either update adds a missing capability. |
| Ubuntu 26.04 Resolute | amd64, arm64 | unknown / unknown | 134 | 2 | Main supported | Measure configuration-only behavior first. |

40 authenticated suite/architecture indexes, 1,272 inventory rows and 20
distinct simulated transactions. Six fail maintenance checks. The remaining
14 are unverified test candidates. Zero current transaction confirmations,
expired historical records, measured configuration-only opportunities or
production authorizations were found in this metadata run. The one archived
amd64 transaction is separate. Its [security assessment](security/bookworm-backports.md)
takes precedence over historical ML-KEM negotiation.

Prioritize arm64 guest validation and fully updated stock baselines alongside
the minimal model. Test Ubuntu LTS security updates and Debian 13 main first.
Add Raspberry Pi OS or Linux Mint only after reviewing their own signing keys,
repository combinations and support rules. Do not substitute signed snapshots,
third-party PPAs or cross-release packages for current maintenance.
