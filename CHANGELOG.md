# Changelog

## Unreleased

### Experimental v0.5.0

* Added independent SSH signature inventory, including ML-DSA/Ed25519, accepted
  user signature algorithms and public host key metadata. Explicit probes retain
  selected host signatures separately from advertised algorithms and key exchange.
* Separated certificate public keys, issuer signatures, parameters, expiration
  and observed TLS handshake signature information. Removed classical-only
  signature assumptions; unknown algorithms remain unknown.
* Added read-only, application-specific remediation previews for OpenSSH client,
  OpenSSH server and nginx, with reasons, blockers and activation/rollback limits.
  Targeted apply is refused; administrator restrictions and existing hybrid
  preferences are preserved. Other applications retain read-only recommendations.
* Added authentication, preview, isolation and backup/rollback regression tests.
  See the [authentication guide](linux/AUTHENTICATION.md).

### Experimental v0.4.0

* Fixed SSH directive parsing for case and whitespace differences, with a
  read-only sshd configuration fallback when host-key validation is unavailable.
  Server configuration stays separate from executable capability and negotiation.
  Passive negotiations display as not tested; absent applications remain in JSON
  but are hidden from the default inventory table.

* Added standalone, passive application inventory for OpenSSH client/server,
  nginx, Apache, HAProxy, Caddy and curl, with conservative mail/database coverage.
* Separated installation, process instances, package ownership, build/runtime TLS
  observations, configuration restrictions, SSH algorithms and unknown negotiation.
* Added deterministic recommendations, focused regression fixtures and the
  [application guide](linux/APPLICATIONS.md). No automatic remediation is added.

### Experimental v0.3.0

* Added embedded, read-only Arch and pacman derivative dependency planning with
  relevant installed packages, local sync candidates and native version comparison.
* Reported repository priority, foreign packages with unknown origins, ignore
  restrictions, metadata ages, runtime library ownership and measured capability.
  Partial upgrades are unsupported; automatic pacman transactions are refused.
* Added focused fixtures and an official Arch container integration job that
  checks native output and unchanged package state. See [PACMAN.md](linux/PACMAN.md).

### Experimental v0.2.0

* Added embedded, read-only DNF4/DNF5 dependency planning with RPM inventory,
  cached candidate repositories and native RPM version comparison.
* Added runtime library ownership, crypto-policy and FIPS observations, visible
  exclusions and versionlocks, and explicit metadata and solver limitations.
  Candidate PQC capabilities remain unverified; automatic DNF transactions are
  refused before inventory or configuration work.
* Added focused regression fixtures and native container checks for Fedora 45
  and AlmaLinux 9/10. See the [DNF guide](linux/DNF.md) for compatibility limits.
  Existing APT and configuration-only paths remain available.

## Experimental v0.1.4 (prerelease preparation)

Phase 2D development is frozen for this experimental prerelease. The production
authorization bundle remains empty; no qualifying package upgrade is approved.

* Implemented retained signed archive collection for exact candidate transactions,
  dependencies and complete starting inventories, plus guarded disposable-guest
  execution through the existing production CLI authorization mechanism.
* Added independent transaction, recovery, runtime, endpoint and provenance
  verifiers, persistent guest session primitives and a reproduction launch
  interface. These components do not yet form a complete automated guest capture
  or independent reproduction workflow.
* Completed the synthetic verification pipeline through independent validation,
  reproduction checks, test-only record projection and an isolated production
  consumer with mocked package/service actors. Synthetic evidence yields no
  production proposals or authorization.
* Deferred complete guest-controller orchestration, additional independent endpoint
  provisioning, automated evidence promotion, further synthetic infrastructure,
  ARM64 VM acceptance and signed database distribution. Incomplete evidence stays
  blocked. See the [implementation limits](docs/evidence-v2.md#remaining-implementation-limits).

* Added [fresh development measurements](docs/evidence-v2-results.md), including
  raw guest controls, signed discovery, native experiments and independent
  generic endpoints. Complete production promotion remains unfinished.

* Added an explicitly authorized per-destination [SSH client preference file](docs/ssh-client-preference.md),
  with supported SNTRUP fallback, policy refusal, validation and removal.
  System and user SSH configuration and default CLI behavior stay intact.

* Added a strict, separate [v2 observation protocol](docs/evidence-v2.md), bounded
  content-addressed proof reading and independent retained package-origin checks.
  Missing guest, resolver, provenance and reproduction proof stays visible.
  Historical v1 observations retain their existing read-only review behavior.

* Added bounded offline [observation review](docs/compatibility-review.md),
  four-state reclassification, explicit provenance gaps and adversarial tests.
* Added read-only review automation, dry-run PR previews and exact-transaction
  disposable VM reproduction requests. No production evidence is generated.
* Added Ubuntu 22.04 guest controls and [cross-version SSH/TLS measurements](docs/compatibility-results.md),
  including independent TLS clients and optional Apache, HAProxy and Caddy labs.

* Added [isolated APT compatibility testing](docs/compatibility-testing.md)
  for package changes and SSH and TLS configuration controls.

* Suspended the Debian 12 OpenSSH backport and its scheduled renewal.
  [Security review and guidance for v0.1.0](docs/security/bookworm-backports.md).
* Require continued security maintenance independently of package signatures
  and compatibility observations, including resolver-added dependencies.
* Added isolated [repository discovery](docs/compatibility-discovery.md)
  for Debian and Ubuntu amd64 and arm64.

## Experimental v0.1.0

This version describes the experimental APT extension. The upstream script
version and licensing remain separate.

* Added two independently reviewed, expiring Bookworm amd64 SSH observations
  with exact package, runtime, starting version and scope checks.
* Separated classical, SNTRUP, ML-KEM and unknown exchange reports. Live SSH
  requires completion of key exchange. TLS preference and classical rejection
  are reported separately.
* SSH-only installation reports partial migration and retains exit 2 when TLS
  is unsupported. Existing confirmation, package authentication and rollback
  boundaries remain in place.
* Added scheduled proposal generation, bundle-only VM acceptance, jsonschema
  preflight and safer temporary files for Linux JSON reports.

See the [APT support matrix](linux/APT.md#apt-support-matrix)
for tested combinations, evidence expiration and limitations.
