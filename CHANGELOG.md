# Changelog

## Unreleased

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
