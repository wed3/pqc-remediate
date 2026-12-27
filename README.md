# pqc-remediate

Audit SSH and TLS key exchange on Linux, FreeBSD and Windows. Audits are read-only by default.

## Changes from upstream

[stylersnico/PQC-Readiness](https://github.com/stylersnico/PQC-Readiness) provides the live SSH and TLS probes, configuration checks, hardening scripts, backups and rollback. This fork adds an experimental APT backend to the Linux script.

- Identify the OpenSSL libraries loaded by running services.
- Simulate APT upgrades and match package hashes, dependencies and runtime versions against reviewed test results.
- Revalidate the transaction after confirmation and verify service health and key exchange separately.
- Run integration tests in containers and [QEMU guests](linux/tests/vm/README.md).

## Linux usage

Run a local audit, then generate a package plan from cached APT metadata.

```bash
./linux/pqc-check.sh
./linux/pqc-check.sh --upgrade --dry-run --json plan.json
```

Planning requires the distribution's Python 3, `python3-apt`, APT indexes and archive keyring. Inspect `plan.transaction` and `plan.blocked`. The planner leaves repository sources and pins unchanged.

Choose one operation. Keep console access available during SSH changes.

```bash
# Change supported OpenSSH and nginx settings only
sudo ./linux/pqc-check.sh --apply

# Review and confirm the eligible transaction and its configuration scope
sudo ./linux/pqc-check.sh --upgrade --apply --json result.json
```

`sudo ./linux/pqc-check.sh --rollback` restores configuration files only. Take a system snapshot before upgrading packages.

## Tested APT paths

| System (amd64) | Change | Negotiated key exchange after testing |
| --- | --- | --- |
| Debian 12 | OpenSSH backport | SSH ML-KEM hybrid, TLS X25519 |
| Debian 13 | Configuration only | SSH and TLS ML-KEM hybrids |
| Ubuntu 24.04 | Blocked on tested packages | SSH SNTRUP hybrid, TLS X25519 |
| Ubuntu 26.04 | Configuration only | SSH and TLS ML-KEM hybrids |

The bundled records cover one Debian 12 amd64 transaction for the OpenSSH client, server and SFTP server. They expire on 26 January 2027. Other package combinations need matching reviewed evidence.

Debian 12 moved from hybrid SNTRUP to hybrid ML-KEM for SSH only. TLS stayed classical, so the tool reports a partial migration and exits with code `2`. Key exchange results do not establish post-quantum authentication or certificate signatures.

See the [APT guide](linux/APT.md) for prerequisites, evidence review, exit codes and recovery.

## Other platforms

The upstream [FreeBSD](freebsd/pqc-check.sh), [Windows](windows/pqc-check.ps1), [firewall audit](config-audit/) and [Ansible](ansible/) tools remain available. APT remediation is Linux-only.

## License

[GPL-3.0](LICENSE).
