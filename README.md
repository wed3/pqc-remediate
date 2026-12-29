# pqc-remediate

Check which key exchange algorithms your SSH and TLS services actually negotiate.

I forked [PQC-Readiness](https://github.com/stylersnico/PQC-Readiness) by [stylersnico](https://github.com/stylersnico) to handle hosts where a config change alone won't get you ML-KEM. The original project includes the SSH and TLS probes, config checks, hardening scripts, rollback etc. I added experimental APT support and [VM tests](linux/tests/vm/README.md).

> Most of this fork is "vibe-coded" so if you have a problem with that, read through the script and try it in a disposable VM before running `--apply` on a live host.

## Linux

Run a read only audit:

```sh
./linux/pqc-check.sh
```

Inventory application TLS/SSH stacks without network probes:

```sh
./linux/pqc-check.sh --applications --json applications.json
```

See [application inventory](linux/APPLICATIONS.md) for supported services,
permission requirements and conservative classification limits. See
[authentication and targeted previews](linux/AUTHENTICATION.md) for SSH/TLS
signature detection and `--remediate nginx|ssh-client|ssh-server --dry-run`.
Targeted apply is unavailable; previews never change service configuration.

If the installed packages already support ML-KEM, you can update the OpenSSH and nginx configs with:

```sh
sudo ./linux/pqc-check.sh --apply
```

Keep a console handy when changing SSH settings. `--rollback` restores config files only. Take a snapshot before upgrading packages.

## Debian and Ubuntu

Preview package changes using the local APT cache:

```sh
./linux/pqc-check.sh --upgrade --dry-run --json plan.json
```

Check `plan.transaction` for proposed changes and `plan.blocked` for anything preventing the upgrade. The script won't add repositories or change APT pins.

To review and confirm the upgrade:

```sh
sudo ./linux/pqc-check.sh --upgrade --apply --json result.json
```

The [Debian 12 backport](docs/security/bookworm-backports.md) is blocked because its update period ended. If you use v0.1.0, skip that upgrade.

After you confirm, the script checks the plan again before installing anything. Package versions, hashes, and runtime libraries must match a reviewed test record.

See the [APT guide](linux/APT.md) for dependencies, compatibility records and recovery.

## RPM systems

Experimental read-only DNF planning is available on Fedora and Enterprise Linux
systems. It uses local metadata, reports installed RPMs and unverified upgrade
candidates, and never executes DNF transactions.

```sh
./linux/pqc-check.sh --upgrade --dry-run --json plan.json
```

See the [DNF guide](linux/DNF.md) for tested distributions, dependencies,
crypto-policy observations and planning limitations. `--upgrade --apply` is
unsupported for DNF; configuration-only `--apply` remains available.

Experimental read-only pacman planning supports Arch and compatible derivatives.
It uses existing local sync databases and native version comparison, reports
repository priority and ignore restrictions, and refuses automatic installation.
Arch partial upgrades are unsupported: use your normal full-system upgrade
procedure and rerun the audit. See the [pacman guide](linux/PACMAN.md) for usage
and metadata limitations.

## VM results (amd64)

| System | Changes | SSH | TLS |
| --- | --- | --- | --- |
| Debian 12 | Backport blocked | Hybrid SNTRUP | X25519 |
| Debian 13 | Config only | Hybrid ML-KEM | Hybrid ML-KEM |
| Ubuntu 24.04 | No eligible upgrade | Hybrid SNTRUP | X25519 |
| Ubuntu 26.04 | Config only | Hybrid ML-KEM | Hybrid ML-KEM |

The earlier Debian 12 test switched SSH to ML-KEM. The backports update period ended and Debian LTS excludes backports, so the current test checks that the script leaves the packages alone.

These results cover key exchange only. SSH authentication and TLS certificate signatures are separate.

## Other upstream tools

[FreeBSD](freebsd/pqc-check.sh) · [Windows](windows/pqc-check.ps1) · [Firewall config audits](config-audit/) · [Ansible](ansible/)

## License

GPL-3.0
