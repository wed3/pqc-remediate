# pqc-remediate

Check which key exchange algorithms your SSH and TLS services actually negotiate.

I forked [PQC-Readiness](https://github.com/stylersnico/PQC-Readiness) by [stylersnico](https://github.com/stylersnico) to handle hosts where a config change alone won't get you ML-KEM. The original project includes the SSH and TLS probes, config checks, hardening scripts, rollback etc. I added experimental APT support and [VM tests](linux/tests/vm/README.md).

> Most of this fork is "vibe-coded" so if you have a problem with that, read through the script and try it in a disposable VM before running `--apply` on a live host.

## Linux

Run a read only audit:

```sh
./linux/pqc-check.sh
```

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

After you confirm, the script checks the plan again before installing anything. Package versions, hashes, and runtime libraries must match a reviewed test record.

See the [APT guide](linux/APT.md) for dependencies, compatibility records and recovery.

## VM results (amd64)

| System | Changes | SSH | TLS |
| --- | --- | --- | --- |
| Debian 12 | OpenSSH 9.2 -> 10.0 from backports | Hybrid ML-KEM | X25519 |
| Debian 13 | Config only | Hybrid ML-KEM | Hybrid ML-KEM |
| Ubuntu 24.04 | No eligible upgrade | Hybrid SNTRUP | X25519 |
| Ubuntu 26.04 | Config only | Hybrid ML-KEM | Hybrid ML-KEM |

Debian 12 already used hybrid SNTRUP for SSH. The backport switched SSH to ML-KEM, but TLS still used classical X25519. That's why the script returned `2` even though the packages installed successfully.

These results cover key exchange only. SSH authentication and TLS certificate signatures are separate.

## Other upstream tools

[FreeBSD](freebsd/pqc-check.sh) · [Windows](windows/pqc-check.ps1) · [Firewall config audits](config-audit/) · [Ansible](ansible/)

## License

GPL-3.0
