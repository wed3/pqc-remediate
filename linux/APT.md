# APT dependency planning on Debian and Ubuntu

This extension to [PQC-Readiness](https://github.com/stylersnico/PQC-Readiness)
ships inside the GPL-3.0 Linux script. The original audit, configuration-only
`--apply` and `--rollback` do not require the planner or Python.

## APT support matrix

These are amd64 observations for the tested distribution packages. Local policy,
provider selection, services and archive contents can change the outcome.

| Distribution | Tested path | Final exchange | Result |
| --- | --- | --- | --- |
| Debian 12 | Backport suspended | SNTRUP SSH, X25519 TLS | Blocked, exit 2 |
| Debian 13 | Configuration only | ML-KEM SSH and TLS | Verified, exit 0 |
| Ubuntu 24.04 | No eligible upgrade | SNTRUP SSH, X25519 TLS | Blocked, exit 2 |
| Ubuntu 26.04 | Configuration only | ML-KEM SSH and TLS | Verified, exit 0 |

There are no active bundled package authorizations. The normal system plan still
requires every relevant capability. No source or pin is added by the CLI.

## Readiness reports

An upgrade plan reports `readiness` alongside the existing ML-KEM capability
booleans. `readiness_before` captures the pre-installation assessment when
verification runs. Use the fields separately.

* Availability comes from SSH algorithm queries, daemon defaults and OpenSSL
  groups. A legacy OpenSSL can reject ML-KEM without listing all other groups.
  Its ML-KEM boolean can be false while its overall family remains unknown.
* Configuration describes the effective daemon list. After a configuration
  audit, inspect the SSH client first choice, nginx overrides and individual
  configuration checks. nginx can have different policies per virtual host.
* Live audits expose `negotiations` per endpoint. Upgrade results put these
  under `readiness.negotiations`. An empty list means no observation.
  `classical_only` describes a classical exchange or a classical-only list,
  `hybrid_sntrup` identifies existing SNTRUP protection, `hybrid_mlkem`
  identifies ML-KEM and `unknown` records an inconclusive measurement.
  A single classical handshake cannot establish every server capability.
* `hybrid_preferred` means a client offering classical first still negotiated
  hybrid. `classical_accepted` means a classical exchange succeeded.
  `classical_rejected` requires explicit SSH rejection of the tested classical
  offer. `unknown` gives no enforcement assurance. These measurements do
  not certify SSH authentication or TLS certificate signatures.

For SSH-only apply, check `migration.ssh` for `mlkem_negotiated` or
`capability_installed` and `migration.tls` for `unsupported`. A loopback
exchange does not authenticate an administrative login. Keep the original
session open while verifying a second connection. Repeating the plan after
this upgrade reports the remaining TLS blocker without reinstalling SSH.

## Historical evidence and current lifecycle gates

[Run 52072928970](https://github.com/wed3/pqc-remediate/actions/runs/52072928970)
produced the two SSH observations for commit
`5b844671a2c3bceb0237ec647cfb0ab1d7491b0e`. The owner independently
compared them against KVM results. The
[archive verification](https://github.com/wed3/pqc-remediate/actions/runs/52147026691)
checked artifact 17961079543 and its successful recovery and reboot results.
The SHA256 of the exact proposed.json is
`44578ec465bfa01005220c35a249b95dce8e0f44e99334546355a38e0ca76947`.

The [historical records](../compatibility/history/bookworm.json) have
been retired. The [security review](../docs/security/bookworm-backports.md)
explains why fresh compatibility evidence cannot restore maintenance.
The old scheduled renewal has been removed from this branch.

Before prompting and again under the APT locks, each planned package must
pass the embedded maintenance policy. Inspect `plan.packages.*.maintenance`,
`plan.transaction[].maintenance`, `plan.blocked` and `remediation`.
A security block returns 2 and `blocked_security_lifecycle`. Only explicitly
supported releases, suites, packages and architectures pass. Unknown,
limited, archived, end-of-life and out-of-review states fail closed. This
restriction applies to the optional PQC transaction. Continue ordinary
distribution security maintenance. A separate configuration-only `--apply`
remains available on capable systems. No downgrade runs automatically.

Review only successful jobs. Independently reproduce the transaction, compare
all before and after versions, SHA256 values, runtime, scope, time window,
commit and negotiations. Confirm that the proposed expiry is within 30 days
of observation. Replace superseded records after review, update the pinned
regression digest and rerun all suites. Never just extend the timestamp.
Expired or conflicting matching evidence blocks authorization.

## Review first

Use the distribution's Python 3 with python3-apt, gpgv, archive keyring,
apt-helper, dpkg and existing APT lists. No pip modules, external API,
telemetry or remote management service are involved.

```bash
./linux/pqc-check.sh --upgrade
./linux/pqc-check.sh --upgrade --dry-run --json plan.json
./linux/pqc-check.sh --upgrade --policy strict --json strict.json
```

These commands are equivalent in their permissions. They need no root access,
never refresh APT metadata and make no package, service or configuration changes.
Only requested reports are written. Run a separate normal audit to measure
live negotiations. A non-root plan can lack access to process maps and sshd
configuration. Recheck as root before scheduling maintenance.

The JSON envelope retains checks, summary and exit_code. The additional
`plan.packages` object records installed and candidate versions, eligibility
and local ML-KEM capability (null means unknown or not applicable).
An indeterminate installed probe blocks both planning and execution. Missing optional packages and the SFTP companion do not
need a separate capability probe. A failed group listing on older OpenSSL
builds can leave support unknown. Check the binary and provider configuration
before retrying. The planner never assumes a candidate will supply ML-KEM.
`plan.runtime` lists observed processes and loaded SSL/crypto paths.
`plan.transaction` contains all simulated changes including unsafe ones,
with versions and hashes for validated upgrades. Inspect `plan.blocked`.
Exit 0 means no findings, 1 warnings including available upgrades, 2 blocked
plans or audit failures, and 3 usage/runtime errors. As upstream, `--exit-zero`
masks 1 and 2 only. Inspect JSON before interpreting a masked exit.

## Execute only after testing on a disposable host

Have console access, a recovery snapshot and a maintenance window. Package
maintainer scripts can restart services and interrupt SSH. **Configuration
rollback cannot downgrade packages or undo maintainer scripts.**

```bash
# In a root terminal, after reviewing a plan
./linux/pqc-check.sh --upgrade --apply --json result.json
```

Review the new transaction and type exactly `UPGRADE` at the controlling
terminal to authorize both installation and compatible upstream configuration.
When there are no required package changes, the prompt explicitly authorizes
configuration only. Declining skips all changes. There is no unattended confirmation flag. Quiet mode, dry-run, rollback,
remote probes and nonlocal mode cannot authorize installation.

## Candidate evidence

The planner covers installed OpenSSH client, server and SFTP companion,
OpenSSL and native libssl packages including libssl3t64. It follows the
APT-selected version, including epochs and distribution backports. It
never enables a repository, forces a backport, installs a missing package,
builds libraries, changes releases or rotates keys.

| Installed probe and candidate evidence | `candidate_capability` | `upgrade_purpose` |
|---|---|---|
| Gap, exact successful lab probe | confirmed | pqc_required |
| Gap, missing, conflicting or mismatched evidence | unverified | pqc_unverified |
| Gap, exact negative lab probe | unsupported | pqc_unsupported |
| Already capable, maintenance or security update | null | ordinary |
| Installed probe inconclusive | null | unknown |

Only confirmed candidates can be requested. A confirmed lab result does
not establish local migration success. Package authentication, confirmation,
locked revalidation, health checks and local probes still apply. A missing
capability with no confirmed remedy blocks apply. Planning still lists
candidates for investigation. Inspect `candidate_sha256` and the APT package
architecture when matching a build. A version string or a changelog claim
cannot verify support.

### Recording disposable VM results

An administrator can provision `/etc/pqc-check-candidates.json` as a root-owned
regular file with mode 0644. The planner never creates this file. It also
reads reviewed records embedded in the script. The current production bundle is empty. This local file is a trust decision.
Use only results from an isolated VM testing authenticated packages with
matching distribution, codename, architecture, exact version and SHA256.
Never copy a result between builds. The following legacy example is a template with
placeholders, not evidence for an actual package.

```json
[
  {
    "distro": "debian",
    "codename": "trixie",
    "package": "openssh-client:amd64",
    "version": "<exact Debian version including epoch>",
    "sha256": "<64 lowercase hex digits from the tested deb>",
    "algorithm": "mlkem768x25519-sha256",
    "supported": true,
    "companions": {}
  }
]
```

Record true only after observing the exact algorithm in the relevant
`ssh -Q kex`, `sshd -T -f /dev/null` or
`openssl list -tls1_3 -tls-groups` output and confirming a fresh test
handshake. Use `X25519MLKEM768` for TLS or `SecP384r1MLKEM1024` under CNSA.
Use false for a confirmed absence. Omit inconclusive results.
For legacy administrator records with resolver-added siblings (`pqc_companion`), `companions` must map each
architecture-qualified package name to its exact tested SHA256. An omitted
map means no companions. An untested combination blocks execution.

A library-only upgrade can address a measured OpenSSL gap when both
libssl and libcrypto resolve through `ldd /usr/bin/openssl` and dpkg to
the same installed package. Record that package and add `openssl_version`
with the exact installed CLI package version used in the lab. Service
mappings alone cannot prove CLI linkage. A confirmed CLI upgrade takes
precedence over a library alternative. Stale mappings still require restart
or investigation. A held package outside the required changes stays untouched.
Holds on required targets, resolver changes to held packages, pin conflicts,
broken dpkg state, extra dependencies, removals, downgrades and incomplete
simulations block execution.

Only trusted main indexes from deb.debian.org, security.debian.org,
archive.ubuntu.com, security.ubuntu.com, ports.ubuntu.com and the exact
Ubuntu regional aliases us.archive.ubuntu.com, gb.archive.ubuntu.com,
de.archive.ubuntu.com and fr.archive.ubuntu.com are eligible. The signed
Origin must also match the distribution. No wildcard or custom mirror is trusted.
Each changed package must have SHA256 and a matching distribution-signed
InRelease and Packages digest for the current codename or its updates,
security or backports suite. InRelease local change time must be within
seven days, signed expiry must be valid and moving suites require a signed
date within seven days. This conservative rule can reject unchanged indexes,
regional mirrors and mixed sources. Review repository health separately.
The planner does not refresh or override policy.

After confirmation the script locks dpkg and APT lists, repeats the simulation
and compares the full plan. It commits the same in-memory resolver state
through authenticated APT. Downloads use configured package repositories.
Check `after` and `capabilities_after` in the report. A failed install can leave
partial changes. Inspect dpkg status and service logs before retrying.

Verification checks versions, dpkg state, SSH algorithms and OpenSSL groups,
observed daemon continuity, stale mapped libraries and running nginx syntax.
The JSON fields `package_status` and `migration_status` are independent.
A plan leaves migration `not_assessed`. Packages can be `not_attempted`,
`not_needed`, `failed`, `unverified` or `installed`. Even with `installed`,
migration can be `partial` (exit 2 for SSH-only installation), `failed` (exit 2 for failed health, capability or audit
checks) or `unverified` (exit 1 for warnings such as missing local handshake
evidence). Installation/runtime errors use exit 3. Only a clean completed
apply audit yields `verified` and exit 0. A successful plan alone describes
dependency state only. Configuration follows only after verification. Upstream checks then perform
fresh local TLS and SSH probes. Missing listeners cannot demonstrate negotiation.
Process discovery covers selected daemon names in the local PID namespace.
It cannot establish health of every worker, statically linked program,
container or custom service. Reboot and restart findings require operator
attention. A library version alone never establishes negotiated support.

## Evidence trust and review

This backend is experimental. [The JSON Schema](evidence.schema.json) covers
both legacy administrator assertions and complete records. Production uses
the standalone script and local APT bindings. The separate review tool needs
Python and jsonschema 4.18+ (the distribution package also works in the matrix).

* Each new record includes the identity fields above, a Unix UTC `expires`
  timestamp, a `transaction` object mapping **every** architecture-qualified
  package to its `version` and `sha256`, and `runtime` mapping installed OpenSSL
  and libssl package names with architecture to their pre-change versions.
  Use the same transaction and runtime for each direct target. Include all
  resolver dependencies. Do not include the legacy `companions` field.
* Legacy records retain their original single-request scope. Legacy sibling
  hashes bind exact archive contents but do not capture the full runtime or
  expiration. Replace these assertions with complete records after retesting.
  Independent assertions cannot authorize multiple direct upgrades.
* Planning and apply check the same combination. Conflicting or expired results
  cannot authorize installation. The script repeats resolution under locks.
  APT still authenticates the distribution metadata and packages independently.
* The lab emits **untrusted** JSON for tested OpenSSH builds. It records measured
  absence as false. No service fetches evidence. Download only as data, check
  the workflow source and run provenance, inspect the signed archive hashes,
  transaction diff, capability and handshake results and independently repeat
  in a disposable VM. Never execute an artifact or copy one directly into /etc.
* Run `python3 linux/validate_evidence.py evidence.json` (add `--legacy` for old
  administrator files). Validation alone grants no trust. After explicit human
  review, merge only accepted records into the single-line JSON array inside
  `BUNDLED_JSON` in pqc-check.sh via a reviewed code change. Run the validator
  without arguments to check that bundle. Alternatively an administrator can
  install reviewed local evidence. Neither workflow edits trusted records.

For data-only review of lab directories and Actions ZIPs, use the separate
[offline observation reviewer](../docs/compatibility-review.md). Its JSON,
Markdown, reproduction requests and dry-run PR previews are not administrator
evidence. It never edits the bundle or production authorizations. Missing
provenance, maintenance or reproduction checks remain explicit blockers.

## Tests and CI

From the repository root, with Bash, ShellCheck, Python 3.11+ and jsonschema
available, run the following offline checks and optional distribution API check.

```bash
bash linux/tests/offline.sh
/usr/bin/python3 -B linux/tests/check_apt_api.py
```

The first runs syntax checks, mocked planner and schema regressions, three
firewall fixtures and a normal audit without host probes. ShellCheck gates
errors on upstream scripts and all findings on new test scripts. The second
requires python3-apt. It reads the cache without committing changes.

To reproduce CI with Docker, run each mode from a clean checkout. **Only run
the wrapper on the host**. The setup and test programs inside it modify the
container. They must never be run directly on a working machine.

```bash
for image in debian:12 debian:13 ubuntu:24.04 ubuntu:26.04; do
  bash linux/tests/integration/run.sh "$image" inventory
  bash linux/tests/integration/run.sh "$image" transaction
done
```

The jobs use official images, signed live distribution indexes and no host
mounts. Repository availability varies. The transaction lab seeds an older
listed OpenSSH trio when possible and independently authorizes exactly those
three changes in the disposable container. It checks the full dpkg version
diff, authentication, repeat simulation and localhost handshakes. This tests
real APT commits separately from production's gated upgrade path. A pseudo-TTY
exercises normal confirmation for configuration-only repair on capable builds.
Systemd lifecycle, production package rollback and changes across a full
distribution release remain outside this lab. No frozen snapshots are bundled.

| Image | Local amd64 python3-apt | Observed negotiation after lab upgrade |
|---|---|---|
| Debian 12 | 2.6.0 | Classical fallback, migration blocked |
| Debian 13 | 3.0.0 | ML-KEM SSH and hybrid TLS |
| Ubuntu 24.04 | 2.7.7ubuntu5.3 | Classical fallback, migration blocked |
| Ubuntu 26.04 | 3.1.0ubuntu1.1 | ML-KEM SSH and hybrid TLS |

Read the job summary and each mode's report.json and evidence.json artifacts.
An expected capability blocker is a passing negative test. A skipped upgrade
means no suitable older set was found. An empty evidence array proves nothing.
Check `actual`, `planned`, `failed` and `skipped` before interpreting a green
job. An unavailable OpenSSL group listing remains unknown. A successful lab
handshake does not establish that production services have restarted.

## Disposable VM integration checklist

1. Snapshot stock Debian and Ubuntu VMs with supported official sources,
   installed python3-apt, active SSH and a local TLS listener. Record versions,
   process mappings, service status, configuration checksums and live handshakes.
2. Compare an unprivileged dry-run with APT policy and a separate simulated
   upgrade. Check that lists, installed versions and configuration are unchanged.
3. Exercise held packages, a stale list, an unapproved mirror and a changed
   candidate between plan and confirmation. Verify no installation. Decline a
   valid prompt and check again.
4. On a fresh snapshot with console access, authorize a reviewed transaction.
   Compare every installed version, recheck daemon health, inspect the JSON
   and independently verify new handshakes. Repeat for an empty plan.
5. Exercise installation and service failures on disposable snapshots. Verify
   configuration is skipped after package verification failure. Test upstream
   configuration rollback separately and restore snapshots for package recovery.

## VM production acceptance

[Run the VM suite](tests/vm/README.md) to exercise confirmation, package refusal, independent negotiations and reboot. The host never
installs guest dependencies. The embedded list remains separate from all lab
fixtures and proposals.

A plan with `scope=ssh_only` requires hybrid policy, a measured absence of
ML-KEM on both SSH endpoints and OpenSSL, identified current TLS libraries
and CLI, and explicit, matching SSH-only evidence for both direct requests.
A rejected group in an older s_client can establish absence. An ambiguous
probe still blocks. The operator must review the complete signed distribution
transaction and type UPGRADE. This path skips configuration, returns 2 with
`migration_status=partial` after successful installation, and requires independent
SSH verification. It cannot certify TLS or authorize a wider transaction.
Existing system records default to system scope. The planner never adds
repositories or changes priorities. The lab explicitly enables Debian's
own Bookworm backports in one disposable guest only.

For proposed records, reproduce the exact source commit in a clean checkout,
verify signed archive indexes and artifact SHA256s independently, compare
all installed versions and runtime dependencies with the plan, and inspect
both endpoint handshakes and reboot results. Check the run ID and timestamp
against the workflow and reject conflicts, expired observations or missing
results. Validate with `python3 linux/validate_evidence.py proposed.json`.
After independent review, submit the approved subset as a normal reviewed
change to BUNDLED_JSON with offline regressions. Never install CI output
directly. Local record ownership and existing release checks still apply.

Exact runtime tuples invalidate observations even on security rebuilds.
Store one immutable transaction per digest in the review system, reference
it from per-algorithm results, and regenerate the existing expanded schema
for distribution. Trigger new isolated observations on signed index changes
and before expiry. Keep explicit review for each new hash. Record provider
and kernel constraints where relevant before extending portability.

For configuration-only client preference findings, the separate
[explicit SSH client file](../docs/ssh-client-preference.md) can prefer an
already allowed hybrid without a package transaction or server change.
