# Application inventory

`--applications` is an experimental, read-only inventory for Linux. It needs
Python 3, including when the shell script is deployed by itself. Package manager
Python bindings are not required.

```sh
./linux/pqc-check.sh --applications
./linux/pqc-check.sh --applications --json applications.json
```

Only `--json`, `--quiet`, `--no-color` and `--exit-zero` may accompany this mode.
Human-readable output lists detected applications; JSON retains every supported
application, including missing ones.
It performs no connections, port scans, package changes, configuration changes or
service restarts. Existing audit, explicit `--probe` / `--probe-ssh` and
configuration remediation commands remain separate. Explicit probes report
endpoint measurements; inventory does not attach those measurements to a local
application without verified endpoint ownership.

## Supported applications

| Application | Local observations |
| --- | --- |
| OpenSSH client | `ssh -V`, supported `ssh -Q kex` algorithms, system KexAlgorithms directives |
| OpenSSH server | `sshd -V`, default-config and effective offers from `sshd -T`, read-only `sshd -G` fallback for host-key/permission failures, KexAlgorithms directives |
| nginx | `nginx -V`, separate built/running TLS version strings, TLS group directives |
| Apache HTTP Server | `apache2 -v` / `httpd -v`, mapped mod_ssl and crypto libraries, SSLOpenSSLConfCmd Groups/Curves |
| HAProxy | `haproxy -vv`, separate built/running TLS version strings, frontend/backend curve restrictions |
| Caddy | `caddy version`, optional `go version -m` build version, standard Go crypto/tls stack |
| curl | `curl --version` client TLS backend and version |
| Postfix | `postconf -h mail_version`, mapped crypto libraries, tls_eecdh_auto_curves |
| Dovecot | `dovecot --version`, mapped crypto libraries, ssl_curve_list |
| PostgreSQL | `postgres --version`, mapped crypto libraries; no database connection |
| Exim | `exim -bV` / `exim4 -bV`, reported TLS implementation, mapped libraries |

Executable discovery covers standard system bin/sbin directories, Postfix helper
locations and versioned Debian PostgreSQL bin directories. Version commands run
only for root-owned executables with non-writable parents in system locations.
An executable found without those guarantees is reported but not executed.
Package ownership uses installed pacman, dpkg or RPM databases without refreshes.
Missing tools or failed queries produce unknown ownership.

Process discovery reads `/proc/PID/comm`, then executable links and maps only for
matching application names. It retains separate PID instances and selected crypto
library paths, including deleted mappings. Postfix's generic `master` name also
requires an executable path within a Postfix directory. It collects no process
arguments, environments, private keys or credentials. Version output is reduced
to recognized tokens; configuration output contains findings and scopes, never
complete lines or sensitive values.

## Report meanings

JSON retains the existing tool, version, host, date, policy, mode, summary, checks,
negotiations and exit_code conventions. `applications` contains the inventory;
`application_summary` counts detected applications, observed hybrid negotiations,
configuration restrictions and applications requiring further verification.
Reports contain local paths, PIDs and the existing host field; review them before
sharing. No local report needs to be committed.

| Field or classification | Meaning |
| --- | --- |
| installed | Executable found, false if absent from supported locations, or unknown when only a process is visible |
| running | running, not_running among visible processes, or unknown with incomplete process visibility |
| build_crypto | Explicit build-time TLS information; otherwise unknown |
| version_output_crypto | Implementation mentioned by version output without asserting build/runtime provenance |
| reported_runtime_crypto | Explicit application runtime TLS report, including curl's backend |
| runtime_crypto | Actually mapped selected libraries, owning packages and deleted/stale flags |
| library_capability | Unknown: a mapped library alone does not measure its algorithms or provider state |
| application_capability | Measured client supported SSH algorithms; server executable and TLS capability remain unknown |
| hybrid_mlkem / hybrid_sntrup | Client algorithm query or server configuration offer includes the corresponding hybrid; no negotiation implied |
| classical_only | Complete client supported-algorithm query lists only recognized classical algorithms; not inferred from a connection |
| configuration_restricted | A literal classical-only allowlist was observed; it may affect only a context, include or instance |
| configuration.effective | Server default-context effective offer when available; otherwise unknown |
| unknown | Observation unavailable, ambiguous, unmeasured or outside partial coverage |
| not_installed / not_running | Installation or process status, separate from algorithm/configuration fields |
| observed_negotiation | Always unknown in passive inventory; no readiness assertion |
| negotiation_status | not_tested in passive inventory; displayed as "not tested" |
| authentication_security | Aggregate remains unknown; see independent authentication observations |
| authentication | Supported/configured SSH signatures, public host key types and separate untested negotiation/user authentication |
| certificates | Readable nginx/Apache leaf public keys, issuer signatures, parameters and expiration; unavailable otherwise |
| recommendation_actions | Configuration review, application/backend upgrade review or capability verification, with reasons |

No application is declared ready from a package version, library mapping, absent
override, configuration token or Go version. `potentially_capable` is reserved
for future directly supported observations and is not currently emitted. A
server configuration offer does not establish its complete executable capability.
Server configuration retains the algorithm identifiers, default offer, query
source and host-key validation status separately from application capability.

## Permissions and limitations

Run as your normal user first. Inaccessible process maps and configurations are
reported as partial; `hidepid` can prevent establishing stopped status. No sudo
or host changes are necessary. If permissions allow, rerun with an account that
can inspect the relevant service. Missing/unreadable host keys can prevent
`sshd -T` even when the server binary is installed. On host-key or permission
failures, inventory tries `sshd -G` with the same configuration arguments. Older
versions that lack `-G` stay unknown; configuration syntax errors do not trigger
the fallback. The original failure stays visible. `-G` output is a configuration
observation without `-T` host-key validation, executable-capability verification
or negotiated authentication. Directive names are case-insensitive; algorithm
identifiers retain their original spelling. No temporary keys or alternate
server configuration are created.

Configuration inspection covers conventional files and common drop-in locations,
with a 1 MiB per-file limit and at most 128 matches per pattern. It does not
resolve arbitrary includes, Match/Host contexts, custom instance configuration,
Apache virtual host inheritance or every distribution crypto policy. It does not
run `nginx -T`, Apache wrappers, configuration hooks, or SSH client `-G` (which can
execute Match commands). SSH user configuration and effective preferences remain
unverified. Configuration findings are partial observations, not effective global
policy or proof of TLS being enabled. Caddy configuration and PostgreSQL settings
are not interpreted. Mail and database verification remains conservative.

Static/bundled libraries may not appear in maps. No mapped OpenSSL does not imply
Go, Rustls or another implementation. OpenSSL, LibreSSL, BoringSSL, AWS-LC, GnuTLS
and Rustls are identified from matching version strings, branded mapped-library
paths or package ownership. Generic libssl/libcrypto filenames alone leave the
implementation unknown.
Caddy's standard Go TLS implementation may be extended by custom modules; an
OpenSSL upgrade may have no effect. Versions from disk and reported runtime
strings describe an invocation now; process maps describe already running
instances and may differ. A current package owner does not identify the old
contents of a deleted library mapping. Unknown mappings and provider state need
further verification. No untrusted executable is inspected using `ldd`.

Recommendations cover observed restrictions, deleted library mappings, limited
permissions and separate negotiation verification. They never authorize a
package upgrade, replacement crypto build or automatic application remediation.
Exit status is 1 when detected applications need verification, 0 when none are
found, and 3 for usage/runtime errors; `--exit-zero` masks findings only.

See [authentication and remediation previews](AUTHENTICATION.md) for algorithm
recognition, detection confidence, explicit probes and application selection.
