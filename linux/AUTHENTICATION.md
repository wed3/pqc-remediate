# Authentication and remediation previews

Key exchange protects session establishment. SSH host signatures authenticate the
server; user signatures authenticate a user. TLS certificate public keys, issuer
signatures and handshake signatures are separate observations. Hybrid key exchange
alone establishes no post-quantum authentication protection.

## Passive detection

```sh
./linux/pqc-check.sh --applications --json applications.json
```

OpenSSH inventory retains supported key exchange algorithms, supported signature
algorithms from native `ssh -Q` queries, configured host algorithms and accepted
user signatures. Client query results describe the client executable, including
when shown alongside server findings; complete server executable capabilities
remain unverified. Server effective configuration uses `sshd -T`, with `sshd -G`
when host-key validation is unavailable. A configuration offer is not negotiation
or proof that a corresponding host key is usable.

Client signature directives are read from supported system configuration paths.
Host/Match contexts, includes and user precedence are partial and unevaluated;
no `Match exec` hooks run in this inspection. Algorithm modifier expressions are
retained without expansion. Only standard `/etc/ssh/ssh_host_*_key.pub` files are
inspected for public host key types. Symlinks are skipped. Key bytes, comments,
private keys and unrelated users' authentication files are not inventoried.

Recognized signatures include classical RSA, ECDSA, Ed25519 and Ed448; ML-DSA-44,
ML-DSA-65 and ML-DSA-87; and `ssh-mldsa44-ed25519` with its locally verified
certificate identifier `ssh-mldsa44-ed25519-cert`. Recognition does not assert
universal implementation support. Other SSH identifiers remain unknown.

ML-DSA names and OIDs follow [OpenSSL's ML-DSA documentation](https://docs.openssl.org/master/man7/EVP_SIGNATURE-ML-DSA/).
The composite subset follows [RFC 10073](https://www.ietf.org/ietf-ftp/rfc/rfc10073.html):
MLDSA44/Ed25519, MLDSA44/ECDSA-P256, MLDSA65/ECDSA-P256,
MLDSA65/ECDSA-P384, MLDSA65/Ed25519 and MLDSA87/Ed448, using their exact
`id-MLDSA...` names and assigned OIDs. Unknown composites are not guessed.

Readable leaf certificates referenced by supported nginx/Apache configuration
paths are inspected with `openssl x509`. Public key algorithm, issuer signature,
public parameters and expiration are independent fields. Private-key directives,
relative paths and variable expansion are excluded. Include coverage is partial;
permissions or tooling failures produce unavailable observations. Other TLS
applications retain unavailable certificate observations until directly measured.

## Explicit probes

Existing `--probe-ssh HOST[:PORT]` reports the selected host key algorithm only
after NEWKEYS, separately from advertised algorithms. Probes use no personal
identity files or agent, and ignore SSH configuration and proxy hooks. Successful
user authentication remains not tested; an offered or prompted key proves nothing.

Existing `--probe HOST:PORT[=SNI]` adds certificate metadata for the served chain
and peer signature type/digest when exposed by the existing connection. The exact
handshake signature scheme remains unknown unless tooling prints it directly.
Issuer signatures are never inferred from TLS groups or peer signature type.
No additional connections are introduced by signature collection or inventory.

Existing JSON fields remain. Application records add `authentication`,
`certificates` and typed `recommendation_actions`. Explicit probes add
`authentication_observations`; certificate details also appear in existing check
messages. `not_tested` means no measurement was attempted, `unavailable` means
required data/tooling could not be obtained, and `unknown` means the algorithm or
meaning could not be established. There is no combined readiness score.

## Application selection

```sh
./linux/pqc-check.sh --remediate nginx --dry-run
./linux/pqc-check.sh --remediate ssh-client --dry-run
./linux/pqc-check.sh --remediate ssh-server --dry-run --json preview.json
```

These commands are read-only previews. They show relevant current directives,
proposed SSH preference changes where supported hybrids are already allowed,
reasons, affected service, activation requirements, rollback information and
blockers. Existing hybrid preferences and administrator allowlists are preserved.
nginx reports current group directives and blockers; no group list is proposed
without verified context and linked-library capability. Missing data never
becomes a recommendation to broaden a restriction.

Targeted `--apply` is refused before inspection or changes. No targeted writing
backend is enabled: safe configuration precedence and service isolation have not
been established. The existing global `--apply` remains a separate, broader
operation; it is not a substitute for applying one preview. It uses backups,
validation and `--rollback RUN_ID` for configuration files only. Rollback does
not restore packages, keys or certificates and may require service reloads.

Apache, HAProxy, Caddy, curl, Postfix, Dovecot, PostgreSQL and Exim remain read-only.
Recommendations distinguish configuration review, application/backend upgrade
review and unavailable capability. Independent TLS implementations need their
own application/backend review; system OpenSSL changes establish no capability
for them. No automatic package, key, certificate, CA or trust-store changes are
introduced.
