# Explicit SSH client hybrid preference

I use a separate per-destination file when the client preference is the limiting
factor. This does not need a package upgrade or server change. The normal CLI
and normal SSH invocations keep their existing behavior.

```sh
python3 linux/pqc-ssh-client.py example.internal
python3 linux/pqc-ssh-client.py example.internal --write ~/.ssh/pqc-example
ssh -F ~/.ssh/pqc-example example.internal
python3 linux/pqc-ssh-client.py --rollback ~/.ssh/pqc-example
```

Review the destination, allowed algorithms, proposed ordering and scope. Creation
requires typing `CONFIGURE` at a controlling terminal. Removal requires `REMOVE`.
Only explicit `ssh -F` invocations use this file. Do not add it to an Include
pattern. Files with a `.conf` suffix and conventional `config` filenames are
refused to reduce accidental automatic inclusion. The tool refuses system paths.

ML-KEM hybrids take preference when already allowed and supported. Otherwise it
offers supported SNTRUP hybrids. SNTRUP is not ML-KEM. Both concern key exchange;
host and user signatures remain classical. An already preferred best supported hybrid is retained. If ML-KEM is already
allowed and supported while SNTRUP comes first, the opt-in file offers that hybrid
transition while retaining the existing algorithms. It does not introduce hybrid
capability for the first time.
The tool never adds an algorithm outside the effective allowlist. It does not
claim that any destination will authenticate or support the proposed preference.
Test the actual destination and retain the original SSH invocation for recovery.
TLS is independent.

Explicit algorithm directives, Host scopes other than `Host *`, Match blocks,
nonstandard Includes, proxies, canonicalization and distribution crypto-policy
files leave the operation report-only. This conservative restriction includes
explicit administrator algorithm ordering even when the proposed reordering
would use the same algorithms. Only the standard system drop-in Include is
inspected, with bounded file count and size. Symlinks are refused. Arbitrary
configuration syntax is delegated to `ssh -G`, after policy inspection. Unknown
or unsupported configurations cannot authorize a write.

Before confirmation, the tool checks that only the selected destination's key
exchange order changes and compares an unrelated destination. It rechecks policy
contents, file membership and effective configuration after confirmation. This
is a configuration check, not a connection or universal compatibility test.
Configuration must be in a private workspace without concurrent writers; local
administrators can change policy after deployment. Regenerate after policy
changes and never assume an old explicit file tracks later administrator edits.

Existing files are never overwritten. A matching generated file is left intact
on repeat execution. Creation uses mode 0600 and exclusive creation. Because the
original configuration is untouched, no replacement backup is needed. Rollback
removes only the explicitly selected owned, private managed file; normal SSH
uses the original configuration throughout. Removal does not restore packages
or server state. Connection failures do not require a daemon reload: omit `-F`
to return to the original invocation.

Tests use temporary files and disposable guests. Never test production `--apply`
or package changes on the development desktop. CachyOS development can run the
Python unit tests without installing APT or modifying SSH configuration. Debian
APT, guest SSH and reboot tests run in GitHub Actions or isolated guests.

If normal SSH later prefers the desired hybrid without an explicit file, remove
the old managed file and omit `-F`. Existing explicit files do not follow later
administrator-policy or distribution-default changes automatically. The output
directory must be owned by the caller without group/other write permission.
