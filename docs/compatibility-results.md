# Measured interoperability

[Run 52185397170](https://github.com/wed3/pqc-remediate/actions/runs/52185397170)
tested commit `df7b1c710e44ff89dec131c2a06221c86748be0a` on 27 December 2026.
All five server jobs passed. The five artifact ZIP digests were independently
checked against GitHub's API before summarizing their JSON. These observations
remain untrusted for production authorization.

## SSH

Debian 12/13 and Ubuntu 22.04/24.04/26.04 each acted as client and server: 25
pairs, with distribution-default, hybrid-only, classical-only and restricted
listeners. Of 400 requested cases, 233 authenticated, 107 rejected the requested
exchange, and 60 explicitly lacked the requested client algorithm. Every default
connection authenticated. Every classical-only request to a hybrid-only listener
was rejected for lack of matching key exchange, rather than accepted on fallback.

Distribution-default negotiations were 4 ML-KEM hybrids, 16 SNTRUP hybrids
(including both naming variants), and 5 curve25519 exchanges. The ML-KEM pairs
used Debian 13 and Ubuntu 26.04 at both ends. The Ubuntu 22.04 client preferred
curve25519 with every server, while its authenticated explicit SNTRUP requests
succeeded with hybrid-capable peers. Preference differs from capability. Ed25519
host and user signatures remained classical.

## TLS 1.3

All 75 nginx connections across OpenSSL, GnuTLS and curl succeeded with the lab
certificate verified. OpenSSL negotiated X25519MLKEM768 in 4 pairs, with Debian
13/Ubuntu 26.04 at both ends; the other 21 used X25519. GnuTLS negotiated P-256
in all 25 pairs. curl's group was not measured; its implementation string and
verified HTTP response are recorded.

| Server | OpenSSL runtime | nginx / Apache / HAProxy with newer OpenSSL clients | Caddy build Go version | Caddy observed group |
|---|---|---|---|---|
| Debian 12 | 3.0.22 | X25519 | 1.19.8 | X25519 |
| Debian 13 | 3.5.10 | X25519MLKEM768 | 1.24.4 | X25519 |
| Ubuntu 22.04 | 3.0.2 | X25519 | unavailable in configured repositories | untested |
| Ubuntu 24.04 | 3.0.13 | X25519 | 1.22.2 | X25519 |
| Ubuntu 26.04 | 3.5.5 | X25519MLKEM768 | 1.25.0 | X25519 |

Apache and HAProxy each completed another 75 verified client connections. Caddy
completed 60; its five Jammy server pairs were explicitly untested. Process maps
identified OpenSSL libraries for the native TLS services. Caddy's build info
identified Go, with no mapped OpenSSL library observed. Neither Go version nor
absence of libssl establishes a hybrid exchange: these Caddy defaults remained
classical in the measured connections. Algorithm availability beyond these
negotiations, custom modules and automatic service remediation remain unverified.

These are isolated amd64 containers with generated profiles and current signed
distribution packages. They do not establish systemd lifecycle, arbitrary
administrator policy, browsers, non-Linux clients, arm64 VMs or post-quantum
certificate signatures. See [VM acceptance](../linux/tests/vm/README.md) and
[observation review](compatibility-review.md) for separate checks and trust limits.

## Ubuntu 22.04 SSH controls

The Jammy guest at `3901699f317bed45164a033ba2d9cfec80695f2a` in
[VM run 52184593645](https://github.com/wed3/pqc-remediate/actions/runs/52184593645)
completed twelve authenticated controls: A/B curve25519-sha256, C/D
sntrup761x25519-sha512@openssh.com, with unchanged packages and defaults, stable
repeat execution and a fresh classical connection after scoped-file removal.
Host/Match/Include restrictions were checked. These are twelve repeated controls
in one guest, not twelve independent reproductions. The full job subsequently
failed a harness assertion expecting false instead of the production CLI's
conservative unknown OpenSSL capability. No package change was authorized.
The corrected acceptance test preserves unknown as distinct from unsupported.
Global SNTRUP remediation remains report-only; no new production apply option
was introduced.

## Arm64 VM feasibility

[Run 52187080256](https://github.com/wed3/pqc-remediate/actions/runs/52187080256)
checked `97e7d11302f6284854c43112b42010fd44396c4f` on an aarch64 Actions
runner. KVM was unavailable, and qemu-system-aarch64, qemu-img, xorriso and
arm64 firmware were absent. No packages were installed and no guest was booted.
The report ZIP matched API SHA-256
`f2d27f23d64aab8e0367ce775cdd3f2ea51fca913032130cba51f9c70385bb13`.
A separate arm64/UEFI harness and an appropriate emulation budget or native KVM
runner are still required. Native arm64 container results do not fill that gap.
