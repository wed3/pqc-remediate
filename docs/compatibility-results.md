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

[VM run 52186752562](https://github.com/wed3/pqc-remediate/actions/runs/52186752562)
passed the expected blocked case at `528ad35120b932e61233ab7fc38fc0445b8cd4a0`.
Its twelve authenticated controls measured A/B curve25519-sha256 and C/D
sntrup761x25519-sha512@openssh.com, with unchanged packages and defaults,
stable repeat execution and fresh classical connections after scoped-file removal.
Host/Match/Include restrictions were checked. These are twelve repeated controls
in one guest, not twelve independent reproductions.

The production CLI conservatively reported unknown OpenSSL capability and refused
an upgrade without confirmation or package changes. Unknown remains distinct from
unsupported. The run also passed SSH continuity, reboot, snapshot restoration,
and read-only restrictive-policy, drift and stopped-nginx controls. The report ZIP
matched API SHA-256
`446e58a4e04c90f6f69e57be6af3b1d8a35447567afbfd4b8ab16bb4ead2808f`.
Global SNTRUP remediation remains report-only; no new production apply option
was introduced. SNTRUP is not ML-KEM, and TLS remained X25519.

## Arm64 VM feasibility

[Run 52187080256](https://github.com/wed3/pqc-remediate/actions/runs/52187080256)
checked `97e7d11302f6284854c43112b42010fd44396c4f` on an aarch64 Actions
runner. KVM was unavailable, and qemu-system-aarch64, qemu-img, xorriso and
arm64 firmware were absent. No packages were installed and no guest was booted.
The report ZIP matched API SHA-256
`f2d27f23d64aab8e0367ce775cdd3f2ea51fca913032130cba51f9c70385bb13`.
A separate arm64/UEFI harness and an appropriate emulation budget or native KVM
runner are still required. Native arm64 container results do not fill that gap.

## Official cloud controls and recovery

[Run 52184685151](https://github.com/wed3/pqc-remediate/actions/runs/52184685151)
passed all five amd64 official-image controls at
`3901699f317bed45164a033ba2d9cfec80695f2a`. All five per-platform archive digests
were checked against GitHub metadata. Each used TCG and passed continuity,
repeat execution, cold reboot and snapshot restoration. These are instrumented
cloud images and configuration-only A/D controls; B/C package transactions were
not performed.

| Guest | SSH A → D | TLS A → D | Review finding |
|---|---|---|---|
| Debian 12 | SNTRUP → SNTRUP | X25519 → X25519 | lifecycle-blocked for package evidence |
| Debian 13 | ML-KEM → ML-KEM | X25519MLKEM768 → same | already capable |
| Ubuntu 22.04 | curve25519 → SNTRUP | X25519 → X25519 | configuration-only |
| Ubuntu 24.04 | SNTRUP → SNTRUP | X25519 → X25519 | already capable SSH; classical TLS |
| Ubuntu 26.04 | ML-KEM → ML-KEM | X25519MLKEM768 → same | already capable |

The combined archive review contains 78 source records, 77 distinct reports and
one relabelled copy: 21 lifecycle-blocked, 41 already capable, 15 configuration-only,
and zero proposals. All remain untrusted. This extends the retained native
amd64/arm64 dataset; it does not create independent package-gain corroboration.

The [Debian 13 recovery job](https://github.com/wed3/pqc-remediate/actions/runs/52186368298/job/161375552490)
passed at `d4e8078ca21f7b485dd869e4c5bff97343ace6c3`, including the original-image
audit, restrictive administrator preference, preserved drift, stopped service,
production CLI configuration apply, repeat, reboot, rollback, strict SSH and
snapshot restoration. Its ZIP matched
`70e8005b3e1692e36e56e5e8ee73828f4345552d69988fad2d432e454ec858d8`.
Earlier Debian 12, Debian 13 and Ubuntu 24.04/26.04 acceptance jobs passed their
blocked/configuration cases at `3901699f317bed45164a033ba2d9cfec80695f2a`; the
separate corrected Jammy run above supplies its accepted result.

## Review limits

No real package-dependent gain was found, so positive independent reproduction
and human-review promotion remain unexercised. Current v1 records cannot become
ready for promotion without complete original-archive, signed-origin and production
recovery proof. Dry-run preparation produced no evidence patch or actual PR.
Workflow schedules and completion triggers require the files on main; feature
pushes tested read-only development behavior. Bookworm backports remain suspended
and the policy review deadline remains 27 March 2027. No administrator evidence,
production authorization, signed database distribution, DNF or pacman support
was added.

The [28 December development measurements](evidence-v2-results.md) are recorded
separately with their exact source commits, proof limits and zero authorizations.
