# Debian 12 OpenSSH backports security review

Reviewed 27 December 2026 UTC. **Suspend the Bookworm backport and issue
a corrective v0.1.1.** Until a fix ships, avoid authorizing package changes
with v0.1.0. Read-only audits remain useful. Never interrupt ordinary vendor
security updates to preserve an evidence match.

## Affected transition

v0.1.0 can authorize an amd64, SSH-only move of openssh-client,
openssh-server and openssh-sftp-server from `1:9.2p1-2+deb12u10` to
`1:10.0p1-7~bpo12+1` with openssl and libssl3 at `3.0.22-1~deb12u2`.
This requires a selected backport, matching evidence and explicit operator
confirmation. The CLI does not add that repository. The
[original records](../../compatibility/history/bookworm.json) expire
26 January 2027 at 06:29:32 UTC. They document the observed switch from
SNTRUP to ML-KEM and continued X25519 TLS on a specific VM. They establish
neither package maintenance nor post-quantum authentication.

## Findings and dated sources

All links below were consulted on 27 December 2026.

* [Debian Backports instructions](https://backports.debian.org/Instructions/)
  give **9 August 2026** as the update deadline for both bookworm-backports
  and bookworm-backports-sloppy. The [Backports FAQ](https://backports.debian.org/FAQ/)
  describes volunteer updates without general security support. There is
  no basis for ongoing security maintenance of this build.
* The [LTS FAQ](https://wiki.debian.org/LTS/FAQ) (updated 9 July 2026)
  explicitly excludes backports from funded LTS maintenance. The
  [LTS schedule](https://wiki.debian.org/LTS) includes amd64 and arm64 for
  Bookworm through 30 June 2028. The [release table](https://www.debian.org/releases/)
  lists Bookworm as oldstable under LTS. Its regular-support end date
  (11 July 2026) differs from the LTS schedule's start (11 June). Neither
  extends the backports deadline. Stock OpenSSH remains on the Bookworm
  LTS track. Coverage is selective and never guarantees a fix for every
  issue or continued maintenance of a frozen binary.
* The [OpenSSH tracker](https://tracker.debian.org/pkg/openssh),
  [package listing](https://packages.debian.org/bookworm-backports/openssh-client)
  and [snapshot history](https://snapshot.debian.org/package/openssh/)
  show no newer maintained Bookworm backport. The signed
  [InRelease](https://deb.debian.org/debian/dists/bookworm-backports/InRelease)
  observed on 27 December was dated 14:10:54 UTC with validity through
  3 January 2027. The authenticated index still lists the 2025 build.
  This is an accessible, republished suite past its update deadline. Debian
  has not necessarily moved it to an archive-only endpoint. A new signature
  on the index does not imply a new package or maintenance commitment.
* [DSA-6204-1, 9 April 2026](https://www.debian.org/security/2026/dsa-6204)
  addresses a flaw in Debian's GSSAPI patch, CVE-2026-3497. It names
  `1:9.2p1-2+deb12u9` and `1:10.0p1-7+deb13u2` as fixed. The
  [advisory tracker](https://security-tracker.debian.org/tracker/DSA-6204-1)
  does not certify the backport.
* The [stock changelog](https://metadata.ftp-master.debian.org/changelogs/main/o/openssh/openssh_9.2p1-2+deb12u10_changelog)
  also documents fixes for CVE-2026-35385, CVE-2026-35386, CVE-2026-35387,
  CVE-2026-35388 and CVE-2026-35414. See for example Debian's
  [CVE-2026-35386](https://security-tracker.debian.org/tracker/CVE-2026-35386)
  and [CVE-2026-35414](https://security-tracker.debian.org/tracker/CVE-2026-35414)
  entries. The [backport changelog](https://metadata.ftp-master.debian.org/changelogs/main/o/openssh/openssh_10.0p1-7~bpo12+1_changelog)
  ends with the 4 August 2025 rebuild. These later Debian fixes are absent
  from that documented patch history. The
  [security tracker](https://security-tracker.debian.org/tracker/source-package/openssh)
  lists stock `1:9.2p1-2+deb12u10` and Trixie `1:10.0p1-7+deb13u4`
  and still lists some open issues. Per-CVE applicability to the backport
  cannot be proven from a missing changelog entry. No exploit tests or
  independent vulnerability discovery were performed.

Moving off the stock security channel introduces a material maintenance
regression. Keep the supported stock track with SNTRUP where suitable.
For ML-KEM, plan a supported whole-system upgrade to Debian 13 and verify
the installed services. Trixie backports and packages from other releases
are not Bookworm substitutes.

## Corrective release plan

1. Notify operators of the affected versions and suspend the old renewal
   job on the default branch when the correction is approved. The existing
   job cannot publish trusted evidence. The published tag remains unchanged.
2. Review the standalone lifecycle gate and historical record digest.
   Confirm that a matching local record cannot override the block, the VM
   keeps SSH access and stock configuration-only remediation still works.
3. After maintainer approval, ship v0.1.1 from the corrected branch with the
   advisory, changelog, tests and explicit evidence retirement. Ask users
   of copied scripts to replace their copy.
4. On already migrated hosts check `dpkg-query -W 'openssh-*'` and
   `apt-cache policy openssh-client openssh-server openssh-sftp-server`.
   Review pins, arrange console access and a tested snapshot, and plan a
   vendor-supported transition. Do not force a downgrade over SSH.
   Configuration rollback does not restore packages.
