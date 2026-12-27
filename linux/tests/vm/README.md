# Headless VM acceptance

Run from a clean checkout as an ordinary Linux x86-64 user. No account,
token, libvirt network or desktop session is needed. Never run acceptance.py
directly on a host. It is for the designated disposable guest only.

## CachyOS preflight

Use CachyOS packages providing qemu-system-x86, qemu-img, seabios,
qemu-system-x86-firmware, libslirp (QEMU user networking), libisoburn
(xorriso), openssh, curl, ca-certificates, git, tar, coreutils, python and
python-jsonschema. The qemu-desktop package set may already provide the
QEMU components. Check before making any package decisions.

```bash
grep -m1 -wo svm /proc/cpuinfo
ls -l /dev/kvm
id
df -h "$HOME"
python3 -c 'import jsonschema'
qemu-system-x86_64 -netdev help
./linux/tests/vm/run.sh --check-host
```

The preflight also imports jsonschema with the driver interpreter and reports missing python-jsonschema. Look for user networking and KVM access for the current user. The driver
tests the KVM API and creation of an empty VM. If unavailable it selects
TCG, which can take tens of minutes. Check SVM availability and local KVM
permissions with the host administrator. No changes to VFIO, GPUs, firewall,
guest definitions, SSH configuration or existing VMs are required. Allow
one guest at a time, two logical CPUs, 3072 MiB plus QEMU overhead and about
15 GiB free for normal runs. Allow 40 GiB per retained guest for worst-case
growth of three sparse 12 GiB overlays plus image and logs.

## Run

```bash
./linux/tests/vm/run.sh --distro debian13 --scenario smoke
./linux/tests/vm/run.sh --distro debian12 --scenario migration
./linux/tests/vm/run.sh --distro debian13
./linux/tests/vm/run.sh --distro ubuntu2404
./linux/tests/vm/run.sh --distro ubuntu2604
./linux/tests/vm/run.sh --all
./linux/tests/vm/run.sh --all --keep-failed
```

Each run downloads the official latest genericcloud or current server
image and its manifest over certificate-verified HTTPS, including redirects.
It requires one exact filename, checks Debian SHA512 or Ubuntu SHA256,
and refuses unexpected backing chains. Authenticity depends on Web PKI and
the vendor HTTPS endpoint. There is no independent detached image signature
check. Record the digest because current images and APT indexes move.
APT package signatures and origin checks remain enabled. Guest networking
allows outbound traffic. Only SSH forwards to an ephemeral IPv4 loopback
port. Do not run unreviewed code on a host with sensitive network access.

Smoke boots cloud-init, provisions packages and validates services. Migration
adds the production dry run, JSON plan, PTY confirmation when eligible,
live loopback clients, repeat, reboot, service restart and cold restoration.
Full (default) and recovery also run negative probes. Guest administration
uses throwaway keys and an open SSH channel through remediation. The
independent SSH probe uses a separate guest-local Ed25519 identity.
A hybrid exchange does not make host signatures, user keys or ECDSA
certificates post-quantum.

| Guest | Expected exercise |
| --- | --- |
| Debian 12 | OpenSSH 9.2 to signed Bookworm backports 10.0 with bundled evidence only. TLS remains classical. |
| Debian 13 and Ubuntu 26.04 | Installed hybrid capability, deliberately classical nginx configuration and SSH preference repair, strict SSH after rollback. |
| Ubuntu 24.04 | Legacy blocker. Verify unchanged packages and configuration. |

The Bookworm lab pin targets only the three OpenSSH packages in the same
release. The production path uses only the reviewed embedded records. The fixture
supplies negative tests for stale and conflicting administrator evidence.
Check it with `python3 linux/validate_evidence.py linux/tests/vm/bookworm-lab.json`.
If the archive changes, investigate and repeat isolated binary and handshake
probes before replacing it. Never extend dates to obtain a pass. Historical
snapshots outside the freshness window cannot authorize an installation.
Do not copy the fixture to a production host.

## Reports and recovery

```bash
state="$HOME/.local/state/pqc-acceptance"
ls -lt "$state/reports"
# Replace guest-ID with the directory printed by run.sh
python3 -m json.tool "$state/reports/guest-ID/result.json"
tar -C "$state/reports" -czf vm-review.tar.gz guest-ID
ls -l "$state/guest-ID"
qemu-img info --backing-chain "$state/guest-ID/case.img"
./linux/tests/vm/destroy.sh --all
```

Inspect private *.console files and powered-off disks locally only. Preserve
the entire backing chain together. Never upload keys, disks, seed data or
raw logs. Review the report archive before sharing. Cleanup only removes
unlocked, owner-marked guest directories. It retains reports. After an
untrappable termination check for live QEMU processes before cleanup.

Configuration rollback restores script-managed files. For package failures,
remove the obstruction, free disk space or wait for locks, inspect
`dpkg --audit`, review any pending configuration with the administrator,
then rerun the dry run and live checks. Never delete lock files or assume
configuration rollback can downgrade a package. The harness independently
boots another overlay from the powered-off provisioned baseline and checks
versions, configuration and marker absence. Debian 12 fault probes use
a small archive filesystem, a pre-unpack abort and a temporarily unusable
installed client on this separate overlay. This does not model power loss
halfway through dpkg. Deleted library detection uses a real extra nginx
process and a replaced private library copy.

The VM workflow runs on relevant feature-branch pushes. Manual selection
may require the workflow on the default branch. Jobs have an 80-minute
limit and upload only report directories for ten days. PASSED applies to
the selected scenario. EXPECTED_UNSUPPORTED verifies a negative case.
PARTIALLY_VERIFIED requires inspection of remaining gaps. FAILED and
INFRASTRUCTURE_BLOCKED fail the job. Treat unselected or unexecuted cases
as SKIPPED. Review proposals using the [APT guide](../../APT.md).

## Independent renewal

Run `./linux/tests/vm/run.sh --distro debian12 --scenario renewal` from a
clean checkout. This lab installs signed candidates inside a disposable VM
using apt-get independently of the production authorization path. Inspect
`proposed.json` and `result.json` together after a successful run. Only the
normal migration and full scenarios demonstrate production CLI authorization.
Follow the [review procedure](../../APT.md#reviewed-evidence-and-renewal).
