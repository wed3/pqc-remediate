# APT compatibility testing

I use [authenticated discovery](compatibility-discovery.md) to select package
experiments. I keep these observations separate from the CLI authorization
database. A successful install can be ordinary maintenance.

## Reproduction

On CachyOS I use an unprivileged account, Python with a virtual environment,
Docker with native architecture support, Git and the official distribution
keyrings. Discovery also needs apt-get, dpkg and gpgv. Where APT is unavailable
I run discovery in a disposable Debian environment with those tools and copy
the report out. I never run provision.sh or guest.py on my workstation.

```sh
python3 -m venv /tmp/lab-checks
. /tmp/lab-checks/bin/activate
python -m pip install jsonschema==4.23.0
python -B -m unittest discover -s tools/compatibility -v
python tools/discovery/discover.py --distro debian --release trixie --arch amd64 --keyrings ./keys --output discovery.json
python tools/compatibility/generate_scenarios.py --baseline services
python tools/compatibility/execute.py --baseline services --arch amd64 --output observations/services
python tools/compatibility/execute.py --baseline cloud --arch amd64 --vm --output observations/cloud
```

Use a clean checkout at the tested commit. The VM uses git archive HEAD.
Select by --scenario-id, --distro (e.g. debian13), --arch or --baseline.
The default runs every services scenario in the report. IDs bind the distribution,
architecture, release stock, transaction versions and hashes, and baseline.
Use separate output directories. Fixture, stale and failed discovery reports
are rejected. A control is generated once per release and architecture even
when there is no eligible upgrade.

## Baselines

* minimal starts with the distribution container without nginx. I add only
  the required test tools, nginx and SSH with recommendations disabled.
* services adds curl and CA certificates for a common service installation.
* previous pins the family under test to the signed release version and
  requests current supporting packages. This models a previous revision
  within a maintained family. It cannot establish security support for an old build.
* updated upgrades installed packages without removals, checks for remaining
  upgrades and runs configuration probes only.
* cloud records the official amd64 guest inventory before provisioning and
  again after adding instruments. The resulting probe runs on a modified
  image. The downloaded base stays untouched.

The first three reconstruct package states in disposable environments.
Only these labs may use release pins below an image's installed version.
The lab checks pins, installed inventory, native architecture, authenticated
main origins, candidate hashes, lifecycle, simulated changes, downloaded
archives and the complete installed delta. Only release, updates and security
sources are provisioned. Bookworm backports remain suspended. No distribution
mixing or production downgrade is permitted.

## Measurements

A uses original packages and the default loopback service profile. D runs
the remediated profile on those packages before any transaction. When SSH
offers SNTRUP without ML-KEM, the configured client prefers SNTRUP and keeps
classical fallback. The ML-KEM profile configures the server. B and C
repeat those respective profiles after installation. Each starts fresh
processes with separate profile files. Configuration controls record only A
and D. A restricted service profile separately models existing legacy settings.

I compare SSH and TLS independently. Each default needs a recognized group,
local availability and a successful forced handshake. Missing or unknown
measurements are inconclusive. Failed services and lost capabilities take
precedence over gains. When D provides the same gain as C, configuration
alone suffices. I distinguish a changed default from new support and an
SNTRUP to ML-KEM transition from first hybrid support. Strict enforcement
requires a previously working classical connection to be denied under the
explicit policy while an allowed hybrid succeeds. These are key exchange
measurements. Host signatures and certificates have separate properties.

Each JSON observation records the scenario, code digest, commit, workflow,
image, runtime, time window, status, limitations and available probe results.
See compatibility/schemas. Reports expire within 30 days. I treat all files
as untrusted, including structurally valid files. Only a measured package
gain with complete VM checks can count as a proposal for manual investigation.
No observation, cache hit or summary grants production authorization.

## Automation and virtual machines

The compatibility workflow runs incremental services checks weekly and all
baselines monthly. GitHub schedules require the workflow on the default branch.
Feature pushes exercise four native baselines on amd64 and arm64 plus Debian
13 amd64 services and cloud VMs. Monthly VM coverage extends to all configured
amd64 releases. Dispatch accepts a release, architecture, baseline, optional
scenario ID, incremental flag and VM option. Cloud requires VM mode. A weekly
cache hit only defers a recent matching native measurement. Image, signed
index digests, policy, scenario and measurement code must match. Use a full
run to eliminate cache influence. The report job aggregates per-shard files,
rejects conflicting identities and fails on an empty request. Counts include
repeated transactions across baselines and environments. Inspect the lab
artifacts and check annotations for diagnostics.

QEMU requires qemu-system-x86_64, qemu-img, xorriso, curl, tar and OpenSSH.
Check access to /dev/kvm and available disk space. The harness tests VM
creation and falls back to TCG. Allow extra time for software emulation.
Images are checked against HTTPS checksum manifests from the same provider.
Inspect ~/.local/state/pqc-acceptance/reports and the failure stage. Use
--keep-failed locally only when needed. Preserved guests can contain private keys.

The package VM holds an SSH session across installation, checks fresh login,
service health, mapped libraries and syntax, repeats exact targets and the
isolated profile, then cold boots and replays persisted files. It restores a
separate overlay from the provisioned snapshot. This does not undo a change
through the application. The separate VM acceptance workflow exercises the
actual CLI, including blocked cases, repeat application, reboot and applicable
configuration rollback. A green blocked case confirms refusal. Neither workflow
establishes universal interoperability or tests arm64 virtual machines.

Authenticated Actions metadata and job annotations may remain available
through gh api when signed artifact downloads return HTTP 403. In that case
I can verify job conclusions and reported metrics only. I cannot independently
verify the downloaded archive contents or digest.

## Endpoint interoperability

The separate Interoperability workflow starts disposable server containers for
Debian 12/13 and Ubuntu 22.04/24.04/26.04, then uses each release as an independent
client. It uses dedicated throwaway credentials and a dedicated Docker network
without host port mappings or bind mounts. Distribution-default, classical-only,
restricted and hybrid-only SSH listeners are measured independently with default,
classical, SNTRUP and ML-KEM client requests. Unsupported client algorithms are
explicit. Every successful SSH result requires authentication. Host and user
signatures are recorded separately from key exchange.

TLS 1.3 probes use nginx, OpenSSL, GnuTLS and curl with a dedicated lab CA. OpenSSL
and GnuTLS report their own negotiation information. curl proves a verified TLS
connection and HTTP response but its key-exchange group remains unmeasured.
Runtime mappings and image identities are recorded. These tests are amd64;
arm64 containers in the compatibility lab do not establish arm64 VM acceptance.
An arm64 VM harness would need native aarch64 QEMU/UEFI images and matching
firmware or explicitly labelled emulation. It is not implemented or claimed.

Apache, HAProxy and Caddy are optional lab endpoints when their distribution
packages are available. Missing packages and failed starts are labelled untested;
the lab does not add a third-party package repository. These services remain
read-only/manual in the product. Process mappings establish observed OpenSSL
libraries where present. Caddy build information records the Go version when
available, but absence of a mapped libssl does not itself prove a Go TLS
implementation. Its handshake must be checked independently; custom builds and
provider modules remain unverified.
