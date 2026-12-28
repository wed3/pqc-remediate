# Evidence protocol v2

I keep observations separate from installation authority. Version 1 remains
readable by the existing reviewer and cannot acquire missing measurements by
conversion. Version 2 is a separate protocol; adding fields to v1 does not opt in.
The production bundle and standalone authorization rules remain unchanged.

Phase 2D development is frozen for experimental v0.1.4 prerelease preparation.
The implemented components below are experimental review and disposable-guest
tools. Production authorizations remain **zero**.

## Trust boundaries

An observation is an untrusted manifest, not a set of accepted conclusions.
Content hashes detect substitution; they do not authenticate who measured it.
Supporting objects are immutable SHA256-addressed bytes. Readers accept bounded
regular files only, never execute imported code and never load imported keys.
Canonical JSON uses sorted keys, ASCII escapes, compact separators and no floats.
Duplicate keys, nonfinite values and unknown manifest fields are rejected.

Repository verification uses distribution tools with a reviewer-selected installed
keyring and an independently maintained signer fingerprint allowlist. The signed
Release binds suite, codename, origin, architecture and index hashes; the index
binds exact package versions, architectures, sizes and archive hashes. This is
independent of a manifest's authentication claims. Historical validity at the
measurement time is separate from current metadata validity and current security
maintenance. A valid signature never extends maintenance or policy deadlines.
Resolver completeness additionally requires an independently repeated resolver;
an archive list alone cannot prove closure.

GitHub API metadata must bind repository, workflow definition, source commit,
run, attempt, job and artifact digest. Imported API responses cannot authenticate
themselves. Feature branch measurements remain development results. Shared
GitHub infrastructure is a residual trust assumption even across separate runs.

Guest evidence must bind the official image digest, provisioned guest identity,
initial inventory, configuration, runtime libraries and exact transaction.
A/B/C/D outcomes must be recomputed from authenticated measurement records.
Health, session continuity, fresh authentication, actual CLI confirmation,
repetition, reboot, rollback, failure recovery and snapshot restoration require
observed execution records. Boolean assertions cannot fill missing proof.
Independent endpoints and a separate provisioned guest on a separate workflow
execution are required. Retries, relabelled copies and shared source artifacts
are not independent reproduction. Conflicting results block review.

The production CLI may exercise a candidate only in a disposable guest with
explicit administrator-installed lab evidence using the existing mechanism.
That temporary authorization is not production eligibility. No production flag,
environment variable or trusted-bundle change may bypass authorization.
Synthetic fixtures are confined to tests and rejected by production preparation.

A deterministic proposed record must pass the actual production validator.
Eligibility for human review is separate from approval. Automated writing stays
disabled. A human-reviewed code change remains necessary to authorize production.
Missing verifiers must remain explicit blockers, including when all supplied
hashes are correct. Zero proposals is a valid result.

## Implementation audit

The existing lab `evidence.validate` and review `inspect` both validate v1 schemas;
the latter adds provenance and current lifecycle checks. Reuse their classifier,
policy and bounded input utilities where their trust assumptions apply. The
standalone planner independently validates administrator records without a
jsonschema runtime dependency; `linux/validate_evidence.py` is its development
preflight, not a substitute for planner acceptance. The discovery repository
reader already verifies signed indexes but does not retain a complete archive
chain or constrain individual signing fingerprints. V1 `promotion_gaps` is
intentionally permanent. Its positive review state is unreachable and must stay
so for historical inputs. V2 readiness must depend on independent verifiers,
not changing those strings or accepting new self-reported flags.

## Implementation status

The protocol boundary was documented before implementation. The strict manifest,
content-addressed reader and retained InRelease/Packages/archive verifier are
implemented in `tools/review/v2/`. Run the data-only reviewer with:

```sh
python3 -B tools/review/review_v2.py --manifest observation.json \
  --objects objects/ --output review-v2.json
```

Supporting files use their lowercase SHA256 as their complete filename. The
manifest schema is `compatibility/evidence-v2.schema.json`. JSON supporting
objects use canonical serialization. The reviewer accepts explicit `--signer`
primary fingerprints from independent administrator review; never take these
from an observation. Without them, signed-origin verification stays missing.
The installed keyring path comes from repository policy, never imported data.
The origin verifier consumes retained clear-signed InRelease and uncompressed
Packages. The archive collector can fetch signed Packages.xz, verify compressed
and uncompressed identities, and retain the uncompressed index. Detached Release
signatures are not supported.
Security eligibility is recomputed using the existing conservative policy;
unknown dependencies remain blocked. Offline review does not retrieve repository
archives; the explicit collector performs official HTTPS acquisition separately.

The CLI emits deterministic JSON with explicit missing checks. Integrity alone
leaves `incomplete_evidence`; expired records become `expired_evidence`. Invalid
proof becomes `invalid_evidence`; failed current eligibility becomes
`blocked_security_lifecycle`. Correct hashes and forged result objects cannot
produce readiness. These are infrastructure checks, not measured acceptance.
No v2 observation is currently production eligible. Complete guest capture and
independent reproduction remain unfinished, despite implemented component
verifiers. Bookworm backports stay suspended and the policy
review deadline stays 27 March 2027.

## Raw control collection

The VM acceptance workflow has an explicit `collect_v2` input. It records the
actual Actions job ID in a separate read-only API step, then drops API credentials
before starting the guest driver. Only the designated guest with its generated
DMI identity and `/opt/pqc` working directory can run `v2.collect`. The controller
binds the official image URL and a SHA256 of its downloaded bytes in addition to
the existing official HTTPS checksum verification. No host package manager or
host SSH configuration is involved.

This collector currently measures repeated original-configuration controls,
without a package transaction or configuration intervention. It does not convert
old observations or claim a four-state causal improvement. It records real command
exit codes and bounded stdout/stderr for inventory, algorithm queries, effective
policy, SSH authentication, verified TLS requests and runtime ownership. Private
keys and credential files are never supporting objects. Unsupported commands and
failed ownership lookups retain their failures. Acceptance requirements that this
collector does not measure are explicit `unmeasured` supporting objects.

The controller checks the returned ZIP with the bounded bundle reader and writes
only a fixed manifest filename and digest-named objects into a new artifact
directory. The separate `evidence-v2-DISTRO` artifact contains those data files,
not code. Download the original ZIP using its numeric artifact ID as its filename:

```sh
python3 -B tools/review/review_v2.py --bundle ARTIFACT_ID.zip \
  --output review-v2.json --verify-github
```

Development branch artifacts remain untrusted. Authenticity checks require the
fixed repository, successful trusted-main run and jobs, exact attempt, measurement
job, execution interval, workflow, source-code digest and API archive digest. A
matching local hash cannot replace these API checks.

## Supporting command records and causal review

A command object contains only `schema=2`, `kind=command`, `experiment`,
`operation`, `argv`, `started`, `completed`, `exit`, `stdout` and `stderr`.
The reviewer never executes `argv`. Operations bind command families and raw
records to the guest and observation interval. Each state object names its phase,
configuration object, inventory command, SSH/TLS measurements and runtime proof.
Four-state parsing checks measured inventories against original/updated packages
and checks configuration equivalence at both package versions. The existing
classifier is reused with independent SSH and TLS outcomes. Successful SSH needs
host-key checking, authentication, exit success and the fixed application marker.
Successful TLS needs certificate and hostname verification, the negotiated group
and HTTP application success. Unsupported formats remain inconclusive.

Runtime checks compare linked SSL/crypto libraries, package ownership and live
service mappings with the full measured inventory. Missing, unmanaged, ambiguous
or deleted mappings fail. These records are claims until provenance is verified;
they are not independent proof against a compromised runner or measurement code.
The current parser is conservative about distribution path aliases and OpenSSL
group-list formats; original raw bytes remain available for later review.

## Reproduction matching

```sh
python3 -B tools/review/review_v2.py --bundle ORIGINAL_ID.zip \
  --reproduction-bundle REPRODUCTION_ID.zip --output matched.json --verify-github
```

The source digest link, source implementation, policy, distribution, architecture,
baseline, image, starting inventory, exact candidate and baseline archives,
dependency closure and signed metadata must match. Reproduction needs a later
separate workflow run and a different provisioned guest. Copies of command/state
objects, retries and copies of the same artifact cannot qualify. Recomputed
outcomes and runtime relationships must agree; contradictions remain visible.
Both artifacts require independent provenance. A matching independent claim is
still separate from operational acceptance, resolver replay and human review.
Synthetic fixtures never authorize production preparation.

## Remaining implementation limits

There is no automatic approval or evidence writer. Real archive collection now
retains exact starting packages, unchanged runtime libraries, candidate archives
and independently resolved dependencies when the required versions are available
in authenticated indexes. Missing historical versions are refused, never replaced.
Current maintenance policy remains conservative for every package.

The candidate actor executes the existing CLI only in a designated disposable
guest using explicit operator-supplied administrator lab records. It collects
refusal, confirmation, package failure, apply, repeat and service recovery records.
Synthetic requests are refused before guest launch. Session phase primitives and
strict lifecycle and candidate-specific nine-pair endpoint verifiers exist, but
the controller does not yet assemble a complete capture or provision those
independent endpoints. The reproduction launcher pins the source implementation,
image and starting inventory; the current driver returns an incomplete execution
capsule, not successful full v2 reproduction.

Synthetic tests exercise the complete logical verification path, including real
archive collection against fixture transport, real signing in CI, independent
provenance API fixtures, reproduction checks, record projection and the unchanged
consumer with mocked APT and service actors. Passing synthetic checks returns
`complete_test_evidence`, empty proposals and no authorization. It does not grant
human-review eligibility or demonstrate a real privileged package installation.

Complete guest-controller orchestration, additional independent endpoint
provisioning, full automated evidence promotion, further synthetic infrastructure,
ARM64 VM acceptance and signed database distribution are intentionally deferred
from experimental v0.1.4. Incomplete paths remain blocked. No genuine qualifying
transaction or production authorization is established. The absence of a genuine
candidate is separate from these implementation limits.

Retained-origin verification currently requires baseline and candidate archives
to be present in retained authenticated indexes. The optional
`environment.provisioning` object adds complete starting-inventory archive
coverage. It names the guest, image, provisioning interval, raw complete inventory
command and one archive descriptor per installed package. Its interval must be
inside the workflow observation and precede the state measurements. Changed
baseline archives must match those retained at provisioning exactly. A missing
package, filtered inventory, substituted image or undeclared object fails closed.

With this object, a separate historical and current snapshot of each suite may
coexist; duplicate suites within either phase remain invalid. Historical metadata
must have been valid at the measured provisioning time, and the signature must
already have existed. Candidate metadata must be valid at candidate measurement
and current review. Expired baseline metadata does not authorize a candidate
installation. Current lifecycle eligibility is checked separately for candidates
and unchanged packages. This does not prove the build time of packages already
inside an image or accept an arbitrary historical timestamp for them. Official
image/provisioning attestation remains a separate blocker.

The default control collector does not invoke the complete archive collector.
Existing control artifacts therefore still lack this proof. The current
4096-object/256-MiB bundle limits, with 64 MiB per object, stay enforced; larger
inventories cannot qualify by omitting archives.
The signing test generates an ephemeral synthetic key in CI; it is skipped only
when the local sandbox cannot start gpg-agent and is mandatory in CI.


## Independent transaction records

Package observations must name explicit `transaction.requested` primary targets
separately from the complete archive/dependency closure. A separate `apt-get -s`
record requests only those primary targets at exact versions. The verifier
reconstructs every resolver change, architecture and starting version and compares
the complete closure with the signed archive identities. It rejects removals,
additional dependencies, duplicates, wrong inventories and non-upgrades. Actual
before/after inventory command records independently bind the installed delta.
Distribution version ordering uses `dpkg --compare-versions`; this step must run
in a disposable Debian/Ubuntu review environment when developing on CachyOS.
No package manager is installed on the development host.

## Consolidated lifecycle review

The separate read-only set reviewer recomputes each bundle review before grouping
equivalent experiments and reporting contradictory outcomes:

```sh
python3 -B tools/review/review_v2_set.py --bundle FIRST_ID.zip \
  --bundle SECOND_ID.zip --output review-set.json --verify-github
```

Conflicts remain visible across measurement source revisions when the bound
environment, inventory, transaction and repository bytes agree. Different source
code cannot qualify as exact independent reproduction, and does not silently
erase an earlier contradiction.

Optional `--restrictions FILE` accepts a separate local reviewer decision file.
It is never loaded from an observation or acquired artifact. The file contains
`schema: 2`, `kind: "local_review_restrictions"`, the current `policy` digest,
integer `reviewed` and `review_until` times, and a `decisions` array. Review must
be current and at most 90 days long. Decisions name exact observation digests
with `action: "suspend"` or `"withdraw"`; `"revoke_source"` instead names an
exact source `commit`. They restrict reports without changing historical
measurements, expiry, distribution policy or production evidence.

`"supersede"` additionally names a supplied nonblocked `replacement` observation
digest. It records an explicit retirement, without claiming the replacement is
equivalent or safer. `"supersede_version"` also requires independently verified
current replacement origins, the same distribution/architecture/baseline/primary
requests/changed closure and strictly advancing versions without downgrades,
using distribution version ordering. Self references and cycles are rejected.
Missing replacement evidence cannot silently retire a report.

Conflicts, invalidity, expiry and security lifecycle blocks remain visible even
under administrative retirement. Every restriction is retained separately from
the historical review state. These files contain no approval action. No set
review can extend evidence expiry or emit production authorization or proposals.

The Evidence review workflow runs a separate v2 read-only job on its existing
schedule and after successful main VM acceptance runs. Manual `v2_run` selects a
particular raw v2 run and skips the legacy job. Without a selection the v2 job
checks the ten most recent successful main VM runs and explicitly reports if
none has raw observations. It never substitutes legacy observations. Fixed-name
artifacts are acquired as opaque bytes and verified against independent API size
and digest metadata before the bounded reviewer opens them. Source/run/job/ref
provenance is checked separately. Feature artifacts remain development data.

An optional repository variable `PQC_REVIEW_SIGNERS` contains independently
reviewed primary distribution signing fingerprints, separated by whitespace.
An empty variable leaves origin verification missing. Neither artifacts nor
discovery output can populate it. The workflow has only read permissions, checks
out its own workflow source and emits consolidated states and an acquisition
receipt. It does not install evidence, execute candidates, launch reproduction,
create PRs or distribute a compatibility database. These later lifecycle steps
remain outstanding.

Synthetic tests exercise that parser and reproduction matching. Candidate guest
execution and collection of these resolver records are still outstanding; supplied
raw transcripts remain untrusted until their provenance is verified. Controls
with no transaction have no primary requests and cannot propose a package upgrade.
V2 labels first demonstrated hybrid capability as `first_hybrid_capability`;
v1 labels and records remain unchanged. This does not claim post-quantum
signatures or first availability of every possible post-quantum algorithm.

## Local development

On CachyOS I run the tests that do not require a distribution package manager:

```sh
python3 -B -m unittest discover -s linux/tests
python3 -B -m unittest discover -s tools/review
python3 -B -m unittest discover -s tools/compatibility
python3 linux/validate_evidence.py
```

The discovery suite uses `dpkg --compare-versions`; run it in Actions or a
disposable distribution guest. The complete offline wrapper also needs
ShellCheck. Workflow syntax is checked in CI using immutable actionlint source.
The signing integration tests require a working ephemeral gpg-agent; the local
sandbox cannot start it, so CI requires those tests without the local skip.
No APT/dpkg installation, host SSH edits or privileged host operations are needed.

Library aliases require actual `readlink -f` command records followed by ownership
queries against the resolved paths. The verifier does not infer `/lib` to
`/usr/lib` relationships from path spelling. Existing records without the required
resolution proof remain incomplete. The client integration test covers stock
Debian 12/13 and Ubuntu 22.04/24.04/26.04 in disposable containers, preserving
already preferred hybrids and requiring explicit consent for a separate file.
