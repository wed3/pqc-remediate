# Offline observation review

I review lab observations separately from administrator evidence. Nothing in this
review path edits the standalone CLI, bundled records or production permissions.

```sh
python3 -B tools/review/review.py --input observations/ --output review/
python3 -B tools/review/review.py --input 17999163397.zip --output review-api/ --verify-github
python3 -B -m unittest discover -s tools/review -v
```

Use a fresh output directory. Python 3.11+ and jsonschema are required. The default
is offline; `--now UNIX_SECONDS` makes replay deterministic. JSON and concise
Markdown preserve verification gaps. Imported code is never executed. Inputs and
outputs must be separate. ZIPs are read without extraction. Symlinks, special
files, unsafe or duplicate paths, duplicate keys, nonfinite numbers and excessive
size, depth, entry count or expansion are rejected. Limits are 512 entries,
2 MiB per file, 64 MiB total and 100:1 compression. Keep inputs in a private
workspace without concurrent writers.

## Findings and trust

The reviewer reuses the lab schema, validator and four-state classifier. A is
original packages, B packages alone, C packages and configuration, and D
configuration alone. SSH and TLS are independent. A gain available in D is
configuration-only. Unknown results cannot establish improvement. Regressions,
conflicts, expiry and lifecycle blocks prevent promotion. Identical content is
counted once; changed run IDs do not establish independent corroboration. A new
timestamp does not silently supersede a contradictory report. Supersession
requires a future explicit trusted review decision.

Offline hashes bind content, not origin. Optional verification reads the fixed
`wed3/pqc-remediate` repository through authenticated `gh api`. Name downloaded
ZIPs with their artifact ID. Verification binds archive SHA-256, repository,
workflow path, successful run and jobs, commit, run attempt and trusted `main`
ref. Missing metadata, inaccessible archives, failed jobs and development refs
remain unverified. Imported metadata files cannot substitute for API reads.

The current v1 measurement protocol lacks complete dependency archive evidence,
independent client/server acceptance and production CLI recovery acceptance.
It also lacks run-attempt identity in historical records. Package gains therefore
remain awaiting reproduction, even with matching measurements on separate runs.
Readiness is deliberately unreachable until these gaps are implemented and
verified. Reboot, snapshot restore, copied reports and repeated jobs do not prove
fresh independent reproduction. Synthetic positives exist only in tests.

The lifecycle policy still expires on **27 March 2027**. Review it against vendor
sources before then; a successful compatibility run cannot extend it. Bookworm
backports remain suspended. Ordinary vendor maintenance should continue even
when it invalidates a compatibility match.

## Rechecked historical measurement

On 27 December 2026, the Ubuntu 22.04 amd64 archive from
[run 52168565241](https://github.com/wed3/pqc-remediate/actions/runs/52168565241)
was still downloadable. Artifact `17999163397` matched API digest
`6d520a176c645298fe3e4d2c04bb98234dfdafcb8da0f49b58f2e91e766345b1`.
Its seven unique records recomputed as SSH configuration-only and TLS ordinary
maintenance, with zero proposals. This was an offline re-review of existing
measurements at `954c5603a70b29291733debd2065e76aefc38eb3`, not a new lab run
or verification of the claimed twelve independent experiments. Provenance
remains incomplete. No production SSH remediation was authorized by this review.

## Review automation

The Evidence review workflow accepts a manual compatibility run ID, checks weekly,
and follows successful compatibility runs on main. Workflow-run events from forks
and development refs are ignored. The checkout uses the immutable workflow-definition
SHA from main for workflow-run events; manual development tests use their selected
workflow commit. Actions are pinned
to immutable revisions. Acquisition verifies opaque ZIP sizes and API digests
before processing. Metadata reads are bounded and time limited. Credentials are
absent from offline review and never saved in artifacts.

The job has only contents/read and actions/read. There is no writer job and no
pull-requests/write, actions/write or contents/write permission. Preparation
recomputes original records, stages at most two unique exact-transaction requests,
and emits a PR preview only in dry-run mode. Empty, copied, unverified and synthetic
results cannot create a proposal. Enabling a future writer requires separate
trusted code and permission review, strict request validation and independent
reproduction; importing an artifact must never grant a write capability. No
workflow automatically approves, merges, publishes or changes the evidence bundle.
A missing read permission, expired archive or rejected input fails the job visibly
and leaves a fixed unavailable-review JSON/Markdown report and job summary when
artifact storage is available. It contains no imported content or credentials;
existing offline findings remain usable. Schedules take effect only on the default branch. APT integration push checks
are limited to Linux, compatibility and their workflow files; pull requests and
manual dispatch retain full integration coverage. Pure review/docs changes still
run the offline suite without repeating unrelated package installations.

Independent reproduction is available through the Evidence reproduction workflow.
Its default is dry-run. An explicit execute request selects at most two verified
promising amd64 transactions, performs fresh signed discovery and refuses any
change in exact transaction, dependency hashes or starting inventory. It runs
fixed repository VM code in a separate Actions run, without forwarding API
credentials to guests. No imported scenario is executed. Current zero-gain
observations produce no VMs. Independent reproduction and CLI recovery remain
requirements for promotion. The development reviewer has a bounded feature-push
trigger because GitHub cannot dispatch a new workflow before it reaches main.

Reacquisition of the ten retained per-platform archives from run 52168565241
verified every API archive digest. The 73 source records represent 72 distinct
reports after collapsing one timestamp-only repeated lifecycle refusal: 20
lifecycle-blocked, 38 already capable, 14 configuration-only and zero proposals.
A copied result with a changed run/time label remains one report; the earliest
expiry is retained. These are historical results, not new experiments. The
reviewer recognizes the explicitly recorded v0.1.2 measurement-code digest for
historical validation; this does not establish provenance or extend lifecycle.

The JSON review includes A/B/C/D defaults, exact changed versions and hashes,
clock/lifecycle checks and explicit missing verification for original archives,
signed origin, runtime ownership, service health, continuity, reboot, idempotency
and recovery. A consistent claim is labelled as a claim. Use `--supersede SHA256`
only to record an explicit local retirement of a valid exact report. This cannot
override an invalid record, conflict, expiry or lifecycle block, and never grants
trust. The original input remains intact. ZIP input supports stored/deflated
members only; directory traversal and ZIP directory allocation are bounded before
payload decoding.

The 27 December 2026 policy recheck retained the 27 March 2027 review deadline.
[Debian Backports](https://backports.debian.org/Instructions/) still gives
9 August 2026 as the Bookworm update deadline, and the
[LTS FAQ](https://wiki.debian.org/LTS/FAQ) excludes backports maintenance.
[Debian releases](https://www.debian.org/releases/) and
[Ubuntu's release cycle](https://ubuntu.com/about/release-cycle) describe release
coverage, not proof that every package/build is maintained. No policy dates,
package exceptions or administrator authorizations were extended.

A reproduction request also binds the complete observed starting package inventory.
The fresh VM must match it before a transaction is run. Changed image contents or
supporting packages cause refusal, even when a subset of requested versions still
matches. Reproduction records bind their source run and a new disposable guest
identity. The reviewer checks the dedicated reproduction workflow independently,
and distinguishes a matching separate VM run from a relabelled copy. A matching
repeat still cannot fill missing original-archive or production recovery evidence.

The [measured results](compatibility-results.md) combine the retained dataset and
five new cloud controls: 78 source records, 77 distinct reports, one relabelled
copy, 21 lifecycle blocks, 41 already capable reports, 15 configuration-only
reports and zero proposals. API verification still leaves all development and
historical observations untrusted. A matching hash or a green development run is
not production authorization.
