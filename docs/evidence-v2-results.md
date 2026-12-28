# Evidence verification measurements

These are development measurements from 28 December 2026 UTC. The complete
production promotion path is unfinished. No record is approved by these results.
The [protocol document](evidence-v2.md) lists the missing implementations and trust
assumptions. The production bundle, schema and standalone authorization logic
remain unchanged.

## Frozen experimental v0.1.4 checkpoint

Implementation checkpoint `4bfc1bf` passed
[CI 52368948775](https://github.com/wed3/pqc-remediate/actions/runs/52368948775):
353 tests, including mandatory real-signing integration tests. The sections below
retain earlier measurements; they do not imply complete candidate acceptance.

Manual [VM run 52363833241](https://github.com/wed3/pqc-remediate/actions/runs/52363833241)
failed as expected at runner-side request validation with
`ValueError: explicit nonsynthetic operator candidate request required`.
Its input declared `synthetic: true`; validation stopped execution before the
guest driver. This is a successful rejection check, not positive VM acceptance.

The later ordinary Ubuntu 22.04
[VM run 52362356744](https://github.com/wed3/pqc-remediate/actions/runs/52362356744)
passed with `EXPECTED_UNSUPPORTED`. Its result artifact digest matched independent
API metadata. Continuity and snapshot controls passed; package recovery and global
configuration rollback were explicitly skipped. No qualifying candidate package
installation or complete v2 reproduction was demonstrated.

Development is frozen. Complete controller orchestration, additional endpoint
provisioning, automated promotion, further synthetic infrastructure, ARM64 VM
acceptance and signed database distribution are deferred. Production
authorizations remain **zero**.

## Earlier development measurements

The previously pending full Ubuntu 22.04 VM run
[52214284320](https://github.com/wed3/pqc-remediate/actions/runs/52214284320)
at `94d86689ad8f52b59cba7f09d722c2afd17a0c96` completed successfully with
`EXPECTED_UNSUPPORTED`. Both returned artifact ZIP digests matched the independent
API metadata. Its 157-object v2 artifact recomputes SSH `already_capable` and TLS
`ordinary_maintenance`, with `incomplete_evidence` and zero proposals or
authorizations. It provides no candidate package installation acceptance.

The Linux-only APT container test-placement regression was fixed at `0af72c6` by
moving the cross-component synthetic consumer contract into the review suite.
[APT integration 52345879950](https://github.com/wed3/pqc-remediate/actions/runs/52345879950)
and [CI 52345879891](https://github.com/wed3/pqc-remediate/actions/runs/52345879891)
passed. The subsequent provisioning verifier checkpoint `ba62e39` also passed
[APT integration 52346719362](https://github.com/wed3/pqc-remediate/actions/runs/52346719362)
and [CI 52346719472](https://github.com/wed3/pqc-remediate/actions/runs/52346719472):
287 tests (Linux 82, discovery 12, compatibility 26, review 167), including the
real signed complete provisioning chain and signature creation-time regression.
These component checks do not establish complete Phase 2D acceptance.

The separate read-only v2 review job passed in
[52347801413](https://github.com/wed3/pqc-remediate/actions/runs/52347801413)
at `bb9a31ee4db3fac16310f9ec30dc76db5ecbeb82`. Its result artifact digest was
independently checked before inspecting its JSON. It reports one incomplete
observation, unverified feature-branch provenance, and zero proposals or
authorizations. This validates acquisition/reporting, without satisfying the
unfinished candidate execution or production acceptance requirements.

| Measurement | Source implementation | Run |
|---|---|---|
| Signed discovery, ten platform combinations | `48d91de7a81eb0355d4a86824613fa11ecaa1ea9` | [52206557433](https://github.com/wed3/pqc-remediate/actions/runs/52206557433) |
| Native four-state experiments, amd64 and arm64 | `2822c923ee47a890c8fd5722e90462519af20b3b` | [52207109548](https://github.com/wed3/pqc-remediate/actions/runs/52207109548) |
| Independent generic SSH/TLS endpoints | `48d91de7a81eb0355d4a86824613fa11ecaa1ea9` | [52206560227](https://github.com/wed3/pqc-remediate/actions/runs/52206560227) |
| Full Ubuntu 22.04 guest acceptance | `2822c923ee47a890c8fd5722e90462519af20b3b` | [52207111309](https://github.com/wed3/pqc-remediate/actions/runs/52207111309) |
| Earlier full guest and first raw v2 collection | `b366b4b399ca34dc14b0a3e7a8f39d1f87f3dda3` | [52205490269](https://github.com/wed3/pqc-remediate/actions/runs/52205490269) |
| Raw v2 collection smoke test | `48d91de7a81eb0355d4a86824613fa11ecaa1ea9` | [52206563128](https://github.com/wed3/pqc-remediate/actions/runs/52206563128) |
| Explicit library-resolution collection | `67c5d369ce3051f63c0c12d534dfc69b0f5bd88c` | [52208910871](https://github.com/wed3/pqc-remediate/actions/runs/52208910871) |
| CI, real signing and five-distribution client checks | `67c5d369ce3051f63c0c12d534dfc69b0f5bd88c` | [52208912100](https://github.com/wed3/pqc-remediate/actions/runs/52208912100) |
| APT integration | `67c5d369ce3051f63c0c12d534dfc69b0f5bd88c` | [52208912080](https://github.com/wed3/pqc-remediate/actions/runs/52208912080) |
| Read-only evidence review | `67c5d369ce3051f63c0c12d534dfc69b0f5bd88c` | [52208913447](https://github.com/wed3/pqc-remediate/actions/runs/52208913447) |
| Reproduction dry run | `67c5d369ce3051f63c0c12d534dfc69b0f5bd88c` | [52208916156](https://github.com/wed3/pqc-remediate/actions/runs/52208916156) |

## Discovery and causal results

All ten discovery archives matched their independent API digests and report
schemas. The five releases on two architectures produced 20 upgrade leads:
14 passed the existing maintenance policy and six were lifecycle-blocked.
Discovery alone established no tested capability or production authorization.
Bookworm backports remain suspended. The policy deadline remains 27 March 2027.

Fresh native experiment archives were separately acquired with API digest checks
and processed without extraction. The existing reviewer recomputed 20 distinct
v1 observations: ten already capable, four configuration-only and six
lifecycle-blocked. There were no invalid records, conflicts, package-dependent
gains, reproduction requests or production proposals. These v1 records retain
their original limitations and cannot become production eligible through v2.

The full Ubuntu guest result is `EXPECTED_UNSUPPORTED`: production package
remediation still refuses the ML-KEM gap. The explicit client-file utility
successfully authenticated with `sntrup761x25519-sha512@openssh.com`, required
confirmation, handled a declined prompt, repeated without rewriting, removed
its file on rollback and refused an explicit administrator restriction. Package
and server configuration hashes remained unchanged. These are client preference
controls for one isolated destination, not package authorization or universal
compatibility. The guest also passed session continuity, reboot, generic service
failure recovery and snapshot restoration. Package recovery was skipped; the
production CLI's global configuration rollback was not exercised by this
unsupported case. The explicit client-file removal was exercised.

## Interoperability

The five independent server environments and five client environments produced
25 pairs and 400 requested SSH cases: 233 authenticated, 107 refused negotiation
and 60 were unsupported client requests. All default SSH connections authenticated:
four used ML-KEM hybrids, sixteen SNTRUP hybrids and five classical Curve25519.
Host and user authentication signatures remained classical in these measurements.

OpenSSL/nginx negotiated X25519MLKEM768 in four pairs and X25519 in 21. GnuTLS
connected in all 25 pairs. Apache and HAProxy each had four ML-KEM and 21 X25519
results. Caddy had twenty measured X25519 results and five unavailable combinations.
These are generic current-build comparisons, not qualification of a particular
candidate transaction or a claim of post-quantum authentication.

## V2 and remaining verification

The first two downloaded raw v2 archives contained 119 and 128 supporting objects.
Their object digests validated, but full measurement verification remained
incomplete: ownership queries against `/lib` aliases lacked the independently
recorded physical-path relationship. The verifier retained that failure instead
of inferring missing proof. The subsequent collector archive from run 52208910871 contained 155 supporting
objects, including explicit resolution and ownership commands. Inspection also
identified nginx's ordinary anonymous `/dev/zero (deleted)` mapping. The runtime
verifier now distinguishes that mapping from a deleted SSL/crypto library, which
still blocks verification. Replaying the retained raw archive with this correction
recomputed all four states: SSH already capable and TLS ordinary maintenance.
The record remains `incomplete_evidence`, with zero proposals and authorizations.
Operational acceptance and production provenance are not inferred from this result.
Complete archive proof for unchanged runtime libraries and provisioning is also
still missing from the measured artifacts; declared transaction archive checks
do not substitute for it. The reviewer now supports a separate complete
provisioning archive object and checks historical validity at its bound guest
measurement time. Synthetic regressions exercise this verifier; the real control
collector has not supplied this object and no measured result gains eligibility.

Development refs remain untrusted for production provenance. The structural
reproduction tests use synthetic fixtures and verify exact bindings, copies,
retries and conflicts. No genuine qualifying candidate needed reproduction, and
no real v2 package reproduction was established. The two guest control runs are
not independent reproduction of an identical candidate implementation.

At the frozen checkpoint, synthetic tests cover the complete logical verification
path: archive collection against fixture transport, actual gpg/gpgv in CI, raw
measurements, resolver closure, recovery and endpoint checks, separately generated
reproduction, independent API fixtures, production-schema projection and the
unchanged consumer using mocked APT/service actors. Changed, missing, expired,
conflicting and relabelled synthetic evidence is rejected. Complete synthetic
evidence remains test-only, with no proposals or human-review eligibility.
These tests establish no real privileged installation or genuine production
positive path. Production authorizations: **zero**.

The client utility's authenticated file-creation acceptance here is amd64. Native
arm64 containers were used for the separate v1 experiments; arm64 VM acceptance
and candidate-specific v2 endpoint qualification remain unverified.


The final full guest run at implementation `802d0ad576ea269eb4bb76551dc81580233b7108`
([52210713967](https://github.com/wed3/pqc-remediate/actions/runs/52210713967)) also
passed with `EXPECTED_UNSUPPORTED`. Its v2 artifact `18017002152` contained 160
supporting objects and recomputed SSH already capable/TLS ordinary maintenance.
The client-file and recovery controls passed again; no package authorization or
complete production package acceptance was established. Later output-path guards
are separately covered by unit and container checks.
