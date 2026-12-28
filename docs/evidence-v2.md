# Evidence protocol v2

I keep observations separate from installation authority. Version 1 remains
readable by the existing reviewer and cannot acquire missing measurements by
conversion. Version 2 is a separate protocol; adding fields to v1 does not opt in.
The production bundle and standalone authorization rules remain unchanged.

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
Only retained clear-signed InRelease and uncompressed Packages are supported
currently. Detached Release signatures and compressed indexes are not accepted.
Security eligibility is recomputed using the existing conservative policy;
unknown dependencies remain blocked. No remote retrieval occurs.

The CLI emits deterministic JSON with explicit missing checks. Integrity alone
leaves `incomplete_evidence`; expired records become `expired_evidence`. Invalid
proof becomes `invalid_evidence`; failed current eligibility becomes
`blocked_security_lifecycle`. Correct hashes and forged result objects cannot
produce readiness. These are infrastructure checks, not measured acceptance.
No v2 observation is currently production eligible. Guest acceptance, independent
provenance, resolver replay, reproduction and promotion need separate verification
before any readiness claim. Bookworm backports stay suspended and the policy
review deadline stays 27 March 2027.
