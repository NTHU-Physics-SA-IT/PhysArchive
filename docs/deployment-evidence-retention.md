# Deployment evidence retention and offline recovery

**Scope.** The public PhysArchive repository uses private S3 for automatic
test capture and a [local vault](#local-vault-operator-procedure) for
operator-controlled offline recovery. These paths serve different purposes.
Archiving neither activates a release nor authorizes rollback.
[Production deployment](production-deployment.md) governs those decisions.

## S3 test archive

Use only `physarchive-evidence-test-<account>-ap-east-2` in Taipei
(`ap-east-2`) for this integration. Replace `<account>` locally with the
intended AWS account ID. Confirm the owner before use. The test bucket needs
Block Public Access, bucket-owner-enforced object ownership, versioning,
SSE-S3, Object Lock and a **seven-day GOVERNANCE** default. Require TLS
and conditional single-object writes with `If-None-Match: *`. Deny deletes,
governance bypass, custom retention on upload and automatic expiry. Restrict
the source and proof prefixes to their respective writers.

Object Lock protects individual versions. Conditional writes also prevent a
new current version from concealing an earlier object at the same key.
Governance protection can be bypassed by sufficiently privileged operators
if policy allows it. Once a version's retention expires, the lock no longer
protects it. The test policy continues to restrict deletion and there is no
automatic cleanup. Review ongoing storage costs. This test does not satisfy
the [production retention proposal](#minimum-retention-and-disposal).

### AWS and GitHub handoff

Have a separately authorized administrator confirm the bucket controls, IAM
provider, role trusts and policies. Set the four Actions **repository
variables** below using the same account. Keep AWS keys and personal CLI
sessions off the runner. The roles require no list, delete, retention change
or bucket administration permissions.

| Variable | Exact value | Scope under `evidence/v1/` |
| --- | --- | --- |
| `PHYSARCHIVE_EVIDENCE_BUCKET` | `physarchive-evidence-test-<account>-ap-east-2` | Bucket name without a URI scheme |
| `PHYSARCHIVE_EVIDENCE_SOURCE_ROLE_ARN` | `arn:aws:iam::<account>:role/PhysArchiveEvidenceSourceWriter` | `s3:PutObject` on `source/*` |
| `PHYSARCHIVE_EVIDENCE_ROLE_ARN` | `arn:aws:iam::<account>:role/PhysArchiveEvidenceWriter` | `s3:PutObject` on `proof/*` |
| `PHYSARCHIVE_EVIDENCE_VERIFIER_ROLE_ARN` | `arn:aws:iam::<account>:role/PhysArchiveEvidenceVerifier` | `s3:GetObject` and `s3:GetObjectRetention` on `*` |

Limit each grant to this test bucket, the expected resource account,
`ap-east-2` and secure transport. Require the literal `*` value of
`s3:if-none-match` for each writer. The verifier reads current objects only.
An independently authorized reader handles historical versions.

Each trust grants only `sts:AssumeRoleWithWebIdentity` to the same account's
`https://token.actions.githubusercontent.com` provider. Use exact equality
for `aud=sts.amazonaws.com`, `ref=refs/heads/main`, `repository_id` and
`repository_owner_id`. Obtain the immutable IDs and subject prefix from
GitHub's current repository and OIDC settings. The expected prefix is
`repo:NTHU-Physics-SA-IT@<owner-id>/PhysArchive@<repository-id>`.
Append the matching suffix below. Require the caller's `workflow` name and
the full reusable `job_workflow_ref` in the same trust.

| Role | Subject suffix | Caller | Reusable workflow reference |
| --- | --- | --- | --- |
| Source writer | `:environment:production-candidate` | `CI/CD Pipeline` | `NTHU-Physics-SA-IT/PhysArchive/.github/workflows/deploy.yml@refs/heads/main` |
| Proof writer and verifier | `:ref:refs/heads/main` | `Archive deployment evidence` | `NTHU-Physics-SA-IT/PhysArchive/.github/workflows/publish-deployment-evidence.yml@refs/heads/main` |

Also require `environment=production-candidate` for the source writer.
Restrict that Environment to protected `main`. Keep the archive job outside
deployment Environments and free of SSH credentials. Grant `id-token: write`
only to the jobs that need the 15-minute AWS sessions. The archive workflow
has read access to repository contents and Actions. It verifies the source
event, repository, workflow, branch and success before processing evidence.
The proof writer and verifier run in the same job. Their separate session
permissions do not constitute independent review.

### Check an archive

1. Follow [automatic evidence capture](runbooks/production-candidate-preparation.md#automatic-evidence-capture).
   Record the exact successful main push SHA, **source** run ID and attempt.
   Never use the archive workflow's own run number as an object key.
2. Resolve the five private objects below with
   `<identity> = <full-sha>/<source-run-id>/<source-attempt>`.
   The [collector](../scripts/ci/archive_deployment_evidence.py) verifies the
   source package against the receipt and rechecks the proof against
   `commit.pack` in an isolated repository. It publishes the outer inventory
   last, after checking every payload. The proof ZIP has its own separate
   ten-member [format](deployment-evidence-format.md#original-candidate-proof).
3. Use an authorized reader to compare the returned version, SHA-256,
   length, AES256 encryption, Governance mode and retention deadline to
   the [transport checks](../scripts/ci/deployment_s3.py). For a test version
   expect at least seven days from creation. Verify every file against the
   outer inventory in a new private directory. Keep object versions, source
   identity and reviewed hashes together outside the publisher's control.
   Run the [offline checks](deployment-evidence-format.md#local-checks) with
   the independently approved proof digest. Keep the evidence pending if
   that digest is unavailable.

| Key below `evidence/v1/` | Purpose |
| --- | --- |
| `source/<identity>/candidate.tar.gz` | Exact compressed bytes staged before SSH |
| `proof/<identity>/proof.zip` | Verified v1 candidate proof |
| `proof/<identity>/proof.zip.sha256` | Transfer checksum only |
| `proof/<identity>/commit.pack` | Release commit and its tree for isolated verification |
| `proof/<identity>/SHA256SUMS` | Checksums for the four files above |

### Archive failures

- **OIDC denied.** Compare the caller, reusable path, branch, environment,
  immutable subject, audience, account and repository variables to the
  approved settings. Check the caller's job permissions. Never print a JWT
  or relax trust to a wildcard.
- **Source upload failed or collided.** Stop before SSH. The source writer
  has no read access. Preserve existing objects and inspect them separately.
  A new source attempt has its own keys. V1 rejects host candidates created
  by another run or attempt.
- **Proof incomplete.** Check the two GitHub artifact digests and expiration,
  the receipt's package digest, the source attempt and the lock metadata.
  A missing inventory or failed final readback leaves publication unresolved.
  A separately approved archive retry against the same source can accept an
  existing proof object only after matching verifier readback. Never replace
  a conflicting key. Preserve partial evidence for investigation.

## Local vault operator procedure

Use reviewed code, Python 3.11 and Git. Use a private Unix filesystem outside
the checkout with local file locking, hard links, fsync and owner permissions.
The CLI uses no network, registry, SSH keys or production credentials.
The storage root must be a new directory under an existing trusted parent.
Disable shared sync access. Copy only to approved, independently administered
encrypted storage. The vault does not itself encrypt files.

1. Create a new vault once. The initial checkpoint is 64 zeroes. Keep every
   subsequent returned `head` digest in a separately protected log, indexed
   by sequence and source identity. Always use the most recent trusted head.
   Never infer it from the directory being verified.
2. Obtain the original package and proof ZIP described in the
   [candidate runbook](runbooks/production-candidate-preparation.md#automatic-evidence-capture).
   Check their transfer hashes. Use the independently reviewed digest of
   `proof.zip` for admission. The writer's own sidecar cannot grant approval.
   The trusted checkout used for admission must contain the exact commit.
3. Deposit and read back. Record the new checkpoint before any subsequent
   operation. Preserve the reader version, dependencies and policy alongside
   the independent checkpoint. Reject unexpected changes in code or identity.

```sh
reader=scripts/ci/deployment_vault.py
python3.11 -I -B "$reader" --store "$VAULT" init
python3.11 -I -B "$reader" --store "$VAULT" deposit --head "$PREVIOUS_HEAD" \
  --release-sha "$SHA" --run-id "$SOURCE_RUN_ID" --attempt "$ATTEMPT" \
  --proof "$PROOF" --archive "$ORIGINAL_PACKAGE" --expected-sha256 "$APPROVED_PIN"
python3.11 -I -B "$reader" --store "$VAULT" audit --head "$NEW_HEAD"
```

Each complete record stores the exact ten-member v1 proof, original gzip
and a separate Git pack containing the release commit and its tree objects.
The pack contains no parent history or refs. Readback uses a temporary bare
repository without checking out or executing candidate code. Use reviewed
reader code kept outside the stored package. No Git remote or existing working
copy is needed for an audit or restore.

If only the original two single-member Actions ZIPs survive, use
`preserve-pair` with the same identity and checkpoint plus `--receipt`,
`--receipt-sha256`, `--authority` and `--authority-sha256`. The two digests
refer to the individual transport ZIPs. A record of kind `incomplete-pair`
remains incomplete permanently. Any later complete deposit for that attempt
has to match the exact same receipt and image authority bytes. Neither a
reconstruction nor an estimated package is accepted in their place.

## Replica and recovery drill

Initialize the target vault separately. Check its independently recorded head.
Replication only appends to an exact prefix and verifies every recovered object.
Restore into a new directory outside the checkout and vault. An interrupted
restore directory must not be reused.

```sh
python3.11 -I -B "$reader" --store "$VAULT" replicate --head "$NEW_HEAD" \
  --target "$REPLICA" --target-head "$REPLICA_HEAD"
python3.11 -I -B "$reader" --store "$REPLICA" audit --head "$NEW_HEAD"
python3.11 -I -B "$reader" --store "$REPLICA" restore --head "$NEW_HEAD" \
  --sequence "$SEQUENCE" --destination "$NEW_DIRECTORY"
```

The [storage layer](../scripts/ci/evidence_store.py) creates private directories
and read-only objects. Each record binds its predecessor, sequence, repository,
commit, run, attempt, evidence class and exact object digests. Existing names
cannot be replaced through the API. Identical retries return the original
sequence, while stale checkpoints, missing objects and conflicting bytes stop
the operation. No delete, prune, expiry or overwrite operation is exposed.

If a write is interrupted before the record is published, retry the same
verified input with the previous checkpoint. If the record was published but
the new checkpoint was lost, use `inspect-pending --head "$PREVIOUS_HEAD"`.
This read-only operation reports a single unconfirmed successor. Compare the
identity and digests to independent sources before accepting it. A mismatch or
longer gap requires investigation and comparison with the independent replica.

File permissions and locks cannot prevent the owner or an administrator from
altering the underlying filesystem. A separately retained checkpoint detects
changes to recorded history, including removal of its last entry. A copy on the
same device cannot protect against loss of the device. The following controls
are still required before adopting the vault as production authority.

## Offline review decisions

The [review tool](../scripts/ci/review_deployment_evidence.py) accepts only
`offline-test` decisions for the original, five-object candidate format. Use a
new, private index outside the checkout, separate from all vaults and captures.
The test policy is a JSON object of the following shape. Replace each example
key with a separate, bare Ed25519 test public key, without a comment.

```json
{
  "schema_version": 1,
  "scope": "offline-test",
  "repository": "NTHU-Physics-SA-IT/PhysArchive",
  "signers": {
    "intake-a": {"role": "intake", "key": "ssh-ed25519 REPLACE_WITH_INTAKE_TEST_KEY"},
    "review-b": {"role": "reviewer", "key": "ssh-ed25519 REPLACE_WITH_REVIEW_TEST_KEY"}
  }
}
```

Pin the exact policy file's SHA-256 outside the index. Each reviewer must
obtain the latest checkpoint and publication hashes from independent records.
Never select the checkpoint by asking the downloaded index for its last hash.
Replaying both old inputs together would conceal newer revocations. Protect
the separate checkpoint after every successful append. If its publication
fails, freeze use pending reconciliation. An audit reports each last decision
and its expiry. It does not approve any bytes.

Use separate test key custodians and a trusted clock. With Bash, Python 3.11
and the local OpenSSH signing tool, initialize a new test index once. The
parent directory must already exist. The empty head is 64 zeroes.

```bash
umask 077
review=(python3.11 -I -B -S scripts/ci/review_deployment_evidence.py
  --index "$INDEX" --policy "$POLICY" --policy-sha256 "$POLICY_PIN")
target=(--target-sha "$COMMIT" --source-ci-run-id "$CI_RUN"
  --source-ci-run-attempt "$ATTEMPT")
archive=(--directory "$PRIVATE_SET" --proof-sha256 "$PROOF_PIN"
  --inventory-sha256 "$INVENTORY_PIN")
HEAD_PIN=$(printf '%064d' 0)
"${review[@]}" --head "$HEAD_PIN" init
```

For a single submission use a fresh private directory for `MESSAGE` and its
signature. Read the proposed decision, including the repository, SHA, run,
attempt, predecessor, tree, receipt, image digests, package and both pins.
Only after independent inspection, sign those exact bytes under the dedicated
namespace. Never use deployment keys, an SSH agent or production credentials
for this demonstration.

```bash
decision=(--action submit --signer intake-a "${target[@]}" "${archive[@]}")
"${review[@]}" --head "$HEAD_PIN" draft "${decision[@]}" > "$MESSAGE"
# Pause for review of the exact message before signing.
env -u SSH_AUTH_SOCK /usr/bin/ssh-keygen -Y sign -n physarchive-offline-review-v1 -f "$TEST_KEY" "$MESSAGE"
"${review[@]}" --head "$HEAD_PIN" append "${decision[@]}" \
  --message "$MESSAGE" --signature "$MESSAGE.sig"
```

Record the returned `head` independently. Use that verified value as
`HEAD_PIN` for the next decision. A separate reviewer repeats the decision
steps with `--action approve --signer review-b`, fresh paths, a different
test key and independently checked pins. After recording the new checkpoint,
use it with both commands below. The check resolves hashes solely from the
signed history and verifies the local set again.

```bash
"${review[@]}" --head "$HEAD_PIN" audit
"${review[@]}" --head "$HEAD_PIN" check "${target[@]}" --directory "$PRIVATE_SET"
```

- A draft must be appended within 15 minutes. Intake and approval each
  expire after 24 hours. These are local demonstration windows.
- An intake signer may `resubmit` only after pending intake expires,
  preserving every byte binding. A reviewer can `renew` an approval
  after full revalidation, including when the earlier approval expired.
- Reviewers can `reject` pending intake or `revoke` a prior approval without
  access to the original files. Omit the archive arguments for either action.
  Both are terminal. Keep all records. Conflicting reuses of the SHA or
  source attempt fail.
- This local index has no online freshness check, operator identity proof,
  key rotation, or independently durable checkpoint service. Different keys
  alone cannot prove that two different people reviewed the release.
  Replacing both the policy and its trusted pin voids the trust assumption.
  No entry grants live authority. Reconstructions remain review-only.

### Proposed separation of storage roles

The four repository variables above describe the test tier. The local
transport also checks a future, independently authorized configuration.
It pairs `physarchive-evidence-<account>-ap-east-2` exclusively with
`PhysArchiveProdEvidenceSourceWriter`, `PhysArchiveProdEvidenceWriter`
and `PhysArchiveProdEvidenceVerifier`, respectively. Reject any mixed
set. Do not convert the test bucket or copy its trust grants without review.

Before switching, get explicit approval, verify IAM and OIDC with the new
bucket and review the transport on protected main. Drain pending source
and archive runs, exclude retries and new pushes during the change, and
check for environment overrides. Change all four variables in one controlled
window. Each job reads its own settings. Neither the per-job validation nor
a variable switch can prevent a cross-job split or revoke a role. Verify a
fresh publication and a restore with independent access before adoption.
Review continued access to the test roles separately.

Transport checks measure each version from its write time. Production
checks use two UTC calendar years, conservatively using March 1 for a
February 29 start, with one second of timestamp rounding tolerance. This
alone cannot guarantee two years **from preparation** for an earlier source
upload. Verify the deadlines against the receipt before treating a release
as retained. Plan a separate protected copy after preparation or a reviewed
longer minimum. Indefinite retention, independent review history and later
operation receipts still need separate storage and permission design.

## Proposed production storage and trust

Production adoption requires separate authorization, a dedicated private
write-once store and its own tested role policies. The proposed S3 default
is two years in COMPLIANCE mode. Verify retention, creation-only writes,
readback and recovery before adoption. Never redirect the test roles to
production. Separate storage administration from release approval.

Maintain an independently protected, append-only index of approved object
digests, identities, review decisions and revocations. Bind each digest to
the source repository, full commit, CI run and attempt, preparation identity
and evidence kind. Review changes through protected `main` with independent
approval. The publisher and runtime cannot approve their own records.
Require a fresh trusted index for production use. A checksum supplied by the same
archive cannot establish its origin. Reject missing, conflicting, stale or
revoked trust records. Preserve revoked objects for audit.

## Proposed production write and recovery order

1. After successful preparation, archive the original proof and retain the
   exact source package as a separate private object bound by its digest.
   Allowlist evidence fields. Exclude credentials, host configuration,
   raw logs, request diagnostics, production data and data backups.
2. Before activation, read back the stored bytes through the reader identity.
   Check the independent digest, package, proof, image availability and
   recoverability of the current release. Stop on any gap. Preserve the
   exact Main Full requirement in [ADR-0002](decisions/0002-ci-evidence-and-main-full-authority.md).
3. After a confirmed activation or rollback, append a separate sanitized
   receipt linked to the proof digest, prior receipt digest and exact operation
   identity. Explicitly record the first link at adoption. Read back and
   verify the receipt against the committed host ledger. Never edit the proof.
4. If recording or readback fails, alert operators and mark archival pending.
   Block subsequent routine deployments until reconciliation. Recover the
   existing host receipt, match it to the ledger and retry only archival. Identical writes
   are idempotent. Stop on conflicting bytes or uncertain host state.

Preserve the exact Git objects needed to resolve each commit, the evidence
schema, verifier source and its imported policy modules, and a reproducible
toolchain for as long as the proof. Pin their versions in the independent
index. Keep old rules available for audit when workflow IDs, mandatory jobs,
repository names or image policies change. Run only separately reviewed
verifier code. Current production policy still governs any live operation.

Keep reconstructions in a distinct review-only collection. Record gaps and
original capture identities permanently. Never silently substitute a
reconstruction for an absent or invalid original. The disabled
[historical exception](runbooks/historical-rollback.md) requires separate
protected review and explicit approval of the exact proof and retained target.
The manual protected rollback workflow still needs
fresh actor authorization against current `main`, a live canonical previous
release, matching host evidence and images, and an unchanged database
revision. An old ledger snapshot cannot select the target.

## Minimum retention and disposal

These proposed production minima do not extend the test bucket's seven-day lock.

| Asset | Proposed minimum |
| --- | --- |
| Actions artifacts | Target 90 days for transfer and troubleshooting. Archive immediately. |
| Prepared proof and source package | Two years from preparation, extended while pinned or protected. |
| Activated releases' proofs and packages, activation and rollback receipts, reconstructions, index and review history | Indefinite, including superseded decisions and revocations. Record missing historical packages explicitly. |
| Registry images | Keep the latest five distinct activated releases, all protected host candidates, active, previous and pinned versions, plus their required infrastructure images including MinIO. Retain all available versions until five exist. Pin by platform and digest. |
| Host candidates | Follow the [candidate retention invariant](runbooks/production-candidate-preparation.md#retention-invariant), including the newest ten unactivated candidates. |

Copy each publication and index update to an independently administered,
encrypted backup outside the primary provider. Check digests on copy and
reconcile inventory weekly. Quarterly, simulate loss of the primary store,
restore the index, proofs, receipts and required images in isolation, and
verify the current and previous releases. Record results and resolve gaps
before declaring recovery readiness. A proof alone cannot restore data.

No automatic pruning. Before any eligible deletion require separate operator
authorization and an independent reviewer. Recheck the live ledger, pins,
holds, dependencies, minimum counts, backup integrity and host capacity.
Keep the object on uncertainty. Append the decision and outcome to the index.
