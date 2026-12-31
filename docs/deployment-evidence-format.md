# Candidate deployment evidence v1

The [candidate workflow](../.github/workflows/deploy.yml) stages the exact
`candidate.tar.gz` privately in S3 before automatic host upload. After a
successful `main` push, [Archive deployment evidence](../.github/workflows/archive-deployment-evidence.yml)
calls the [publisher](../.github/workflows/publish-deployment-evidence.yml).
The [collector](../scripts/ci/archive_deployment_evidence.py) checks the
source commit against protected history. It binds two Actions artifacts
(image authority and candidate receipt) to the finished attempt and reads the
original package from S3 using the receipt's digest. The
[writer](../scripts/ci/build_deployment_evidence.py) builds a deterministic
`proof.zip`. The collector checks it against the original package and an
isolated Git snapshot before publication. The Python 3.11 reader works offline.

See the [candidate runbook](runbooks/production-candidate-preparation.md#automatic-evidence-capture)
for the workflow and failure handling, and the [test archive](deployment-evidence-retention.md#s3-test-archive)
for object keys, access and readback. [Production deployment](production-deployment.md)
governs activation and rollback. Production custody and independent digest
approval remain separate requirements.

## Inputs and trust

Run the reviewed reader from a trusted checkout holding the requested commit
and its objects. The reader uses the commit's Git objects, ignores working
files and replacement refs, disables lazy fetching and does not check out or
execute the target. Supply the **full** lowercase commit ID and positive,
integer **source CI** run ID and attempt independently of the proof.

- `original` accepts a candidate prepared for the first time by the same
  successful Main Full push and attempt. A separately trusted SHA-256 of
  the exact ZIP and the original `candidate.tar.gz` are mandatory. The
  digest commits to all proof bytes including the package digest. Never
  derive the trusted value from the download, its filename or its sidecar.
  The operator or a future trusted index must authenticate that value.
- `reconstructed` accepts only the exact phase-one recovery ZIP **and**
  matching host snapshot ZIP identified by the two local pins in
  [deployment_reconstruction.py](../scripts/ci/deployment_reconstruction.py).
  Pins identify reviewed inputs for comparison only. No runtime pin
  override, automatic fallback or conversion between modes is supported.
- Exit 0 means verification succeeded in the selected mode. Output always
  includes `deployment_authorized=false` and `online_checks_performed=false`.
  A mismatch exits 1, invalid command syntax exits 2. Do not interpret
  a zero exit as approval or input to a production controller.

Both successful modes emit `candidate_receipt_sha256` and `manifest_sha256`.
Each is the lowercase SHA-256 of the exact verified file bytes, including
the final LF. The former hashes `candidate-receipt.json`. The latter hashes
`release-manifest.env`. Keep them separate from the active ledger's
`receipt_sha256`, which identifies the completed **deployment** receipt.
Rejection produces no evidence on standard output.

The verifier cannot establish who published an archive, confirm live CI,
check revocation freshness, or determine image availability, runtime health
or current rollback eligibility. A publisher able to supply both bytes
and an arbitrary pin can fabricate consistent records. Keep authority to
approve pins independent of publication. Preserve reviewed rules for each
format revision. Unknown versions and shapes fail closed.

## Original candidate proof

The ZIP contains exactly the ten root files below. No directories, extra
members, encrypted entries, duplicate names, path traversal or links are
allowed. Store or deflate only. Limit the ZIP to 4 MiB, 2 MiB per member,
8 MiB expanded and 100 entries. Separate the source package from this ZIP.
Checksums refer to the exact bytes including line endings. SHA-256 values
are 64 lowercase hex characters, with `sha256:` only for image digests.

| File | Content and checks |
| --- | --- |
| `SHA256SUMS` | The other nine files in ascending path order. Each line has the SHA-256, two spaces, the name and LF. |
| `provenance.json` | Original proof identity and artifact digests. |
| `ci-evidence.json` | Exact completed Full run and required jobs. |
| `workflow-evidence.json` | Approved workflow identity, Git blob and content digests. |
| `production-image-authority.env` | Three LF-terminated ASCII lines in order. Keys are `source_sha`, `frontend_digest` and `backend_digest`. |
| `candidate-receipt.json` | Exact host receipt with schema 1, verified outcome, exact version, release path, IDs, attempts, UTC time, three image digests and three checksums. Sorted compact JSON with one LF. |
| `candidate-receipt.sha256` | One checksum line for `candidate-receipt.json`, with the same two-space format. |
| `release-manifest.env` | All 14 LF-terminated fields in the existing host order. Recreate and compare exact bytes including run identities, immutable images, time, package and file list digests. |
| `.release-source-sha` | Full Git commit ID followed by LF. |
| `.release-files.sha256` | One checksum line per tracked blob in Git tree traversal order, verified against local Git bytes. |

The writer preserves the image authority and candidate receipt byte for byte.
It reads both `.release-*` members from the original `candidate.tar.gz` and
checks them against Git. It computes `candidate-receipt.sha256` from the
receipt and regenerates `release-manifest.env` in the
[host field order](../scripts/prepare-production-candidate.sh). These two
derived files require no separate host download. The manifest must reproduce
the SHA-256 in the receipt, including both immutable application images and
the [pinned nginx digest](../scripts/ci/validate_activation_authority.py).
Environment files are compared as data and never sourced.

### Normalized JSON records

Each of the three evidence JSON objects requires these exact common fields.
Use UTF-8 without BOM, no duplicate names and no floats or numeric booleans.
Unknown fields are rejected. Arrays and free-form notes have no place in v1.

| Common key | Required value |
| --- | --- |
| `schema_version` | Integer 1 |
| `repository` | `NTHU-Physics-SA-IT/PhysArchive`, the namespace configured in the local checkout |
| `source_sha`, `tree_sha` | Full 40-hex Git commit and its exact tree |
| `source_ci_run_id`, `source_ci_run_attempt` | Positive integers matching the requested run and attempt |

Each file adds only the following fields.

- `provenance.json` adds `kind` equal to `original` and
  `image_authority_sha256`, `candidate_receipt_sha256`,
  `release_manifest_sha256` and `source_archive_sha256`.
- `ci-evidence.json` adds `event=push`, `ref=refs/heads/main`, `mode=full`,
  `status=completed`, `conclusion=success` and `jobs`. The jobs object maps
  each required name to `success`. Project exactly the 18 names from the
  union of `REQUIRED_SOURCE_JOBS`, `REQUIRED_SUCCESSFUL_JOBS` and
  `Prepare immutable production candidate / prepare`. The
  [run validator](../scripts/ci/deployment_run_evidence.py) checks every job's
  run, attempt and commit before projection. Missing required jobs, duplicate
  identities and unsuccessful required jobs stop publication.
- `workflow-evidence.json` adds `workflow_id=299724871` (integer),
  `workflow_path=.github/workflows/main.yml`, `workflow_revision` (Git blob
  ID), `workflow_sha256` (content), `preparation_path=.github/workflows/deploy.yml`
  and `preparation_sha256` (content). Verify both files at the exact commit.

Manual preparation and candidates reused from a different preparation run
or attempt need separate evidence. V1 rejects those cases. A skipped
preparation produces no proof.

### Private source package

Keep the gzip byte stream produced by [candidate packaging](../scripts/package-production-candidate.sh).
Verify the compressed digest, a single gzip stream, regular files, safe parent
directories and the two metadata files. Match all tracked bytes and Git
executable modes (`0644` or `0755`), directories (`0755`) and both markers
(`0600`). No links, device files, duplicates or extra paths. Read in memory,
never unpack to disk. Limits are 32 MiB compressed, 64 MiB expanded, 10,000
physical tar headers including PAX and 16 KiB per PAX header. Retain the
exact original even if another compressor can recreate identical contents.

## Phase-one historical profile

The two pinned archives retain their existing layout. They are private
inputs outside the repository. Check both outer pins before using each ZIP,
the exact checksum inventories (18 recovery entries, 60 host entries) and
the reconstruction index. The host's `source.json` is covered by its ZIP pin.
For the requested `releases/<sha>/`, verify the six original host files
including `.activated` against the snapshot, then check the reconstructed
three-line authority, `recovery-record.json`, Git tree, tracked contents,
candidate, deployment request, engine result, activation receipt, ledger
order and recorded database revision. No history file grants approval.

| At capture | Commit prefix | CI run / attempt | Activation run / attempt |
| --- | --- | --- | --- |
| Current | `a67eccf5` | 35482683696 / 1 | 37095395635 / 1 |
| Previous | `30b37e2c` | 35446646324 / 1 | 35450514899 / 2 |

The result is `verified-for-review-only`. Original compressed archives
and original CI image authority artifacts remain unavailable. The original
package digest is a recorded value only. The current release cannot be a
rollback target merely because it has valid evidence. Only a live canonical
previous release may be considered under the existing protected process.

## Offline rollback simulation

### Original proof from the S3 test archive

The [reader](../scripts/ci/rollback_evidence.py) takes a private local directory
containing exactly `candidate.tar.gz`, `proof.zip`, `proof.zip.sha256`, `commit.pack`
and `SHA256SUMS`. Supply the exact target and Main Full run/attempt, plus the
SHA-256 digests of the proof ZIP and inventory recorded outside the download.
The sidecar is checked but cannot replace either pin. The reader verifies the
original package against the isolated Git pack and passes the receipt and image
authority to the same validator as the protected rollback workflow.

Use Python 3.11 from the trusted checkout. Run the following in Bash with
the paths, identities and digests set from the reviewed transfer record.

```bash
reader=(python3.11 -I -B -S scripts/tests/simulate_archived_rollback.py
  --directory "$PRIVATE_SET" --target-sha "$COMMIT"
  --source-ci-run-id "$CI_RUN" --source-ci-run-attempt "$ATTEMPT"
  --proof-sha256 "$PROOF_PIN" --inventory-sha256 "$INVENTORY_PIN")
"${reader[@]}" --host-snapshot "$SNAPSHOT" --snapshot-sha256 "$SNAPSHOT_PIN"
```

The capture comparison requires two completed activation requests and their
receipts. It rejects a different canonical previous SHA, missing markers,
synthetic records and mismatched retained metadata. A matching capture reports
`historical-snapshot-match-only`. Other histories, including a current release
entered by rollback, need separate review. No matching activation is inferred
from preparation, even if the archive is intact.

For an independent test of the controller, explicitly assume a past activation
and a fictitious successor. This command needs the exact commit in the local
Git database and an expected unchanged migration head. Never interpret a
synthetic pass as overriding a rejected capture.

```bash
"${reader[@]}" --synthetic-previous-db "$REVISION"
```

This separate mode stages local Git blobs as data in a private temporary
directory. It uses the repository controller for candidate verification, the
rollback request, mutation lock, worker, receipt, ledger swap and replay.
The previous activation, successor, runtime, backups, dispatcher and engine
are simulated. Two negative cases must leave the ledger unchanged before
the successful case runs. Results are marked `synthetic-previous-only`.
Neither mode talks to S3, GitHub or the host, issues approval, or provides
a production fallback when Actions artifacts expire. Both modes require
independent live checks and authorization before any real rollback.

### Rehearsal with a reviewed original

For a [signed offline review](deployment-evidence-retention.md#offline-review-decisions)
replace **both** manual archive hashes with the index, policy, policy pin
and independent head. These modes are mutually exclusive. The signed reader
will never retry with manual hashes.

```bash
python3.11 -I -B -S scripts/tests/simulate_archived_rollback.py \
  --directory "$PRIVATE_SET" --target-sha "$COMMIT" \
  --source-ci-run-id "$CI_RUN" --source-ci-run-attempt "$ATTEMPT" \
  --review-index "$INDEX" --review-policy "$POLICY" \
  --review-policy-sha256 "$POLICY_PIN" --review-head "$HEAD_PIN" \
  --host-snapshot "$SNAPSHOT" --snapshot-sha256 "$SNAPSHOT_PIN"
```

The tool verifies every decision and rechecks the exact archive, then holds
a shared lock for the short simulation. It rechecks record bytes and the
decision deadline at controller checks and before returning success. An
offline review cannot override the captured ledger, activation history,
database checks, or a denied operation. Manual pins always return
`review_mode=unreviewed-pins` on success. All modes lack live authority.

For a disposable integration test only, use the following command. It
creates and removes two temporary test keys and a test history, checks
valid and rejected decisions, simulates a prior activation, revokes the
test approval and tries both the old and new checkpoints. An optional
`--expect-not-previous "$SNAPSHOT" --snapshot-sha256 "$SNAPSHOT_PIN"`
requires the captured ledger to reject this candidate as its previous release.
This negative fixture cannot count as a successful historical rollback.

```bash
python3.11 -I -B -S scripts/tests/rehearse_review.py \
  --directory "$PRIVATE_SET" --target-sha "$COMMIT" \
  --source-ci-run-id "$CI_RUN" --source-ci-run-attempt "$ATTEMPT" \
  --proof-sha256 "$PROOF_PIN" --inventory-sha256 "$INVENTORY_PIN" \
  --synthetic-previous-db "$REVISION"
```

### Reconstructed historical proofs

The [snapshot simulator](../scripts/tests/simulate_reconstructed_rollback.py)
uses both pinned captures. It runs the offline CLI for each full commit
using the source CI identity in its captured activation receipt. It compares
the CLI results with the two retained candidates, recomputing both digests
from host snapshot bytes. The activation attempt is independent of the
source CI attempt. Both recorded before/after database revisions must
match the captured ledger. Only its exact previous release is a valid target.

On a match, the simulator projects the active and previous SHAs after a
hypothetical swap and emits `offline-snapshot-match-only`. It never emits a
host eligibility response, writes a request or changes the ledger. A
rejected comparison returns nonzero with no projection. Current actor and
main authority, environment approval, live host state and health, registry
access, database state and real backups remain untested. No fallback from
missing original CI evidence is enabled in the protected workflow.

#### Signed rehearsal for the captured pair

The offline [review CLI](../scripts/ci/review_deployment_evidence.py) also
accepts an explicit `--historical-pair` before the subcommand. Use a separate
index, independently pinned policy with scope `historical-rehearsal` and
independent checkpoint. Keep the same intake, reviewer, expiry, renewal,
rejection and revocation rules as in the [review procedure](deployment-evidence-retention.md).
An original-archive policy or index cannot be used here. No missing file
can trigger this mode automatically.

Use a private directory outside the checkout with exactly three regular
files, each with one link. Copy the original phase-one bundle to
`recovery.zip` and the host capture to `snapshot.zip` without repacking them.
The third file, `historical-ci.json`, is a later observation, not a recovered
Actions artifact. It must be a canonical JSON object (sorted keys, compact
separators, ASCII escapes and one final newline) with these exact fields.

| Key | Required value |
| --- | --- |
| `schema_version` | Integer 1 |
| `kind` | `historical-ci-observation` |
| `releases` | Exactly the two captured full commit SHAs as keys. Each value contains only `ci` and `workflow`, the respective outputs of [records](../scripts/ci/deployment_run_evidence.py). |

Collect each exact main push attempt and all job pages independently,
verify the unique success for that commit and confirm the observation
digest out of band. Source runs at capture were 35482683696/1 (active)
and 35446646324/1 (previous). The previous activation used attempt 2.
The verifier checks each workflow revision, source tree, required job
and candidate against the retained commits. Both commits and their blobs
must be available locally. Store the missing original artifacts and
source packages as permanent gaps in the recovery record.

For positive `draft` and `append` decisions supply `--directory "$PAIR"`
and `--ci-sha256 "$CI_OBSERVATION_PIN"`. Original proof and inventory
pins are forbidden. Omit the directory and all evidence pins for
`reject` and `revoke`. After independent signed approval, supply only
the directory and exact target to the check.

```sh
python3.11 -I -B -S scripts/ci/review_deployment_evidence.py \
  --historical-pair --index "$HISTORY_INDEX" --policy "$HISTORY_POLICY" \
  --policy-sha256 "$HISTORY_POLICY_PIN" --head "$HISTORY_HEAD" check \
  --directory "$PAIR" --target-sha 30b37e2ca2efd11e662c122b9c0cc888f5590596 \
  --source-ci-run-id 35446646324 --source-ci-run-attempt 1
```

The check revalidates both captures and the observed run data, then
rechecks the signed history and expiry. A successful projection is
limited to the previous release at capture. It cannot authorize an
operation, supply an original proof, select a live release, or predict
the predecessor after another activation. A production exception needs
separate protected review, explicit authorization and fresh host checks.
The [historical rollback procedure](runbooks/historical-rollback.md) defines
the separate release facts, operator signature and root checkpoint. A
successful offline check cannot be converted to that signature.

## Proposed subsequent receipts

Store an activation or rollback as a separate immutable UTF-8 JSON record
after successful finalization. V1 candidate checks do not consume these
future records. Reserve the following closed schema for a later reader.

| Fields | Binding |
| --- | --- |
| `schema_version`, `kind`, `environment` | 1, `activation` or `rollback`, `production` |
| `proof_sha256`, `previous_record_sha256` | Exact proof ZIP and prior receipt bytes. Only the independently reviewed bootstrap may have a null prior link. |
| `authority_sha`, `workflow_run_id`, `workflow_run_attempt` | Exact protected current main and operation identity, separate from source CI |
| `previous_active_sha`, `target_sha`, `resulting_active_sha` | Full ledger transition with target equal to result |
| `host_receipt_sha256`, `candidate_receipt_sha256`, `release_manifest_sha256` | Original host receipt digest and exact candidate bindings |
| `database_revision_before`, `database_revision_after`, `completed_at` | Unchanged revision and UTC completion time |

Exclude all raw request logs and backup paths. Bind exact stored bytes to
the independent index. Check chain continuity against the latest trusted
head to detect stale prefixes, gaps and conflicting records.

## Local checks

Use trusted local paths. The examples below do not fetch missing objects.

```sh
python3.11 -I -B scripts/ci/verify_deployment_evidence.py \
  --mode original --bundle "$PROOF" --expected-sha256 "$TRUSTED_PIN" \
  --source-archive "$PACKAGE" --release-sha "$COMMIT" \
  --source-ci-run-id "$CI_RUN" --source-ci-run-attempt "$ATTEMPT"

python3.11 -I -B scripts/ci/verify_deployment_evidence.py \
  --mode reconstructed --bundle "$RECOVERY" --host-snapshot "$SNAPSHOT" \
  --release-sha 30b37e2ca2efd11e662c122b9c0cc888f5590596 \
  --source-ci-run-id 35446646324 --source-ci-run-attempt 1

python3.11 -I -B -m unittest discover -s scripts/tests -p 'test_deployment_evidence.py'
```

The [contract tests](../scripts/tests/test_deployment_evidence.py) use
synthetic CI and image records including one full CLI exercise with a real
local Git archive. To cover the writer, collector and workflow contracts as
well, run the following from the repository root with pytest and PyYAML
already installed. These tests use a local Git checkout and simulated API
responses. The review tests need a POSIX system and `/usr/bin/ssh-keygen`
with `-Y sign` and `-Y verify`. They use disposable keys. They need no
private evidence, personal SSH keys or access to GitHub or production.

```sh
python3.11 -I -B -m pytest -q -p no:cacheprovider --confcutdir=scripts/tests \
  scripts/tests/test_deployment_evidence.py \
  scripts/tests/test_deployment_run_evidence.py \
  scripts/tests/test_build_deployment_evidence.py \
  scripts/tests/test_archive_deployment_evidence.py \
  scripts/tests/test_deployment_review.py \
  scripts/tests/test_review_cli.py \
  scripts/tests/test_review_signatures.py \
  scripts/tests/test_rollback_evidence.py \
  scripts/tests/test_deployment_s3.py \
  scripts/tests/test_candidate_evidence_workflows.py
```

To check both private historical inputs and exercise rejection cases,
run the following separately. Modified copies live only in a temporary
directory. Never check the capture files into the repository.

```sh
python3.11 -I -B scripts/tests/check_reconstructed_evidence.py \
  --bundle "$RECOVERY" --host-snapshot "$SNAPSHOT"

python3.11 -I -B scripts/tests/simulate_reconstructed_rollback.py \
  --bundle "$RECOVERY" --host-snapshot "$SNAPSHOT" \
  --target-sha 30b37e2ca2efd11e662c122b9c0cc888f5590596
```
