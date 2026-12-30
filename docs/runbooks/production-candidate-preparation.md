# Production candidate preparation

`PREPARE` is not `ACTIVATE`. Candidate preparation stages and verifies an
immutable, SHA-addressed release; it must not switch traffic, run migrations,
restart services, mutate runtime configuration, or change PostgreSQL, Redis,
MinIO, nginx, Cloudflare, or DigitalOcean networking.

## Governance boundary

The repository variable `AUTO_PREPARE_PRODUCTION_CANDIDATE` selects automatic
preparation, which requires [private S3 staging](#automatic-evidence-capture).
Activation remains a separate manual workflow and may retain its isolated
`PRODUCTION_DEPLOY_ENABLED` gate. The
candidate workflow uses the `production-candidate` Environment and four
candidate-only secrets:

`PRODUCTION_DEPLOY_ENABLED=false` remains unchanged during this source rollout;
it is neither a candidate-preparation fallback nor altered by these workflows.

- `PRODUCTION_CANDIDATE_SSH_PRIVATE_KEY`;
- `PRODUCTION_CANDIDATE_KNOWN_HOSTS`;
- `PRODUCTION_CANDIDATE_HOST`; and
- `PRODUCTION_CANDIDATE_USER`.

Do not use `secrets: inherit`. Provision a dedicated candidate SSH principal
whose server-side authorization permits only the root-owned fixed command
`/usr/local/sbin/pastexam-prepare-candidate`. Install the reviewed script from
`scripts/prepare-production-candidate.sh` at that path in a separately
authorized host-governance operation. Do not stream repository shell source to
a privileged interpreter.

The archive is streamed as data to the fixed command's checksum-bound `upload`
subcommand after capacity preflight; the principal does not need general SCP,
SFTP, an interactive shell, or an arbitrary destination. The fixed command
also rejects archive streams larger than 256 MiB.

Configure `production-candidate` for protected `main` only. It needs no routine
human reviewer because it grants preparation—not activation—but it must contain
only the four candidate secrets above and must never contain activation secrets.

Before enabling automatic preparation, verify the Environment, candidate-only
secrets, fixed host command, restricted SSH principal and [S3 test archive
configuration](../deployment-evidence-retention.md#s3-test-archive).
Do not change the preparation or activation switches to test storage.

## Fail-closed preparation

Before upload, the fixed command requires the release filesystem to report:

- at least 10 GiB available;
- at least 20 percent available blocks;
- at least 100,000 available inodes; and
- at least 10 percent available inodes.

Missing, zero, or malformed filesystem metrics fail closed. Preparation never
prunes releases. It validates the deterministic package, tracked-file manifest,
source SHA, digest-pinned images, and production Compose rendering, then moves a
run-specific staging directory atomically to `/opt/pastexam-releases/<SHA>`.
Before upload, packaging applies a fixed `0022` archive umask to every tracked
member. Git's tracked executable distinction is preserved while group/world
write permission is removed; content checksums remain content-only. After safe
extraction and before promotion, preparation requires each of the ten
framework source-authority files consumed by the canonical activation framework
installer to remain a regular non-symlink owned by the candidate authority with
no group/world write permission. The same verification applies when reusing an
existing same-SHA candidate, but an already promoted immutable candidate is
never chmod/chown-repaired in place. The installer keeps its independent source
ownership and mode checks as defense in depth.
The fixed command also holds a host-side nonblocking preparation lock, so the
same immutable namespace cannot be raced by a second caller.
An existing same-SHA candidate is reused only when all immutable inputs and its
receipt still match; conflicting content is never overwritten.

The host keeps its candidate receipt root-only. Actions retains a sanitized
copy for up to 90 days. It records schema, source SHA, preparation and source
CI run identity, UTC timestamp, image digests, package, tracked-file and
release-manifest checksums, a safe release identifier and verified outcome.
Exclude host, user, key, secret, token, storage object names and production
configuration values.

## Automatic evidence capture

This repository is public. Keep the original source package, proof and Git
snapshot **out of Actions artifacts, logs and caches**. Use the
[private test archive](../deployment-evidence-retention.md#s3-test-archive)
in Taipei. Its seven-day Governance window covers testing only. The existing
candidate job can still stage a release on the host. It cannot activate one.

1. In `CI/CD Pipeline`, identify the exact protected `main` push by full
   SHA, run ID and attempt. The automatic preparation job checks the
   destination, validates the [package](../deployment-evidence-format.md#private-source-package)
   against Git, uploads it directly to S3 and checks the returned version,
   encryption and SHA-256. A staging error stops preparation before SSH.
   The runner rechecks the local package checksum before host upload.
   A source object can survive a later failure. It proves only staging.
2. Keep `production-image-authority-<SHA>` and
   `production-candidate-receipt-<SHA>` from that same run. These two
   sanitized Actions artifacts request 90 days of retention. Verify the
   actual expiration dates and preserve the inputs before expiry.
3. After Main Full succeeds, check the separate `Archive deployment evidence`
   run for this **source** attempt. Only protected default-branch code may
   process the completed run. Treat downloaded artifacts and Git objects
   as data. Check the publication result and
   [five-object readback](../deployment-evidence-retention.md#check-an-archive).
   A skipped preparation yields no proof, even if the archive job succeeds.
4. Record any missing, ambiguous or mismatched input. Preserve the surviving
   objects and receipt. Archive failure leaves the completed source run
   unchanged. Follow the [recovery procedure](../deployment-evidence-retention.md#archive-failures)
   before considering a retry. Never manufacture originals by repackaging,
   rerunning host preparation or borrowing a different attempt.

The source run, stored checksums and archive result cannot approve a release.
[Offline verification](../deployment-evidence-format.md#inputs-and-trust)
requires an independently trusted digest of the exact proof ZIP.

## Manual exact-SHA preparation

The manual workflow accepts only a full lowercase commit SHA. Before contacting
production it proves the SHA is an ancestor of current `main`, resolves exactly
one successful push Full CI run for that SHA, verifies the Full attestation and
build/gate jobs, and resolves immutable SHA-tagged image manifests. Automatic
and manual preparation call the same reusable workflow. Manual preparation
keeps its existing receipt path. Its caller grants only `contents: read`
to the preparation job. It does not request AWS credentials or publish an
automatic package or v1 proof.

## Retention invariant

Retention is an explicit operator procedure, never an automatic candidate job.
Preserve the active release, the previous known-good rollback release, every
pinned audit/evidence release, and the newest ten unactivated candidates.
Before any separately authorized deletion, re-read active/rollback/pin
authority, require at least those protected releases, and verify disk/inode
headroom. Failed staging residue is reported by run identity and may be removed
only through the fixed command's exact run-scoped cleanup. Never prune from a
main-push workflow.

## Activation

Activation requires separate explicit authorization and the protected
`production` Environment. It consumes an exact reviewed candidate and its
manifest checksum. Candidate preparation must never create `.activated`, alter
an active pointer, run Compose lifecycle commands, run migrations, write
backups, or mutate storage. Any future change that blurs this boundary requires
a new governance review before auto-preparation can remain enabled.
