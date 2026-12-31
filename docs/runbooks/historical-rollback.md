# Historical rollback with missing original artifacts

Status: Active procedure. Verify enrollment on protected main before use.

This procedure concerns two retained releases only. Neither this document
nor a successful test grants production authority. Keep the regular
[deployment gates](../production-deployment.md) and use the default
`github-original` source for ordinary rollback. Never rerun a failed download
as a historical exception. Identify the cause and obtain explicit approval.

## Scope and prerequisites

| Target | Required live predecessor relationship | Historical Main Full | Prior activation |
| --- | --- | --- | --- |
| `30b37e2ca2efd11e662c122b9c0cc888f5590596` | Exact captured `a67eccf5` active receipt, target immediately previous | 35446646324/1 | 35450514899/2 |
| `a67eccf55dd3b9fec5392972334d94312fd835f3` | A later active descendant with this exact previous SHA and a newly reviewed active receipt | 35482683696/1 | 37095395635/1 |

The recorded source runs only constrain identity. GitHub must still confirm
one successful Main Full push, its latest attempt, both repositories, tree,
workflow, all 18 required jobs and a complete empty artifact listing. An
unavailable API, an expired entry still listed, a conflicting artifact or an
incomplete page stops this narrow path. Reappearance of originals requires
separate reconciliation. The new controller reserves these two targets and
the `history-` request prefix, even when the exception is disabled.

Before any use, separately review and authorize each of the following.

1. Verify the live ledger, receipts, host integrity, data recovery plan,
   backup and restore evidence, and availability of all pinned images.
   Install the reviewed controller and wrapper through the separate
   [framework maintenance lane](production-framework-maintenance.md).
   Verify their installed digests. Old wrappers reject the new commands.
   Drain existing operations before changing the framework.
2. Review the exact [policy](../../scripts/ci/production_historical_policy.json)
   on protected main. A proposed enrollment has no effect before merge.
   To disable the exception, set `enabled=false` and `operator=null` and
   follow the revocation procedure below for any outstanding approval.
   Enrollment sets `operator` to an object containing exactly
   `login` (lowercase deployer login) and `key` (one bare Ed25519 public key
   without a comment) and explicitly enables the policy. The normal deployer
   allowlist remains mandatory. Verify key ownership and fingerprint out of
   band. Use a dedicated protected signing key, never an SSH login key,
   runner secret, offline rehearsal key or deployment key. Rotation changes
   the policy digest and requires new approval.
3. Review the protected branch, human merge, environment restrictions,
   SSH host identity and access. A branch rule alone does not require an
   environment reviewer. This design permits one authorized maintainer to
   sign and separately authorize the host, with no second-person guarantee.
   Never allow the runner to publish the host checkpoint. If operator
   credentials or either trust boundary may be compromised, stop.

Before leaving the current release, check the return path independently.
After a rollback from `a67eccf5` to `30b37e2c`, the latter cannot satisfy
the descendant requirement for a historical return to `a67eccf5`.
For a new successor, retain both original Actions artifacts and verify
its ordinary rollback eligibility before relying on a return to it.

## Prepare evidence without granting permission

Use a trusted checkout of the current protected merge, Python 3.11 and its
Git history. In a private directory use the [three pinned inputs](../deployment-evidence-format.md#signed-rehearsal-for-the-captured-pair)
and the two separate **reproduced** gzip files. Do not edit the capture.
The reader checks both archives in memory against the original host package
digests, tracked file bytes, modes, markers, CI observation and activation
history. It hashes a canonical map of the three filenames and both full
commit IDs with `.tar.gz` suffixes to their SHA-256 values. It emits one
record per target. No private input belongs in Git or Actions.

```sh
umask 077
python3.11 -I -B -S scripts/ci/historical_release_facts.py \
  "$PAIR" "$CURRENT_REPRODUCTION" "$PREVIOUS_REPRODUCTION" > "$PRIVATE/facts.json"
```

The individual record digests in the [verifier](../../scripts/ci/historical_permit.py)
must match. Both loss flags stay false for original availability and
verification. Neither the test archive nor a review index supplies a permit.

## One operation, only after explicit authorization

Use new private files. Confirm the exact latest main SHA, current active
SHA and active receipt digest directly from trusted sources. Review the
operator, historical facts, target, source attempt, database revision and
both time bounds before signing. The signature covers canonical sorted
compact ASCII JSON with one LF. It expires after 1,800 seconds using UTC
epoch seconds. Coordinate clocks and allow time for the workflow gates.

```sh
tool=scripts/ci/historical_permit.py
python3.11 -I -B -S "$tool" draft "$PRIVATE/facts.json" "$TARGET" "$MAIN" \
  "$ACTIVE" "$ACTIVE_RECEIPT_SHA256" > "$PRIVATE/statement.json"
# Stop for human review and explicit approval of these exact bytes.
env -u SSH_AUTH_SOCK /usr/bin/ssh-keygen -Y sign \
  -n physarchive-production-historical-rollback-v1 \
  -f "$DEDICATED_KEY" "$PRIVATE/statement.json"
python3.11 -I -B -S "$tool" assemble "$PRIVATE/statement.json" \
  "$PRIVATE/statement.json.sig" > "$PRIVATE/envelope.json"
```

- The repository variable `PHYSARCHIVE_HISTORICAL_APPROVAL` carries only
  the verified envelope. Treat its contents as publicly visible. It contains
  public release identifiers, digests, times, operator and detached signature.
  Never put keys, raw records or sensitive information in that variable.
  Check for environment overrides. The dispatch accepts only the exact
  target and an explicit choice of `historical-exception`.
- Independently verify the envelope and exact GitHub context before an
  authorized administrator atomically publishes **only the identical
  statement** as `/var/lib/pastexam-deployments/historical-rollback.json`.
  The directory and file must be root-owned with modes 0700 and 0600.
  No links or additional bytes. Publish only for the intended operation.
  Never replace an unresolved approval. The host trusts the administrator's
  placement and restricted SSH principal. It checks the bytes and live
  deployment evidence. GitHub verifies the signature, actor and protected
  main. No GitHub run ID exists at signing time. The first accepted
  request binds the digest to the dispatch run on attempt one.
- The environment and current main are checked again before SSH.
  `historical-check` must succeed before normal rollback preflight. Verify
  the canonical previous release, active and retained receipts, original
  source identities, marker, local image digests and platform, live revision
  and migration head. Keep the normal Class 0, backup and health checks.
  Only a fresh final check may reach `historical-start`. The controller
  rechecks under the mutation lock and consumes the digest once. A second
  check before the engine rejects expiry, removal or drift.

## Revocation and interrupted operations

Withdraw the live host file through the separately authorized administrator
channel. Clear the repository variable and retire or rotate the policy
through protected review as appropriate. A queued run may already hold the
variable. Removing the variable alone cannot revoke it. Do not assume
revocation stops a running engine. After the last check, inspect the
durable request before taking any other action.

The request name is `history-` plus SHA-256 of the statement. Keep
`requests/<request-id>.checkpoint` permanently, including partial writes and
failed dispatches. Never clear spent state to retry. Repeated starts and
workflow reruns cannot reuse the approval. For lost connections consult the
request, ledger and receipt under the normal incident procedure. An
ambiguous engine outcome requires human investigation. Only verified
completion evidence can be finalized after expiry, without a second engine
call. Never restore an older checkpoint or request directory in isolation.

If writing the receipt or ledger fails, the request may remain in
`ROLLING_BACK` with phase `rollback-engine` because even the retry marker
could not be written. After storage recovers, the existing `resume` operation
can finish the same request while polling continues. Rescheduling requires
confirmed collection of the original transient unit. Only a successful
`systemctl show` reporting both `LoadState=not-found` and
`ActiveState=inactive` qualifies. A oneshot in `activating` may still be
executing. Transitions or uncertain states never authorize dispatch.

While the ledger still names the predecessor, recovery requires prior
dispatch, a matching spent checkpoint, complete engine and backup evidence,
and no failure evidence or conflicting receipt. Engine start must be on or
after request creation and completion on or after start. Equal timestamps
are valid at one-second resolution. The controller checks the retained
release, live database, healthy target runtime with zero container restarts
and absence of any newer or same-time request under the mutation lock before
dispatch and again in the worker. A missing or conflicting proof stops
recovery. If the ledger already records this exact committed request,
the existing repair of compatibility views and terminal request state
still applies. When polling ends or evidence
does not agree, reconcile the incident before any further action. Never
submit a new start to finish an interrupted request.

GitHub matches the final request, receipt bytes and committed ledger.
Only an allowlisted summary is uploaded for this path. Preserve the full
private host receipt and decision records separately. A failed final check
or upload does not mean the host stayed unchanged. Reconcile before any
new operation. Do not use this process to activate a release, migrate data,
downgrade a database or select an arbitrary historical version.
