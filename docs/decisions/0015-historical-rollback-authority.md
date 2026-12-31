# ADR-0015 — Historical rollback authority

- ID: ADR-0015
- Title: Historical rollback authority
- Status: Proposed
- Date: 2026-12-31
- Scope:
  - Paths: `.github/workflows/rollback-production.yml`, historical checks in `scripts/ci/`, the activation wrapper and host controller
  - Concepts / Domain: Production rollback evidence and exceptional operator permission
- Related documents: [Production deployment](../production-deployment.md), [Historical rollback](../runbooks/historical-rollback.md), [Main Full authority](0002-ci-evidence-and-main-full-authority.md)
- Related PR / issue: None known
- Supersedes: None
- Superseded by: None

## Context

Two previously activated releases still have their original host records.
Both packages can be reproduced against those records. Their original
candidate and image-authority artifacts are absent. The older release
may be the current predecessor. A later activation could make the other
release the only valid predecessor.

## Decision

Keep original artifacts as the standard source. Propose a disabled,
explicit route solely for these two releases. Require a dedicated operator
signature and a matching private host checkpoint for one specific
transition. One maintainer can do both. Code review, framework installation,
policy enablement and each actual operation remain separate decisions.

## Rationale

A signature documents the operator's decision to accept precisely identified
gaps. Host evidence independently limits what the workflow can do. This
allows a single on-call maintainer to respond without requiring a second
person to be available. It gives up the human cross-check of two-person
control. Compromise of both trust boundaries remains a risk.

## Alternatives considered

- Always wait for the original artifacts. Normal rollback remains unavailable
  indefinitely if those artifacts are gone.
- Automatically substitute an archive on a download error. Access failures
  and conflicting records could become unintended permission.
- Reuse offline approvals. These have no trusted live checkpoint or actor.
- Require two operators. Retain this for offline review practice, where
  independent review has a different purpose.

## Invariants

- Current-main provenance, actor checks, Main Full, the production environment,
  the actual previous release and unchanged database revision remain mandatory.
- No caller-selected trust roots, URLs or digests. No automatic fallback.
- Old hosts reject the new verbs. A missing or spent permit cannot start
  the engine. Only verified finalization can proceed after expiry.
- Reproductions never gain original-artifact status or deployment authority.

## Consequences

Policy enrollment and restricted host maintenance need independent review.
Revocation must reach the host. Keep checkpoints and receipts privately.
This provides no general archive fallback or automatic deployment.

## Conflict / integration guidance

Recheck the source job set, workflow identity, controller and SSH grammar,
canonical bytes and replay protection together. Unexpected evidence or a
change to either target requires fresh review. Do not expand the target
set through workflow inputs or relax ADR-0002.
