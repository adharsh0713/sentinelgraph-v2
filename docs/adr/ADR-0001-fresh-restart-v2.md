# ADR-0001: Fresh restart as SentinelGraph v2; v1 frozen

- Status: accepted
- Date: 2026-12-27

## Context

The first SentinelGraph implementation reached a defensible but bounded
result: a serving champion whose early-warning and progression claims were
not demonstrated, with dynamics research programmes closing inconclusive or
partially negative. Continuing to patch that codebase would entangle new
claims with old evidence and an already-exposed evaluation history.

## Decision

Start a second approach in a new repository, `sentinelgraph-v2`, with:

- the v1 repository frozen as the historical submission and research record,
  untouched by v2 work;
- a dataset-qualification phase before any model design depends on the data;
- phase branches merged through pull requests, each with an explicit
  acceptance gate (PASS / FAIL / INCONCLUSIVE) and preserved negative
  results;
- a sealed confirmation partition reserved before modelling, with an
  exposure ledger;
- three independently gated targets: future presence, conditional onset
  hazard, and future progression.

`main` is branch-protected (pull request plus passing CI required). An
approving review is not required: this is a single-maintainer repository and
the author cannot approve their own pull request, so requiring one would
deadlock every merge. The pull request body, with its stated gate and
evidence, is the review record.

## Alternatives considered

- **Continue in the v1 repository.** Rejected: new claims would inherit an
  exposed test history and a codebase shaped by earlier, partly falsified
  assumptions.
- **Scrap the project.** Rejected: the core question (state-transition
  modelling for attack forecasting) remains open; v1 falsified specific
  claims, not the approach.

## Consequences

- v2 starts with no results and must re-earn every claim under its own gates.
- Dataset suitability is an open question until Phase 1 completes; if the
  candidate dataset fails qualification, the direction is revised before
  Phase 2 rather than modelled around.
- The phase plan is time-boxed; continuation past Phase 1 requires an
  explicit review of the audit, including how the work fits alongside other
  commitments.
