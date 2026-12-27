# ADR-0002: Accept PARTIAL Unraveled audit, reduce scope, pause research

- Status: accepted
- Date: 2026-12-27

## Context

The Phase 1 qualification audit of Unraveled (DAPT2021) closed PARTIAL:
presence PARTIAL, conditional onset hazard FAIL (APT already active 82
minutes after capture start; one observable onset), progression PARTIAL
(APT-only, non-monotonic stage order, Cover up untestable). One timeline,
two campaigns, so a sealed chronological tail confirms same-campaign
performance only. Dataset licence unverified from a primary source
(research use with citation, no redistribution); code remains MIT.

## Decision

Accept the PARTIAL audit with reduced scope:

1. Descope conditional onset hazard and all early-warning claims. Burst
   resumption is not redefined as attack onset.
2. Retain attack-presence experiments only for same-campaign
   future-presence prediction, with persistence as a mandatory baseline.
3. Retain dataset-native stage prediction as exploratory research only,
   with no claim of validated MITRE progression.
4. Do not acquire a second dataset.
5. Do not begin Phase 2. Phase 1 is complete; research is paused pending
   resource allocation.

Reopen only with explicitly allocated spare hours, a better
onset-annotated dataset, or a specific testable question on the existing
Unraveled data. The frozen v1 repository and its release are untouched.

## Alternatives considered

- **Acquire a second onset-annotated dataset.** Rejected by owner
  decision; also competes with higher-priority commitments.
- **Redefine burst resumption as onset.** Rejected: it would manufacture
  an early-warning claim the data does not support.
- **Proceed to Phase 2 on the original three-target scope.** Rejected:
  the audit falsified the onset target on this data.

## Consequences

- README, problem formulation, evaluation configuration, requirements
  traceability, and milestones reflect the reduced scope; historical
  specification text is retained and marked superseded where it conflicts.
- Milestone M1 closes on merge of the Phase 1 pull request; later
  milestones are paused/reduced, not silently left standing.
- No model results exist; no presence, stage, or dynamics claim has been
  earned yet.
