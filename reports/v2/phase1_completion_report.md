# Phase 1 completion report — dataset qualification (Unraveled)

Date: 2026-12-27. Gate: **PARTIAL, accepted with reduced scope.**
Phase 1 is complete. Research is paused pending resource allocation;
Phase 2 has not begun.

## Audit evidence

- 6,877,157 flows, 97,243 malicious (1.41%), 2021-05-26 to 2021-07-06 UTC.
- Stages: Reconnaissance, Lateral Movement, Establish Foothold, Data
  Exfiltration, Cover up. No Maintain Access stage; no SH signature in
  flow labels. Packet-to-flow alignment verified on a sampled capture.
  Raw PCAPs are 476.6 GB in the source bucket and were not mirrored.
- Per-target gates: presence PARTIAL, onset hazard FAIL (APT active
  82 minutes after capture start; one observable onset only),
  progression PARTIAL (APT-only, non-monotonic, Cover up untestable).
- One timeline, two campaigns: a sealed chronological tail confirms
  same-campaign performance only, never unseen-campaign generalisation.
- Dataset licence **unverified** from a primary source (research use with
  citation, no redistribution). Code is MIT; the MIT licence does not
  apply to the dataset. No dataset files are in git.

Full evidence: `docs/v2/dataset_audit.md`, `docs/v2/annotation_mapping.md`,
`docs/v2/timeline_analysis.md`, `docs/v2/dataset_decision.md`,
`reports/v2/dataset_audit.json`, `data/manifests/dataset_manifest.json`,
reproduced by `scripts/audit_dataset.py`.

## Accepted scope

1. Conditional onset hazard and all early-warning claims descoped.
   Burst resumption is not attack onset.
2. Attack-presence experiments retained only for same-campaign
   future-presence prediction; persistence is a mandatory baseline
   (`configs/evaluation.yaml`).
3. Dataset-native stage prediction retained as exploratory research
   only; no validated MITRE progression claim.
4. No second dataset acquired.
5. Phase 2 not begun.

## Status and reopening conditions

Phase 1 complete — research paused pending resource allocation. Reopen
only with one of: explicitly allocated spare hours, a better
onset-annotated dataset, or a specific testable question on the existing
Unraveled data. The frozen v1 repository and its release were not
modified.
