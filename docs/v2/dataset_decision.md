# Dataset decision: Unraveled (DAPT2021)

Phase 1 gate assessment, 2026-12-27, from `dataset_audit.md` and
`timeline_analysis.md`. **Overall: PARTIAL.** The dataset is approved as a
development benchmark for two of the three targets, with explicit claim
caps. It does not support the onset-hazard target as formulated. Phase 2
begins only after this decision is reviewed and the target scope below is
accepted or revised.

## Per-target verdicts

### Future attack presence — PARTIAL (proceed, capped)

Evidence for: 97,243 malicious and 6,779,914 benign labelled flows over
5.7 weeks; packet-to-flow alignment verified exactly on a sampled capture;
stage/activity labels are internally consistent.

Caps: one timeline, two campaigns, 6 malicious source IPs, capture-point
shortcut, duplicated flows across overlapping folders, and malicious volume
concentrated in the final two weeks. Presence results will support claims
about forecasting within this campaign distribution under a chronological
split with a sealed tail partition. They will not support generalisation
claims to unseen campaigns or networks. IP identity and capture-point
features must be excluded or ablated, or the result is memorisation.

### Conditional onset hazard — FAIL (do not proceed as formulated)

The APT campaign is active 82 minutes after capture start (Lateral
Movement, 2021-05-26); its onset is not in the data. The only observable
campaign onset is AA reconnaissance on 2021-06-27: a single event, from a
single source IP, that never progresses past reconnaissance. Burst-level
"re-onsets" inside the APT campaign (17 episodes at a 6-hour gap) are
activity resumptions by an established attacker, not infiltration onsets.
Lead-time and false-alarms-per-benign-hour estimates from one onset would
be meaningless. Early-warning claims cannot be gated on this dataset.

Options if onset remains a goal: (a) descope onset to a clearly labelled
exploratory analysis of activity-burst resumption, with no early-warning
claim; (b) add a second dataset with multiple observable onsets for that
target only; (c) drop the target. This is a scope decision for review, not
something to model around silently.

### Future attack progression — PARTIAL (proceed, capped)

Evidence for: five stages with real volume except Cover up (362 flows, one
1.7-hour window); 11 activity values, most of which name ATT&CK techniques
or sub-techniques (see `annotation_mapping.md`).

Caps: AA contributes reconnaissance only, so progression is an APT-only,
single-campaign problem; stage order in time is non-monotonic (lateral
movement precedes reconnaissance/foothold); Cover up cannot be both
trained and honestly tested; several activities are descriptive rather
than technique labels. Stage-level progression within the APT campaign,
with abstention and per-label metrics, is feasible. Technique-level
progression is feasible only for the frequent activities. No claim of
general ATT&CK progression forecasting is supportable.

## Conditions attached to proceeding

1. Merge all flow files onto one deduplicated, timestamp-sorted timeline;
   handle the 13,169 malformed-field-count rows explicitly.
2. Exclude DefenderResponse, Signature, Activity, Stage, NIDS output, raw
   IP/MAC identity, and capture-point identity from features; ablate any
   host-role features derived from identity.
3. Reserve the sealed confirmation partition chronologically before
   modelling and start the exposure ledger; label all other results as
   development results on a single-campaign distribution.
4. Host logs stay out of the feature set until per-host clock offsets are
   verified; labelled host logs are not in the distribution, so host-log
   supervision is not planned.
5. Packet-level work downloads captures selectively by day/subnet; the
   476.6 GB corpus is not mirrored.
6. No dataset rows in git or fixtures (licence unverified); synthetic
   fixtures only, citation in all reports.

## Decision required at review

Accept the PARTIAL scope (presence + capped progression, onset descoped or
redefined), or redirect: choose a different/additional dataset before
Phase 2. Modelling does not start on an unreviewed audit.
