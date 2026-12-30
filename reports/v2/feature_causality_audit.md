# Feature-causality audit (Phase 4, before training)

## Finding: Phase 2 state aggregation is not causal for prediction

Phase 2 `build_states` aggregates a flow into its **first-seen**
window using completed-flow measurements (final duration, packets,
bytes, directional totals, packet-size/inter-arrival statistics,
terminal TCP flags). For a flow ending after the prediction origin,
those totals are future information. Measured exposure on the
pre-sealed corpus (5,405,471 canonical records used; sealed-period
records discarded by timestamp before any use):

- Flows crossing a 60 s window boundary: 1,301,097 (**24.1%**).
- Flows with duration > 60 s: 997,168 (**18.4%**).
- Duration median 192 ms, p99 878,835 ms (~14.6 min), max
  1,799,999 ms (30 min exporter cap).

Using first-seen assignment would therefore leak future measurements
into roughly a quarter of flow contributions. **Phase 4 does not use
it for features.**

## Per-field availability rule adopted

All 61 allowlisted flow fields are completed-flow aggregates or
record-level attributes of a completed record; the conservative,
uniform rule is availability at `last_seen_ms`:

| Field group | Available at | Phase 4 treatment |
|---|---|---|
| duration/packets/bytes (all directions) | flow completion | completion-window assignment |
| packet-size statistics | flow completion | completion-window assignment |
| inter-arrival statistics | flow completion | completion-window assignment |
| TCP flag packet counts | flow completion | completion-window assignment |
| ports/protocol/ip_version | first packet in principle, but record identity/dedupe is post-hoc | completion-window assignment (conservative) |
| packet header features | packet timestamp | only packets <= origin; sampled capture only |

A flow contributes to exactly one window, `last_seen_ms // 60000`,
and a history ending at origin window j contains only flows
completed in windows <= j. Synthetic tests pin this
(`test_flow_crossing_origin_not_in_history_until_completion`,
`test_history_features_use_only_origin_available_windows`).

Consequences, stated plainly: activity timing is delayed until flow
completion (median delay negligible, p99 ~15 min), and long flows
are invisible while in progress. Prefix reconstruction from PCAP is
not possible corpus-wide (one sampled capture), so no prefix
features are claimed.

## Other leakage paths checked

- Normalisation/imputation fitted on development only.
- Collision ExclusionManifest applied to features (12 records
  excluded, matching target generation).
- No label/identity/campaign/current-presence fields in schema
  (programmatic check + tests).
- Sealed partition: records starting at/after validation end are
  discarded by timestamp before label/feature use; no sealed
  outcome was loaded, summarised or debugged against.

## Verdict: PASS for the Phase 4 causal feature pipeline

Causality is established by construction and test, at the cost of
completion delay. The Phase 2 descriptive state builder remains
valid for description, not for prediction features.
