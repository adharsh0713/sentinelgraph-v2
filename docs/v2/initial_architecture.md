# Initial architecture

This is the Phase 0 architecture proposal. Interfaces are refined per phase.
The Phase 1 audit closed PARTIAL and the accepted scope (2026-12-27) is:
same-campaign future-presence prediction with mandatory persistence
baseline, exploratory dataset-native stage prediction only, onset /
early-warning descoped, no validated MITRE progression, Phase 2 not begun
and research paused pending resource allocation. References below to onset
hazard and progression heads are superseded by that scope.

## Pipeline

```
PCAP / flow CSV / host logs
        |
        v
ingest/     canonical parsing, packet-to-flow association, timestamp alignment
        |
        v
features/   flow-level and packet-level features, versioned feature schema
        |
        v
state/      deterministic windowed network states S_t (no future leakage)
        |
        +------------------------------+
        v                              v
models/ (baselines,          rollout/  recursive K-step simulation
         temporal classifier)          of the world model
        |                              |
        +--------------+---------------+
                       v
models/ forecasting heads: presence; exploratory dataset-native stage
mitre/  explicit stage-to-ATT&CK mapping, pinned taxonomy version
explainability/ attribution + faithfulness tests
evaluation/ splits, metrics, benchmark protocol, reporting
```

## Components

- **`ingest/`** — PCAP parser, flow parser, canonical record format.
  Packet-to-flow association must be demonstrable on samples: a labelled flow
  traces back to packets in a capture window.
- **`features/`** — flow and packet features with a versioned schema
  (`feature_schema.md`, Phase 2). Direction and temporal aggregation are
  defined here, with coverage/missingness handling.
- **`state/`** — builds the windowed state sequence. Deterministic replay is
  a tested contract: same input, same states, no future-data leakage.
- **`labels/`** — presence target; exploratory dataset-native stage labels
  constructed from annotations with documented provenance (Phase 3).
- **`models/`** — matched baselines first (persistence, current-window and
  history logistic regression, tree ensemble, temporal classifier without
  rollout, ridge transition reference), then the world model (temporal
  encoder, latent transition, next-state decoder) and forecasting heads.
  Deterministic dynamics before any distributional modelling.
- **`rollout/`** — recursive simulation and multi-step rollout loss.
  Training covers the full claimed horizon.
- **`mitre/`** — pinned ATT&CK taxonomy, explicit mapping table, exploratory stage labels
  label construction with abstention.
- **`explainability/`** — integrated gradients, temporal attribution,
  feature masking, top-k faithfulness evaluation.
- **`evaluation/`** — chronological and campaign-level splits, the sealed
  confirmation partition and its exposure ledger, metrics, and the frozen
  benchmark protocol shared by baselines and the world model.

## Cross-cutting rules

- Configuration lives in `configs/`; every experiment records its config,
  seed, split identifiers, and data manifest hash.
- CI runs lint, type checks, and unit tests on synthetic fixtures only; it
  never downloads datasets or trains models.
- Data and checkpoints stay out of git; manifests and reports are in git.
- Each phase merges through a pull request stating its acceptance gate
  (PASS / FAIL / INCONCLUSIVE) with evidence.
