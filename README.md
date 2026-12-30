# SentinelGraph v2

Can the near future of a network under attack be simulated well enough to
forecast infiltration before it completes? SentinelGraph v2 learns a
state-transition (world) model of network telemetry, `P(S_t+1 | S_t)`, rolls
it forward K steps, and forecasts future malicious activity from observed
and simulated trajectories. The Phase 1 dataset audit (below) reduced the
scope to what the qualified data can support:

1. **Future attack presence** — will malicious activity be present in a
   future window? Evaluated only as same-campaign future-presence
   prediction, always against a mandatory persistence baseline.
2. **Dataset-native stage prediction (exploratory)** — which of the
   dataset's own stage labels appear next? This is exploratory research
   only; it is not validated MITRE ATT&CK progression.

Conditional onset hazard and all early-warning claims are **descoped**:
the qualified dataset contains no usable attack onset (the APT campaign is
already active 82 minutes after capture start, leaving one observable
onset), and activity-burst resumption is not attack onset. No second
dataset will be acquired for this. A good state-dynamics score never
substitutes for a failed risk result.

## Status

**Unraveled research track: completed and closed.** Phases 0–5 are
implemented and merged. The limitations and PARTIAL verdicts of
Phases 1–5 remain documented in their completion reports and are not
superseded. Unraveled predictive development is stopped and the track is
retrospective research only: campaign-specific identifiability fails
(Phase 4), no legitimate observable campaign-conditioning signal exists,
and global future presence (G1) has not established an independent
global predictive task — its development/validation labels are
numerically identical to the APT-labelled experiment, with zero AA-only
positive origins. APT-only results are retrospective research, not a
deployable campaign-specific predictor. No world model was built on
Unraveled and its results do not justify one.

**Overall SentinelGraph project: active.** Phase 6 (dataset expansion,
qualification and research recovery) is underway: qualifying data that
can support the original NTRO SIH 26153 objective — flow+packet
telemetry, temporal dynamics, multi-step forecasting, progression and
ATT&CK mapping, explainability, offline interface — against the frozen
specification in `docs/v2/dataset_qualification_spec.md`. Strategy B
(multi-dataset) is accepted conditionally; Phase 6 overall is PARTIAL
and no candidate is fully qualified. AIT-LDS v2.0 + matching AIT-NDS v2
are the first sample qualification candidates; CAM-LDS is a
supplementary progression dataset conditional on its separate PCAP
licence. No model training, dataset download, sample qualification or
full acquisition is authorized automatically. The phase plan below is the
original plan, retained for reference.

| Phase | Scope | Gate |
| --- | --- | --- |
| 0 | Project setup and specification | CI green, specification reviewed |
| 1 | Dataset qualification | Audit reviewed before model design |
| 2 | Canonical flow and packet pipeline | Deterministic, leakage-free state construction |
| 3 | Targets, labels, temporal splits | Label provenance and split protocol frozen |
| 4 | Baseline experiments | Baselines reproduce saved metrics |
| 5 | World model | K-step dynamics vs persistence and ridge references |
| 6 | Presence forecasting; exploratory dataset-native stage prediction | Independent risk gate; no MITRE-progression claim |
| 7 | Explainability | Measurable faithfulness under perturbation |
| 8 | Offline application | Clean-machine offline inference |
| 9 | Independent evaluation and release | Sealed confirmation run, full manifest published |

## Design commitments

- **Dataset first.** The candidate dataset is audited for stage coverage,
  packet-to-flow-to-annotation alignment, timestamp sanity, and split
  feasibility before the model design depends on it (Phase 1).
- **Sealed confirmation partition.** Reserved before any modelling, recorded
  in an exposure ledger, and touched only for the final confirmation run.
- **Leakage exclusions.** Defender-response labels, NIDS alerts, and attacker
  signature identity are never model features.
- **Explicit ATT&CK mapping.** Dataset stages are mapped to ATT&CK tactics
  and techniques in a written table, including unmapped and ambiguous cases;
  no 1:1 correspondence is assumed.
- **Negative results are kept.** Failed gates and inconclusive experiments
  are committed with the same evidence as passing ones.
- **No data in git.** Captures, flow datasets, host logs, and checkpoints
  stay outside the repository; manifests, checksums, and configs are in git.

## Repository layout

```
configs/                 data, model, and evaluation configuration
data/                    download instructions and dataset manifests (no data)
docs/v2/                 problem formulation, requirements, architecture, audits
docs/adr/                architecture decision records
src/sentinelgraph_v2/    ingest, features, state, labels, models, rollout,
                         mitre, explainability, evaluation
scripts/                 audit, benchmark, and pipeline entry points
app/                     offline application (Phase 8)
tests/                   unit and contract tests (synthetic fixtures only)
reports/                 experiment reports and result artefacts
models/                  checkpoint policy (weights are release artefacts)
```

## Development

```bash
pip install -e ".[dev]"
ruff check .
mypy src
pytest -q
```

Work happens on `phase/<nn>-<name>` branches and merges to `main` through a
pull request with passing CI. `main` is protected: direct pushes are blocked
and the CI checks must pass. Because this is a single-maintainer repository,
an approving review is not required (the author cannot approve their own pull
request); the pull request itself is the review record, with its acceptance
gate stated explicitly.

## Licence

Code is MIT-licensed (see `LICENSE`). The Unraveled dataset licence is
**unverified**: no explicit licence was verified from a primary source as
of 2026-12-27 (research use with citation, no redistribution). The MIT code
licence does not apply to the dataset. See `data/README.md`; dataset files
are never redistributed through this repository.
