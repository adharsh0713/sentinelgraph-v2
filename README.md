# SentinelGraph v2

Can the near future of a network under attack be simulated well enough to
forecast infiltration before it completes? SentinelGraph v2 learns a
state-transition (world) model of network telemetry, `P(S_t+1 | S_t)`, rolls
it forward K steps, and forecasts three separate targets from observed and
simulated trajectories:

1. **Future attack presence** — will malicious activity be present in a
   future window?
2. **Conditional onset hazard** — given no attack yet, what is the
   probability an attack begins in the next window?
3. **Future attack progression** — which attack stages or techniques are
   likely to appear next?

Each target has its own evaluation gate. A good state-dynamics score never
substitutes for a failed risk or progression result, and no early-warning or
MITRE-progression claim is made without its own passing gate.

## Status

Phase 0 (project setup and specification). No model results exist yet; this
README reports results only after they are verified. Development proceeds in
phases, each merged through a pull request after its acceptance gate passes:

| Phase | Scope | Gate |
| --- | --- | --- |
| 0 | Project setup and specification | CI green, specification reviewed |
| 1 | Dataset qualification | Audit reviewed before model design |
| 2 | Canonical flow and packet pipeline | Deterministic, leakage-free state construction |
| 3 | Targets, labels, temporal splits | Label provenance and split protocol frozen |
| 4 | Baseline experiments | Baselines reproduce saved metrics |
| 5 | World model | K-step dynamics vs persistence and ridge references |
| 6 | Infiltration and MITRE forecasting | Independent risk and progression gates |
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
scripts/                 audit, training, and prediction entry points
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

Code is MIT-licensed (see `LICENSE`). Any dataset used by this project keeps
its own licence, verified from its primary source and recorded in
`data/README.md`; dataset files are never redistributed through this
repository.
