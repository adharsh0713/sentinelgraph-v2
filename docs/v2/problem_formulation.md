# Problem formulation

## Question

Given timestamped network telemetry (packet captures, derived flows, and host
logs) up to time `t`, can a learned model of network-state dynamics simulate
the next K states well enough to forecast attack presence, attack onset, and
attack progression earlier or more accurately than non-simulating baselines?

## State and dynamics

Telemetry is aggregated into a sequence of network states `S_t`, one per time
window, built deterministically from flow-level and packet-level features
(Phase 2 defines the schema). The world model learns the transition
distribution `P(S_t+1 | S_t)` and supports free-running K-step rollout:
simulated states are fed back as inputs, so prediction error compounds
exactly as it would at deployment. Training covers the full claimed forecast
horizon; a model trained for three steps is never advertised as a six-step
simulator.

## Three separate targets

The targets are defined, trained, and gated independently (Phase 3 freezes
the exact label semantics):

1. **Future attack presence.** Probability that malicious activity is present
   in window `t + h`, for each horizon `h` in the claimed range. This target
   is dominated by persistence once an attack is under way, so it is always
   reported against a persistence baseline.
2. **Conditional onset hazard.** Probability that an attack begins in window
   `t + h`, conditioned on no attack activity up to `t`. This is the
   early-warning target and the hardest: it is evaluated on onset events and
   lead-time distribution, not on window-level accuracy.
3. **Future attack progression.** Which attack stages or ATT&CK techniques
   appear in future windows, as a candidate set with an explicit abstention
   option. Progression is evaluated per label (macro-F1 and per-label
   metrics), never as a single accuracy number.

## Claim boundaries

These rules are permanent and exist because each one was learned from a
concrete failure mode in earlier work:

- **No claim without its own gate.** Dynamics quality, presence forecasting,
  onset hazard, and progression each pass or fail independently. A strong
  result on one never substitutes for a failed result on another.
- **Early warning must be demonstrated on onsets.** Window-level detection
  scores, however high, do not establish early warning.
- **Sealed confirmation partition.** A confirmation partition is reserved
  before any modelling begins and recorded in an exposure ledger
  (`docs/v2/exposure_ledger.md`, created when splits are frozen in Phase 3).
  Development metrics are labelled as development metrics; only the sealed
  run supports confirmation claims. If the dataset cannot support a sealed
  partition, that cap on claims is stated wherever results are reported.
- **Leakage exclusions.** Defender-response labels, NIDS (e.g. Snort) alerts,
  and attacker signature identity are label-side information and are never
  used as features. Host/IP identity features are treated as memorisation
  risks and ablated explicitly.
- **Explicit ATT&CK mapping.** Dataset stage labels are not ATT&CK tactics.
  The mapping is a written table with unmapped and ambiguous cases called
  out; technique labels are used only where the dataset genuinely annotates
  them, with the ATT&CK version pinned.
- **Negative results are published.** Failed and inconclusive gates are
  committed with their evidence, not deleted or silently retried until they
  pass.
- **Timestamps are verified, not trusted.** Clock format, timezone, and
  monotonicity of every telemetry source are checked in the dataset audit;
  a silently misparsed clock invalidates every temporal claim downstream.

## Non-goals

- Real-time or production deployment; the application target is offline
  inference on supplied captures (Phase 8).
- Attribution of attacks to real-world actors or hosts beyond what the data
  annotates.
- Detection claims on traffic unlike the qualified dataset; generalisation
  is claimed only where a holdout actually tests it.
