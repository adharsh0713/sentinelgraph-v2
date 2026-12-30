# Dataset Qualification Specification (Phase 6, frozen before candidate selection)

Date: 2026-12-30. This specification was written before candidate evidence
was integrated, so requirements cannot be retrofitted to a preferred
dataset. It translates NTRO SIH 26153 (AI-based Network Attack Forecasting
from Network Traffic Data) into auditable dataset requirements.

## Intended system (unchanged objective)

Flow + packet ingestion; structured network-state/graph representation;
temporal state-transition dynamics; multi-step rollout; future malicious
activity and attacker-progression likelihood; defensible attack stages with
supported MITRE ATT&CK mapping; explanations; offline CLI/local interface
for PCAP/CSV input with risk-timeline output; measurable performance
against non-temporal and temporal baselines. Static intrusion
classification alone does not satisfy the objective.

## Requirements

### A. Flow telemetry
Timestamped flows; source/destination ports; protocol; packet/byte counts;
duration; TCP flags; inter-arrival timing; directional information where
available; other behavioural features. Schema must be inspected, not
assumed from marketing text.

### B. Packet telemetry
Raw or sufficiently detailed PCAP; timestamps; packet lengths; TTL; TCP
flags/window; fragmentation; retransmission-derivable fields; direction
and sequencing; reliable packet-to-flow alignment **from the same
capture**. An unrelated PCAP is not complementary evidence.

### C. Temporal attack ground truth
Attack start/end timestamps; attack-step timestamps; campaign/scenario
identifiers; technique labels; tactic/stage annotations; multiple
independently observable episodes; lead-in and post-attack traffic;
annotations traceable to capture intervals.

### D. Benign traffic
Normal user/system activity; benign background; idle intervals;
normal-vs-malicious distinction; simulated/observed/synthetic provenance
stated. Attack-only corpora cannot establish false-alarm rates.

### E. Experimental independence
Development/validation separation; campaign/scenario/run holdout;
chronological evaluation; independent confirmation; multiple episodes.
Prior exposure of the project team to a dataset (e.g. CSE-CIC-IDS2018 in
the frozen v1 project) must be disclosed and confirmation design must not
pretend the data is unseen by the researchers.

### F. Legality and reproducibility
Licence verified from primary sources, per component (PCAP licence
separately where hosted separately); citation; download/unpacked size;
extraction scripts; SHA-256 or equivalent; reproducible acquisition. One
component's licence never transfers to another by assumption.

## Verdict scale

PASS / PARTIAL / FAIL / UNKNOWN per requirement, with evidence. No
arbitrary numeric scores: a FAIL in a fundamental requirement (benign
traffic for false-alarm claims, onset labels for onset claims, alignment
for flow+packet claims) cannot be averaged away. Separate suitability
verdicts are required for: attack presence, attack onset, temporal
dynamics, attack progression, ATT&CK technique/tactic prediction,
flow/packet complementarity, explainability.

## Prohibitions carried into Phase 6

No model training; no world model/GRU/Transformer/GNN; no large-scale
acquisition before strategy approval; no rewriting Phase 1–5 results; no
Unraveled outcomes used to justify new claims; no invented ground truth;
no dataset content in Git.
