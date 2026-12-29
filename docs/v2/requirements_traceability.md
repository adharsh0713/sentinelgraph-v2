# Requirements traceability

The originating problem statement is NTRO's Smart India Hackathon problem
26153, which asks for a system that analyses network traffic and host
telemetry to anticipate infiltration and forecast attacker progression,
including MITRE ATT&CK technique progression, with explainable output. This
file translates that statement into testable requirements. Wording here is a
paraphrase for engineering purposes; the statement itself is the authority.

| ID | Requirement | Testable form | Phase | Gate |
| --- | --- | --- | --- | --- |
| R1 | Ingest packet captures and host telemetry | A supplied PCAP/CSV is parsed into timestamped flow and packet features deterministically; replaying the same input yields identical state sequences | 2 | Deterministic replay and alignment tests pass |
| R2 | Model network-state dynamics | Free-running K-step rollout produces simulated states; per-horizon error is measured against persistence and ridge transition references | 5 | Dynamics report with per-horizon metrics; gate PASS/FAIL recorded |
| R3 | Forecast infiltration | Future attack presence is predicted per horizon and compared with persistence and non-rollout baselines under the frozen protocol | 4, 6 | Presence metrics beat the named baselines or the failure is documented |
| R4 | Warn before onset | **Descoped 2026-12-27**: qualified data has one observable onset; no early-warning claim, burst resumption is not onset | — | Closed by Phase 1 PARTIAL audit decision |
| R5 | Forecast attacker progression | **Exploratory only**: dataset-native stage prediction with abstention; no validated MITRE progression claim | 6 | Macro-F1 and per-label metrics reported as exploratory |
| R6 | Explain forecasts | Feature/temporal attributions are reproducible and pass top-k faithfulness tests under controlled perturbation | 7 | Faithfulness report |
| R7 | Run offline | A clean machine installs from documentation and runs inference on a supplied capture without network access | 8 | Offline inference test |
| R8 | Reproducible evaluation | Every reported number traces to a commit, config, seed, split definition, and data manifest hash; negative results are preserved | 3, 4, 9 | Final evaluation manifest complete |
| R9 | Honest claim boundaries | Development and confirmation results are distinguished; the sealed partition's exposure is ledgered; leakage features are excluded | 1, 3, 9 | Exposure ledger and leakage exclusion list reviewed |

## Notes

- R4 failed on the qualified data (Phase 1 onset gate FAIL) and was
  descoped explicitly on 2026-12-27, so R3 success cannot be presented as
  early warning.
- R5 is retained as exploratory dataset-native stage prediction only; the
  audit does not support a validated MITRE progression claim.

- R1 Phase 2 evidence: `docs/v2/data_pipeline.md`,
  `reports/v2/phase2_data_quality.md`,
  `reports/v2/phase2_packet_alignment.md`,
  `reports/v2/phase2_completion_report.md`. Host telemetry remains
  excluded (unlabelled, clock offsets unverified).
