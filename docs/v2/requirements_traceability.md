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
| R4 | Warn before onset | Conditional onset hazard is evaluated on onset events with lead-time distribution and false alarms per benign hour | 6 | Onset gate evaluated independently of presence results |
| R5 | Forecast attacker progression | Future stage/technique candidates are predicted with abstention, using genuine annotations and a pinned ATT&CK version | 6 | Macro-F1 and per-label metrics reported; no progression claim without this gate |
| R6 | Explain forecasts | Feature/temporal attributions are reproducible and pass top-k faithfulness tests under controlled perturbation | 7 | Faithfulness report |
| R7 | Run offline | A clean machine installs from documentation and runs inference on a supplied capture without network access | 8 | Offline inference test |
| R8 | Reproducible evaluation | Every reported number traces to a commit, config, seed, split definition, and data manifest hash; negative results are preserved | 3, 4, 9 | Final evaluation manifest complete |
| R9 | Honest claim boundaries | Development and confirmation results are distinguished; the sealed partition's exposure is ledgered; leakage features are excluded | 1, 3, 9 | Exposure ledger and leakage exclusion list reviewed |

## Notes

- R4 is the requirement most likely to fail on real data; it is gated
  separately precisely so that R3 success cannot be presented as early
  warning.
- R5 depends on dataset annotation quality established in Phase 1. If the
  qualified dataset's stage/technique labels cannot support progression
  forecasting, R5 is descoped explicitly in the dataset decision, not
  quietly dropped.
