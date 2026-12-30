# Phase 6 qualification matrix

PASS/PARTIAL/FAIL/UNKNOWN, evidence in candidate reports. No numeric
scores; fundamental FAILs are not averaged away.

| Requirement | CAM-LDS | CSE-CIC-IDS2018 | CTU-13 | UWF-ZeekData22 | AIT-LDS v2* |
|---|---|---|---|---|---|
| Flow telemetry | UNKNOWN | PARTIAL | PASS | PASS | PARTIAL* |
| Raw packet | PARTIAL | PARTIAL | PARTIAL | FAIL | PARTIAL* |
| Packet-flow alignment | PARTIAL | FAIL | PARTIAL | FAIL | UNKNOWN* |
| Benign behaviour | FAIL | PARTIAL | PARTIAL | PARTIAL | PARTIAL* |
| Attack onset | FAIL | FAIL | PARTIAL | FAIL | PARTIAL* |
| Temporal progression | PASS | FAIL | PARTIAL | FAIL | PASS* |
| ATT&CK labels | PASS | PARTIAL | FAIL | PARTIAL | PARTIAL* |
| Multiple campaigns | PARTIAL | PARTIAL | PARTIAL | UNKNOWN | PARTIAL* |
| Chronological eval | PARTIAL | PARTIAL | PASS | PARTIAL | PARTIAL* |
| Campaign holdout | PARTIAL | FAIL | PARTIAL | FAIL | PARTIAL* |
| Explainability | PASS | PARTIAL | PARTIAL | PARTIAL | PASS* |
| Reproducibility | PARTIAL | PARTIAL | PARTIAL | PARTIAL | UNKNOWN* |
| Licence | UNKNOWN | PASS | PASS | PASS | UNKNOWN* |
| Compute feasibility | PARTIAL | PARTIAL | PARTIAL | PASS | PARTIAL* |

*AIT-LDS ratings are discovery-stage, pending primary-record licence
verification and one-scenario sample audit; they are not yet qualified.

## Per-task suitability

| Task | CAM-LDS | CSE-CIC-IDS2018 | CTU-13 | UWF-22 | AIT-LDS* |
|---|---|---|---|---|---|
| Attack presence | FAIL (no benign) | PARTIAL | PARTIAL | PARTIAL | PARTIAL* |
| Attack onset | FAIL | FAIL | PARTIAL | FAIL | PARTIAL* |
| Temporal dynamics | PARTIAL | PARTIAL | PARTIAL | FAIL | PARTIAL* |
| Progression | PASS | FAIL | FAIL | FAIL | PASS* |
| ATT&CK prediction | PASS | FAIL | FAIL | PARTIAL | PARTIAL* |
| Flow/packet complementarity | UNKNOWN | PARTIAL | FAIL | FAIL | UNKNOWN* |
| Explainability | PASS | PARTIAL | PARTIAL | PARTIAL | PASS* |

No candidate passes everything. In particular **no qualified candidate
yet proves same-capture flow+packet alignment with benign traffic and
step-level progression simultaneously** — that conjunction is exactly
what the one-scenario AIT-LDS sample audit (and CAM-LDS metadata/sample
checks) must establish or refute before acquisition.
