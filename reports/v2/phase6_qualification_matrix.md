# Phase 6 qualification matrix

PASS/PARTIAL/FAIL/UNKNOWN, evidence in candidate reports. No numeric
scores; fundamental FAILs are not averaged away.

| Requirement | CAM-LDS | CSE-CIC-IDS2018 | CTU-13 | UWF-ZeekData22 | AIT-LDS v2.0 + AIT-NDS v2* |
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
| Licence | PARTIAL (logs CC BY 4.0; PCAP UNKNOWN) | PASS | PASS | UNKNOWN | PASS* (LDS CC BY-NC-SA 4.0; NDS CC BY 4.0, separate) |
| Compute feasibility | PARTIAL | PARTIAL | PARTIAL | PASS | PARTIAL* |

*AIT-LDS v2.0 (DOI 10.5281/zenodo.5789064, CC BY-NC-SA 4.0) and
AIT-NDS v2 (DOI 10.5281/zenodo.13168643, CC BY 4.0) licences checked
2026-12-30 and kept separate. AIT-NDS NetFlows are documented as
generated from AIT-LDS v2.0 PCAPs — source-level provenance only, not
proof of individual packet-to-flow alignment, so alignment stays
UNKNOWN pending sample qualification. Ratings remain discovery-stage;
no candidate is fully qualified. A newer AIT-LDS version exists and
must be investigated separately; do not switch versions unchecked.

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
what the AIT-LDS v2.0 + AIT-NDS v2 sample qualification (and CAM-LDS
PCAP-licence/metadata checks) must establish or refute before
acquisition. Sample qualification has not started and is not
automatically authorised.
