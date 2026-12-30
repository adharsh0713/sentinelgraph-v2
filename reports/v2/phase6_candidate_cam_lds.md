# CAM-LDS qualification (Phase 6)

Verdict: **PARTIAL** — attack-progression/ATT&CK supplement only; not a
standalone presence/onset dataset. Sources: paper
https://arxiv.org/html/2603.04186v1 , journal
https://link.springer.com/article/10.1007/s10207-026-01318-x , AttackBed
https://github.com/ait-testbed/attackbed , records
https://zenodo.org/records/18861762 (logs) and
https://zenodo.org/records/18701095 (PCAP).

Evidence: 7 scenarios, 34 variant simulations, 243 labelled attack steps;
81 techniques / 97 sub-techniques / 13 tactics (ATT&CK Enterprise v18.1),
per-step multi-label, expert cross-checked. AttackMate emits timestamped
step output; minimum 15 s between steps; delayed events can fall outside
step intervals (authors' warning). 18 log sources incl. Wazuh/Suricata
alerts; NetFlows and PCAP captured via Suricata, released separately.

Fatal limitation for presence/onset: **no benign workload** — idle network,
explicitly documented; only idle background events, filtered against a
10-minute pre-attack baseline. No false-alarm rate can be established.
AttackBed has no benign user-simulation module; generating benign traffic
is custom work on an OpenStack deployment.

Licences (checked 2026-12-30, kept separate): main log/flow record
18861762 is CC BY 4.0; separate PCAP record 18701095 is licence UNKNOWN —
the main record's licence does not apply to the PCAP archive, and PCAP
acquisition is gated on verifying it (code GPL-3.0 is not a data licence).
Remaining unknowns: file inventory/sizes/checksums, NetFlow
schema/format/capture point, PCAP archive-to-run mapping and timebase,
timestamp precision/clock sync. Reported PCAP scale ~182 GB is
unverified. Leakage: audit-log `key=` fields embed technique labels and
Wazuh alerts carry MITRE mappings — strip before any feature use.

Ratings: flow UNKNOWN/PARTIAL, packet PARTIAL, alignment PARTIAL, benign
FAIL, onset FAIL, progression PASS, ATT&CK PASS, campaigns PARTIAL
(7 scenarios, variant branches, S1 = 18/34 runs), chronological PARTIAL,
holdout PARTIAL, explainability PASS, reproducibility PARTIAL, licence
PARTIAL (logs/flows CC BY 4.0; PCAP UNKNOWN), compute PARTIAL/FAIL.

Role: supplementary progression/ATT&CK-stage and log-alert
explainability dataset, conditional on the separate PCAP licence being
verified before acquisition. Never alone for presence/onset.
