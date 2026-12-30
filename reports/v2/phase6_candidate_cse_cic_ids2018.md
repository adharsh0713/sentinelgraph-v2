# CSE-CIC-IDS2018 qualification (Phase 6)

Verdict: **PARTIAL** retrospective development/stress corpus; **FAIL** as
unseen confirmation, onset, or progression ground truth. Sources:
https://www.unb.ca/cic/datasets/ids-2018.html ,
https://registry.opendata.aws/cse-cic-ids2018/ , Liu et al. IEEE CNS 2022,
Cantone et al. IEEE Access 2024.

**Prior-exposure disclosure:** the frozen SentinelGraph v1 project
previously used this dataset. No v1 code/results are imported; any v2 use
is retrospective/known-distribution, never sealed or unseen evidence.

Evidence: 7 scenarios, 10 capture days (every day contains attacks, no
benign-only day), published schedule with start/finish times and
attacker/victim IPs, profile-generated benign traffic, full PCAPs, host
logs, 80+ CICFlowMeter features (~16.2M flows). Labels are schedule +
IP/port/protocol rules, not per-flow verified maliciousness — IP, port,
protocol, timestamp and tool-fingerprint leakage are structural.
Infiltration narrative implies a multi-step chain but released labels are
a single class with no stage timestamps; delivery descriptions conflict.
Known defects: ~7.5% mislabelled flows (Liu et al.), attempted/closed-port
flows labelled as attacks, 7 of 10 CSVs truncated at 1,048,575 rows,
410,707 exact duplicates, 12-hour timestamp faults, feature errors.
Alignment FAIL in released form (no flow/packet/log IDs, IPs absent in
most CSVs); PARTIAL only via PCAP re-extraction derivative (Liu improved,
LycoS-Unicas, NF-*), which must be pinned as a derivative dataset.

Licence PASS: official UNB redistribution permission — redistribute/
republish/mirror in any form, including attribution (citation) and the
AWS-link requirement (checked 2026-12-30; no SPDX identifier is claimed
or invented for these terms). No published checksums; sizes
unofficial (flows ~6.4 GB, PCAP+logs ~0.5 TB — selective extraction only).

Ratings: flow PARTIAL, packet PARTIAL, alignment FAIL, benign PARTIAL,
onset FAIL, progression FAIL, ATT&CK PARTIAL (analyst mapping only),
campaigns PARTIAL, chronological PARTIAL (family/date confounding),
holdout FAIL, explainability PARTIAL, reproducibility PARTIAL, licence
PASS, compute PARTIAL.

Role if used: disclosed retrospective stress data via corrected
derivative, dedup-before-split, day/host-grouped splits, leakage
ablations. Never onset/progression/confirmation claims.
