# CTU-13 qualification (Phase 6)

Verdict: **PARTIAL** — supplementary flow-only scenario/family
generalisation stress test only. Source:
https://www.stratosphereips.org/datasets-ctu13/ ; García et al. 2014,
Computers & Security 45, DOI 10.1016/j.cose.2014.05.011. Licence CC-BY,
version unspecified, with citation (checked 2026-12-30).

Evidence: 13 captures, 7 botnet families, one university network (2011),
~142.9 capture-hours, ~20.6M bidirectional Argus NetFlows. Labels:
Botnet / Normal (verified hosts) / Background (**unverified**, not
benign); `To-Botnet` must not be auto-treated as malicious. Complete
mixed PCAP not public (privacy); public complete PCAP is botnet-only;
CTU-13-Extended adds header-truncated mixed PCAPs — packet-payload
modality comparison is therefore asymmetric and unfair. README infection
times permit approximate onset in some scenarios, manually induced. No
native stage or ATT&CK labels; any mapping is post-hoc interpretation.
Scenario/family holdout possible; dataset public and heavily explored, no
sealed confirmation.

Ratings: flow PASS, packet PARTIAL, alignment PARTIAL, benign PARTIAL,
onset PARTIAL, progression PARTIAL, ATT&CK FAIL, campaigns PARTIAL,
chronological PASS, holdout PARTIAL, explainability PARTIAL,
reproducibility PARTIAL, licence PASS, compute PARTIAL.

Role: leave-one-scenario/family-out flow generalisation, persistence and
alert-burden stress, Normal-vs-Background error separation. Never packet
value, natural onset, progression, ATT&CK, or confirmation claims.
