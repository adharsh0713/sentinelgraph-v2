# Phase 6 dataset landscape and discovery

Inclusion rule: credible primary source + benign background + flow and/or
packet data + attack timeline/stage/technique sequence/campaign ground
truth. Generic labelled-flow IDS corpora without progression excluded.

## Discovery candidates (primary sources)

| Candidate | Offers | Key limitation | Licence | Size | Verdict |
|---|---|---|---|---|---|
| AIT-LDS v2.0 (DOI 10.5281/zenodo.5789064), https://zenodo.org/records/5789064 ; AIT-NDS v2 (DOI 10.5281/zenodo.13168643), https://zenodo.org/records/13168643 | 8 enterprise testbeds, 4–6 days each, simulated benign users, scan→webshell→cracking→privesc→remote exec→DNS exfiltration, host logs/Suricata/PCAP, per-line step labels, exact attacker timeline, labelled netflows | Same chain repeated with variation; scripted benign; attack compressed ~1–10 h | AIT-LDS v2.0 CC BY-NC-SA 4.0; AIT-NDS v2 CC BY 4.0 (separate licences, checked 2026-12-30) | AIT-LDS ~130.6 GB compressed total, ~206 GB sum of listed unpacked testbed sizes; scenarios 7.1–26.5 GB compressed | **INCLUDE — strongest enterprise flow/packet+progression candidate; AIT-LDS v2.0 + AIT-NDS v2 are the first sample qualification candidates (not yet qualified). A newer AIT-LDS version exists: record v2.0 specifically, investigate the newer version separately, do not switch without checking provenance, contents and licence** |
| AInception 2025, https://zenodo.org/records/17659656 | 15 simulations, 3 storylines, benign ops + multi-step chains, host/Sysmon, Suricata NetFlow, PCAP fragments, ATT&CK timelines | Military/OT, labels where available, PCAP fragments not guaranteed complete | UNKNOWN | 133.6 GB, small subsets exist | INCLUDE CONDITIONALLY pending licence/PCAP audit |
| CICAPT-IIoT2024, https://www.unb.ca/cic/datasets/iiot-dataset-2024.html | APT29-inspired, >20 techniques/8 tactics, PCAP + provenance + CALDERA attack_info timestamps, ~99.5% benign, ~168 h | IIoT/NS3 simulated, single campaign style, flow labels derived by alignment | No licence on UNB page — hard gate | ~10 GB | INCLUDE CONDITIONALLY, licence gate |
| UWF-ZeekData24, https://datasets.uwf.edu/ | 4-week range, Zeek+PCAP+mission logs, ATT&CK labels, benign | Scripted exercises, narrow techniques, timetable progression | CC-BY, version unspecified (dataset paper; separate from article CC BY 4.0; checked 2026-12-30) | Unknown | INCLUDE as ATT&CK flow comparator |
| DAPT 2020 | Stage/activity labels, benign day then staged attack | Unraveled lineage (not independent), licence unknown, PCAP unverified | Unknown | ~460 MB | Low priority conditional |
| SCVIC-APT-2021 | Stage-labelled flows incl. lateral movement/pivoting | PCAP/timeline/licence unverified, gated access | Unknown | 315,607 rows | Conditional only |
| DARPA TC / OpTC | Real red-team APT, provenance, benign enterprise | No raw PCAP, sparse imperfect ground truth | Public domain/Distribution A | OpTC ~1 TB | Provenance complement, not packet corpus |
| LANL 2015/2017 | Real enterprise benign realism, red-team labels | No PCAP/stage labels, anonymised, huge | CC0 | ~12 GB+ | Benign/flow realism complement |
| ProvICS 2026 | ICS campaigns, PCAP, ATT&CK windows | OT/Modbus only, tiny events | CC BY-NC 4.0 | ~30 GB | Only if OT scope wanted |
| OTRF compound APT29/3 | ATT&CK emulation timelines, some PCAP | Short runs, little benign, licence conflict MIT vs GPL-3.0 | Resolve first | Small | Technique-timeline validation only |
| SOCBED / LID-DS | Reproducible testbed / CVE scenarios with captures | Log-first / short runs, data licence ambiguous | Unknown/ambiguous | Unknown–13 GB | Generation references |

Watchlist (release/licence not located): cAPTure 2026, Multi-source LAN
2026, Windows-APT 2025 (host-only, CC BY 4.0).
Excluded with reasons: CIC-IDS2017, UNSW-NB15, ToN-IoT, Edge-IIoTset,
WUSTL, NF-UQ-NIDS (no progression/modality), CERT (no network telemetry),
BETH (no flow/PCAP/stages).

## AttackBed controlled capture (Strategy C evidence)

AttackBed (GPL-3.0, OpenStack/OpenTofu/Ansible) + AttackMate demonstrably
produces technique-timestamped attacks with Suricata NetFlow/PCAP and host
logs (CAM-LDS is the proof). It lacks benign user simulation; adding a
multi-day benign workload generator, clock sync, isolated lab networking
and repeated variants is feasible but heavy custom work. Resource
requirements unverified from primary docs. Generation is a fallback if
existing corpora fail qualification — AIT-LDS/AInception already provide
most of this without building a range.
