# UWF-ZeekData22 qualification (Phase 6)

Verdict: **FAIL for progression/onset/world-model purposes**; auxiliary
conn-flow detection baseline at most. Sources: https://datasets.uwf.edu/ ,
Bagui et al. Data 2023, DOI 10.3390/data8010018. Dataset licence
UNKNOWN (checked 2026-12-30): a data licence must not be inferred from
the research paper's licence.

Evidence (official listings/footers inspected, no large download):
downloadable data is Zeek conn-log only (Parquet ~569 MB, CSV subset
~402 MB); **no PCAP present in the current official listing** despite
homepage claims. Labels are tactic names only; Reconnaissance is
9,278,722 of 9,280,869 attack records (99.977%); all post-Discovery
tactics total 61 records. CSV subset retains Recon/Discovery; Parquet
retains rare tactics but they are unlearnable at this support. Benign and
attack traffic were collected in disjoint windows (benign when attack was
impossible) and artificially balanced — date/IP leakage and no in-campaign
pre-attack context. Mission-log labels are manual with ±minutes slop; no
campaign/run/step identifiers released; exact duplicate rows present.

Ratings: flow PASS, packet FAIL, alignment FAIL, benign PARTIAL, onset
FAIL, progression FAIL, ATT&CK PARTIAL, campaigns UNKNOWN, chronological
PARTIAL, holdout FAIL, explainability PARTIAL, reproducibility PARTIAL,
licence UNKNOWN, compute PASS (flow only).

Role: at most deduplicated Recon/Discovery/benign detection sanity check.
Successor UWF-ZeekData24 (dataset paper states CC-BY, version
unspecified — kept separate from the article's CC BY 4.0 licence;
7 tactics) is a cleaner comparator; see discovery report.
