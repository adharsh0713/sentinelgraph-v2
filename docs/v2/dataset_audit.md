# Dataset audit: Unraveled (DAPT2021)

Phase 1 qualification audit, 2026-12-27. Every number below is produced by
`scripts/audit_dataset.py` and recorded in `reports/v2/dataset_audit.json`;
downloaded files and checksums are in `data/manifests/dataset_manifest.json`.
Reproduce with:

```bash
python scripts/audit_dataset.py --data-dir <unraveled-dir> \
  --out reports/v2/dataset_audit.json \
  --pcap <unraveled-dir>/raw/network-captures/Week5_Day4_06242021/net1013x.pcap \
  --pcap-flow-file <unraveled-dir>/processed/network-flows/Week5_Day4_06242021/net1013x_Flow_labeled.csv
```

## Headline verdict

**PARTIAL** (accepted 2026-12-27 with reduced scope; see
`dataset_decision.md`). Unraveled is usable as a development benchmark for
same-campaign future attack-presence forecasting and, exploratory only,
dataset-native stage prediction. It does not support conditional onset
hazard or any early-warning claim:
the APT campaign is already active on the first capture day, and there are
only two attacker signatures in the flow labels, one of which performs
reconnaissance only. Several catalogue descriptions of this dataset do not
match the distributed data (signature names, stage set, size, labelled host
logs, Snort format); details below. The per-target decision is in
`dataset_decision.md`. Phase 2 does not begin; research is paused pending resource allocation.

## Provenance and download route

- **Dataset:** Unraveled, also distributed as DAPT2021. Semi-synthetic APT
  dataset: a simulated medium-sized company on a cloud platform, synthetic
  user behaviour, and three attacker groups (amateur `AH`, skilled `SH`,
  `APT`) over roughly six weeks in 2021.
- **Paper:** Myneni et al., "Unraveled — A semi-synthetic dataset for
  Advanced Persistent Threats", *Computer Networks* 227 (2023), 109688.
  DOI: 10.1016/j.comnet.2023.109688.
- **Primary distribution:** public AWS S3 bucket `dapt2021`
  (`https://dapt2021.s3.amazonaws.com/README.txt`), linked from the COMIDDS
  catalogue entry. The bucket README names the source repository
  (`gitlab.thothlab.org/dapt2021/apt-dataset`) and states the bucket is
  public and the dataset is "intended for research purposes".
- **Licence:** no explicit licence text was found in the bucket README or
  the COMIDDS entry, and the GitLab host was unreachable from this
  environment (TLS connection reset on clone and raw-file requests) on
  2026-12-27, so a catalogue claim of GPL-3.0 could not be verified from a
  primary source. Consequence adopted for v2: research use with citation,
  **no redistribution** of dataset files or derived fixtures through this
  repository, and the licence question stays open in the dataset decision.
- **Bucket inventory (listed 2026-12-27):** 523 objects, 480.7 GB total.
  Raw network captures dominate: 187 PCAPs, 476.6 GB. Processed NFStream
  flows: 175 CSVs, 3.72 GB. Raw host logs: 131 files, 0.36 GB. Processed
  Snort aggregate: 12.6 MB. `processed/host-logs/` exists in the bucket but
  is **empty** — labelled host logs are not distributed through S3.
  The often-quoted "~22 GB" size does not match the bucket; the bucket
  README itself warns of 1 TB storage for a full download.
- **What was downloaded for this audit:** all processed flows, the
  processed Snort aggregate, all raw host logs, and raw Snort logs
  (326 objects, 4.11 GB), plus one sampled raw PCAP for packet-to-flow
  alignment. Full raw captures (476.6 GB) were not downloaded; packet-level
  conclusions are sample-based and labelled as such. Every downloaded file
  is recorded with size and SHA-256 in
  `data/manifests/dataset_manifest.json`. Data lives outside git.

## Processed flows: coverage

173 flow CSVs, 6,877,157 rows, 89 columns (85 NFStream features plus the
four labels). Benign 6,779,914 rows (98.59%); malicious 97,243 (1.41%).
Flow timestamps (epoch milliseconds, UTC) span 2021-05-26T18:02:56Z to
2021-07-06T06:42:18Z.

Stage counts:

| Stage | Flows |
| --- | ---: |
| Benign | 6,779,914 |
| Reconnaissance | 34,796 |
| Lateral Movement | 27,445 |
| Establish Foothold | 27,118 |
| Data Exfiltration | 7,522 |
| Cover up | 362 |

The distributed stage set differs from catalogue descriptions: there is a
`Data Exfiltration` stage and **no `Maintain Access` stage** (`Maintain
Access` appears as an Activity under Lateral Movement). `Cover up` is 362
flows inside a single ~1.7-hour window on 2021-07-02.

Signature counts: `None` 6,779,914; `APT` 63,125; `AA` 34,111; `nan` 7.
There is **no skilled-hacker (`SH`) signature in the flow labels**, and the
amateur signature is `AA`, not `AH`. Cross-tabulated: `AA` performs
Reconnaissance only (34,111 flows, 2021-06-27 to 2021-07-01); every other
stage is `APT` only, plus 685 APT reconnaissance flows. Seven Establish
Foothold flows have signature `nan`.

Activity values (11 malicious): Maintain Access 27,128; Encrypted Channel:
Symmetric Cryptography 27,111; Bruteforce: Password Guessing 22,656; Active
Scanning: Scanning IP Blocks 11,450; Data Transfer Size Limits 6,988;
Remote System Discovery 1,002; Exfiltration over C2 channel 446; Remove
Traces 362; Unsecured Credentials 88; Hijack Execution Flow: Path
Interception by PATH Environment Variable 7; Active Scanning: Vulnerability
Scanning 5. Activity-to-stage mapping is almost deterministic (see
`annotation_mapping.md`); Remote System Discovery splits across
Reconnaissance (685) and Lateral Movement (317).

DefenderResponse: `Benign` 6,842,361; `Detected` 34,796 — exactly the
Reconnaissance flows, and nothing else. There is no `Mitigated` value in the
flows. DefenderResponse is therefore a deterministic function of Stage:
using it as a feature would be direct label leakage, and it carries no
independent defender-behaviour signal in this distribution.

Malicious volume is heavily concentrated late: daily malicious flows are
0–291 from 2021-05-26 to 2021-06-20 (with several zero days), then 969 on
Week5 Day1 rising to 39,877 on Week6 Day2 (2021-06-29). The early APT
presence is a low-rate Lateral Movement / Maintain Access beacon (tens of
flows per day), not an onset sequence.

Per capture-point file prefix, malicious flows appear only in `net1013x`
(34,122), `netgw` (59,017), `net1014x` (2,948), and `net1015x` (1,156);
`net1011x` and `net1012x` are entirely benign. Capture-point identity is
thus itself a strong label correlate and must be handled as a leakage /
shortcut risk in feature design.

## Packet-to-flow-to-annotation alignment (sampled)

One raw capture was downloaded and parsed packet by packet:
`Week5_Day4_06242021/net1013x.pcap` (130,875,392 bytes, 257,356 packets,
2021-06-24T07:05:02Z to 2021-06-25T07:21:30Z), matched against its labelled
flow file (2,914 malicious, 6,948 benign flows). Sampled 200 malicious and
200 benign flows evenly across the file; a flow matches if packets with its
5-tuple (either direction) fall inside [first_seen − 1s, last_seen + 1s].

- Malicious: 200/200 sampled flows have packets in window, and 200/200 have
  packet counts exactly equal to the flow's `bidirectional_packets`.
- Benign: 198/200 on both checks.

Packet-to-flow alignment is therefore demonstrable and exact on this sample.
This is one capture on one day; it does not verify the other 186 captures,
and full packet-level work would require downloading captures selectively
(476.6 GB for all of them).

## Host logs and Snort

Raw host logs: 130 files, 361 MB, 928,244 lines/rows across 13 hosts
(Windows event CSVs 561,742 rows; Linux syslog/auth/audit; 19 Kali attacker
logs). They are **unlabelled** in the bucket, and `processed/host-logs/` is
empty, so labelled host-log supervision is not available from the primary
distribution despite catalogue claims. Host-log timestamps also need care:
Linux logs span 2021-05-24 to 2021-07-13 (outside the flow window), syslog
has no year or timezone, and Windows event times are naive 12-hour-clock
strings spanning 2020-07-27 to 2021-07-17 (pre-existing event history).
See `timeline_analysis.md`.

`processed/nids/all_snort` (12.6 MB) is not text Snort alerts: its magic
bytes are libpcap (`d4c3b2a1`). It is a packet capture under a Snort name.
Raw Snort logs (24 files, 13 MB) do exist under `raw/nids/`. NIDS output
remains label-side information and is excluded from features regardless.

## Data-quality defects found

1. **Unquoted commas in `user_agent`** shift columns in 13,169 rows
   (0.19%). Naive CSV parsing silently corrupts the four labels on those
   rows. The audit recovers labels from the last four fields and counts
   malformed rows; any pipeline must do the same or drop them explicitly.
2. **Rows are not time-ordered** within files: 1,658,816 first-seen
   decreases across consecutive rows. Sorting by timestamp is mandatory
   before state construction; file order means nothing.
3. **Exact duplicate flow keys across files:** 13,963 rows share
   (src, dst, ports, protocol, first_seen) with an earlier row, consistent
   with overlapping capture folders (e.g. Week4 Day1 and Day2 both dated
   2021-06-15; Day03, Day3_7, and Day4 overlap 2021-06-16/17). Folder
   boundaries are not a clean temporal partition; deduplication and a
   single canonical timeline are Phase 2/3 requirements.
4. **Label anomalies:** 7 flows with signature `nan`; no missing labels
   otherwise; no negative durations; no last-before-first timestamps.

## Leakage and memorisation risks

- **DefenderResponse** = deterministic function of Stage (above). Excluded.
- **Signature** identity: excluded as a feature; two signatures only.
- **IP memorisation:** malicious flows have only 6 unique source IPs and 5
  unique destination IPs. The AA campaign is a single source IP
  (10.8.10.87, 34,111 flows); APT malicious sources are dominated by
  10.1.3.8, 192.168.0.11, and 10.1.3.17. All 6 malicious source IPs also
  appear as benign sources. Any model given raw IPs can memorise the
  campaigns; IP/host identity features require explicit ablation and
  preferably exclusion or anonymised role features.
- **Capture-point shortcut:** two of six capture points never see malicious
  flows (above).
- **Activity/Stage determinism:** Activity nearly determines Stage, so
  progression targets must be defined so the model is not simply reading
  the answer from a correlated label field; neither field is a feature.

## Split feasibility and the sealed-partition question

There is one continuous six-week timeline and effectively **two campaigns**:
one APT campaign active from the first day to the last, and one AA
reconnaissance-only campaign in the final week. Episode counts by gap
between malicious flows: APT has 45 episodes at a 1-hour gap, 17 at 6 hours,
5 at 24 hours; AA has 6/5/1. These are activity bursts inside single
campaigns, not independent campaigns.

Consequences:

- A chronological split is feasible (train on earlier weeks, test on later
  weeks), but the test period then contains stages and volumes absent from
  training (Cover up exists only on 2021-07-02; most malicious volume is
  after 2021-06-21), so it measures extrapolation under campaign evolution,
  not i.i.d. generalisation.
- A campaign/signature holdout is not meaningful: holding out AA tests
  reconnaissance only; holding out APT leaves almost nothing to train on.
- A sealed confirmation partition can be reserved chronologically (for
  example the final days) before modelling, with an exposure ledger, but it
  confirms performance on the tail of the same two campaigns. Claims must
  be capped accordingly: no claim of generalisation to unseen campaigns,
  networks, or attacker groups is supportable from this dataset alone.

## Resource requirements

Processed flows (3.72 GB CSV, 6.88M rows) stream comfortably in a few
minutes on this machine (4 cores, ~8 GB RAM) with chunked parsing; the full
audit above ran in under three minutes. Raw captures are the constraint:
476.6 GB total, individual files up to 44.7 GB. Packet-level phases must
select captures by day/subnet (a malicious-heavy day's subnet capture is
~0.1–3.5 GB) rather than downloading the corpus.

## Licence constraints

As recorded in the provenance section: no explicit licence verified;
research use with citation; no redistribution of data or derived fixtures
through this repository. Test fixtures for v2 must be synthetic, not
extracted rows, until the licence is clarified from the source repository
or authors.
