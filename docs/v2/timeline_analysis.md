# Timeline analysis: Unraveled (DAPT2021)

All flow times are epoch milliseconds interpreted as UTC. Numbers come from
`reports/v2/dataset_audit.json` (`scripts/audit_dataset.py`, 2026-12-27).

## Flow timeline

- Overall: 2021-05-26T18:02:56Z to 2021-07-06T06:42:18Z (about 5.7 weeks).
- First malicious flow: 2021-05-26T19:25:02Z, about 82 minutes after capture
  start — Lateral Movement (Maintain Access activity), APT. The APT
  campaign is already established when recording begins; there is no
  pre-attack baseline for it and no observable APT onset.
- Stage first-seen (APT): Lateral Movement 2021-05-26; Reconnaissance
  2021-06-03; Data Exfiltration 2021-06-21; Establish Foothold 2021-06-22;
  Cover up 2021-07-02. Stage order in time is not the narrative campaign
  order (lateral movement precedes reconnaissance and foothold by weeks),
  because the early period is a low-rate maintain-access beacon and the
  labelled "stages" mark activity types, not a single pass through a kill
  chain. Progression modelling must not assume monotonic stage order.
- AA campaign: 2021-06-27T22:57:33Z to 2021-07-01T01:19:09Z,
  reconnaissance only. Its onset is observable, but it is a single
  single-stage campaign: one onset event.
- Malicious volume by folder-day: 0–291 flows/day through 2021-06-20
  (zero on 2021-05-28, 05-29, 05-30, 05-31, 06-01, 06-02), then 969
  (06-21), 3,561 (06-22), 5,490 (06-23), 5,835 (06-24), 11,665
  (06-25/26), 10,614 (06-27), 39,877 (06-29), 12,169 (06-30), 3,366
  (07-01), 1,420 (07-02 part2), 1,388 (07-03/04). There is no Week6 Day1
  (2021-06-28) folder, and flow timestamps extend to 2021-07-06, past the
  last folder's nominal dates: folder names are approximate day labels,
  not exact partitions.
- Folder overlap: Week4 Day1 and Day2 are both dated 2021-06-15; Day03
  (06-16), Day3_7 (06-16 to 06-20), and Day4 (06-17) overlap. Combined with
  13,963 exact duplicate flow keys across files, the corpus must be merged
  onto one deduplicated timeline before splitting; folder-level splits
  would leak duplicated flows across partitions.
- Within-file order is not chronological (1,658,816 first-seen decreases).
  No negative durations and no last-before-first rows were found.
- The sampled PCAP (`Week5_Day4_06242021/net1013x.pcap`) spans
  2021-06-24T07:05:02Z to 2021-06-25T07:21:30Z, consistent with its flow
  file, and sampled flows match packets exactly (see dataset audit).
  Folder dates align with UTC days only approximately (capture windows
  start mid-day UTC), so day boundaries must come from timestamps, not
  folder names.

## Host-log clocks

- Linux syslog/auth/audit timestamps, parsed assuming year 2021 and UTC,
  span 2021-05-24T06:29:27Z to 2021-07-13T06:03:24Z — wider than the flow
  window on both ends. Syslog lines carry no year and no timezone; audit
  lines carry epoch seconds. The offset between host-local time and flow
  UTC is unverified, so host-log alignment to flows requires an explicit
  offset check against a known event before any joint modelling.
- Windows event CSVs use naive 12-hour-clock strings (`M/D/YYYY h:mm:ss
  AM/PM`) with no timezone, spanning 2020-07-27 to 2021-07-17 including
  pre-existing history. AM/PM must be parsed, never dropped: dropping it
  is the classic 12-hour shift that silently misaligns host events by half
  a day. The audit parses them with `%m/%d/%Y %I:%M:%S %p` (0 unparsed of
  561,742 rows) but the timezone offset remains an open verification item.

## Implications

1. Onset hazard has effectively one observable campaign onset (AA,
   reconnaissance-only) and one campaign already under way at capture
   start (APT). Lead-time evaluation is not statistically meaningful.
2. Chronological splits must be defined on the deduplicated merged
   timeline with an embargo gap at least the forecast horizon, not on
   folder boundaries.
3. Any host-log feature work first needs a verified clock-offset procedure
   per host; until then host logs are context, not aligned telemetry.
