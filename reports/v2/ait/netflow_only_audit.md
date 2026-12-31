# AIT-NDS russellmitchell — NetFlow-only audit (Phase 7, offline)

Status: **Phase 7 INCOMPLETE. PCAP/host-log audits BLOCKED** (Zenodo HTTP 429
on 2026-12-30; one controlled retry scheduled separately). This report uses
only the already-acquired AIT-NDS v2 files. No network requests were made.

## Provenance re-verified

- `russellmitchell_netflows.zip`: 20,849,591 bytes, MD5
  `290aa5b8b0a9d0515b7e99329c467364` (matches published), SHA-256
  `760e37d2c862c72604920cc1334768d8e582056b6979a3b160923b73525b0186`.
- `label_info.txt` MD5 `e32c0e08d15725999df0c6a0c02aff47` and AIT-NDS
  `README.md` MD5 `4143e85bea156333b463ebd5548fa443`, both match published.
- Extracted members: `tcp_complete.csv` (123,332 rows),
  `tcp_nocomplete.csv` (154,877), `udp_complete.csv` (99,495);
  total 377,704 rows, 2022-01-21 to 2022-01-24. Data stays outside Git.

## Label-generation methodology (reconstructed, partial)

From the acquired AIT-NDS README: per-server Suricata PCAPs from AIT-LDS
v2.0 are merged per probe (`mergecap`), processed with **tstat** into
`tcp_complete` / `tcp_nocomplete` / `udp_complete`, then labelled by two
notebooks (`1_format_dataset_info.ipynb` builds `simulation_list.csv`;
`2_label_logs.ipynb` applies labelling/filtering). `label_info.txt` lists
13 benign + 42 malicious TCP activity labels and 12 benign + 1 malicious
UDP labels. **The notebooks were not acquired** (the 429 hit that request),
so the exact labelling rules cannot be reconstructed from primary material
in hand. What the data itself shows:

- TCP malicious labels are activity/step names (`service_scan`, `wpscan`,
  `check_whoami`, `read_passwd`, …), not ATT&CK technique IDs.
- Every TCP malicious-labelled flow falls inside the documented attack
  window (below), consistent with interval+identity labelling driven by
  `simulation_list.csv`, but the rule itself is unverified.
- The sole UDP malicious label behaves as an identity rule (below).

## The 15,778 UDP `data exfiltration` records — UNTRUSTED

- All 15,778 are `inet-dns -> attacker_0`, server port 53, fqdn `-`.
- Span 2022-01-21 00:00:09 to 2022-01-24 04:38:08; **15,447 (97.9%) precede
  the documented attack start** (2022-01-24 03:01); only 331 fall inside
  the attack window; none after it.
- Clockwork regularity: ~4,940/day, ~206/hour, median inter-arrival
  17.0 s — a periodic resolver/update pattern, not an attack burst.
- Shape: 1 packet each direction (max 2), ~220/239 bytes — DNS
  query/response-sized.
- The rule is perfectly identity-based: every `inet-dns -> attacker_0`
  UDP flow carries this label, and no other role pair does. Conversely,
  attacker-initiated DNS is labelled `benign DNS - attacker requesting
  updates` (44 flows).
- **Verdict: preserve all 15,778 as unknown/untrusted.** They must not be
  used as malicious ground truth, prevalence, or onset evidence, and must
  not be silently relabelled benign either. Resolution requires the PCAP
  (payload/query names) or host logs — BLOCKED.

## Malicious TCP vs documented attack interval (03:01–04:39, 2022-01-24)

- `tcp_complete`: 629 malicious-labelled, **all** inside the window,
  03:01:21–03:59:48. Step sequence is legible: `dns_brute_force_start`,
  `host_discover_dmz`, `host_discover_local`, `service_scan` (375),
  `wpscan` (76), `dirb_scan` (90), `upload_rce_shell`, then ~30
  `check_*`/`read_*`/`list_*` commands (2 flows each, consistent with two
  capture probes), ending `online_cracking` 03:59:22–03:59:48.
- `tcp_nocomplete`: 154,621 malicious-labelled, **all** inside the window,
  03:01:21–03:57:04, dominated by `host_discover_local` (131,064) and
  `service_scan` (22,737) — scan fan-out, mostly via the `vpn` role.
- No malicious TCP before or after the window. But labelled activity ends
  ~03:59, 40 minutes before the documented 04:39 attack end; whether the
  tail is unlabelled, UDP-only, or host-only cannot be decided without
  PCAP/host logs. The 331 in-window UDP records are indistinguishable in
  shape from the pre-attack stream, so they do not fill the gap.

## Benign-labelled traffic during the attack window

Benign activity continues concurrently: 255 `tcp_complete` (browsing/update
178, benign_share 48, SSH 12, monitoring 11, HTTPS 4), 4 `tcp_nocomplete`,
and 1,785 UDP (benign DNS 1,224, systemd-resolver 305, NTP 124, NetBIOS 57,
mDNS/mDNSv6 68, bootp 5, OpenVPN 2) — 2,044 benign-labelled flows inside
03:01–04:39. Rates: UDP benign 1,093/hour in-window vs 908/hour in the
prior 24 h (no collapse); TCP-complete benign 156/hour vs 1,297/hour prior
24 h — but the attack is 03:01–04:39 local-night hours, so the prior-24h
baseline is not time-of-day matched; do not read this as suppression
without a matched-hours comparison. Mixed benign+malicious windows exist,
which is what a forecasting evaluation needs; benign labels themselves
remain unverified against ground truth.

## Timestamp consistency (within NetFlow only)

- `timestamp` equals the epoch `first`/`c_first_abs` fields to <1 µs
  (median difference 0) in all three files: one consistent time base
  internally. Timezone is unstated in the files; treat as dataset-local
  naive time until PCAP/host-log comparison (BLOCKED).
- Rows are **not time-ordered**: timestamp decreases at 45,773 positions in
  `tcp_complete` (37%), 3,331 in `tcp_nocomplete`, 4,269 in
  `udp_complete`. Any consumer must sort; file order carries probe-merge
  artefacts.
- `durat` is milliseconds (`last - first` matches to <0.001 ms).
  `tcp_complete` median 30.1 s, p99 454 s, 49 flows >1 h, max 2.09 days
  (an SSH flow) — completion-delay/causality hazard for forecasting.
  `tcp_nocomplete` is 85% zero-duration (scan probes), max 7.3 h.
  UDP durations median 0, p99 ~96 s.

## Duplicates, missingness, protocol distribution

- Exact duplicate rows: 0 / 0 / 2. Duplicate (5-tuple + timestamp) keys:
  13 / 3 / 2 — negligible but non-zero; deduplicate on a defined key.
- No empty cells; missingness is sentinel-encoded: 120,286 `---` and
  225,788 `-` cells in `tcp_complete` (TLS/HTTP fields), 95,411 `-` in
  UDP (fqdn). Sentinels must become explicit missing, never zero.
- Protocol split is by file (TCP complete/nocomplete, UDP complete);
  there is no ICMP/other-protocol file. Malicious share is meaningless
  pooled: 0.5% of tcp_complete, 99.8% of tcp_nocomplete, 15.9% of UDP
  (the untrusted label).

## Identity shortcuts — excluded from any future feature schema

Role/IP identity nearly determines the label: 35/42, 29/33 and 35/48
(role_cli, role_serv) pairs are single-label, covering 95,826 / 17,669 /
48,861 rows. Exclude from predictive features: `c_ip`, `s_ip`,
`ipv4_address_cli`, `ipv4_address_serv`, `role_cli`, `role_serv`,
`network_cli`, `network_serv`, `fqdn`, `c_tls_SNI`, `s_tls_SCN`,
`dns_rslv`, and the label itself. Identities may be used for audit
association only. Ports/protocol/timing/counts remain candidate features
subject to the causality audit (completed-flow totals are only available
at `last`, not `first`).

## Supported vs blocked conclusions

Supported by NetFlow alone: concurrent benign traffic exists; TCP
malicious labels are confined to the documented window with a legible
step sequence; UDP exfiltration labels are identity-based and untrusted;
internal timestamps are consistent; ordering/sentinel/duration hazards
are quantified. Requiring PCAP/host logs (BLOCKED): packet-to-flow
alignment, true attack-step ground truth and technique mapping, the
03:59–04:39 tail, benign-label correctness, cross-source clock offsets,
and any progression/onset claim. Phase 7 remains **INCOMPLETE**; PR #8
stays open in draft. Machine-readable summary:
`netflow_only_summary.json`; reproducible via
`scripts/audit_ait_netflows.py` (aggregate counts only, no data in Git).
