# Feature schema (Phase 2)

Machine-readable source of truth: `configs/features.yaml`, mirrored from
`src/sentinelgraph_v2/features/schema.py` and kept in sync by test. This
document is the human summary.

## Flow block (61 features)

Allowlisted NFStream fields only: `src_port`, `dst_port`, `protocol`,
`ip_version`; directional duration/packets/bytes
(`bidirectional_*`, `src2dst_*`, `dst2src_*`); packet-size statistics
(min/mean/stddev/max per direction); inter-arrival statistics
(min/mean/stddev/max per direction); directional TCP flag packet counts
(SYN/CWR/ECE/URG/ACK/PSH/RST/FIN per direction). Transformation is numeric
identity parse; missing or invalid values are explicit `None` with
missing/invalid flags and state-level coverage — never zero-filled.
All are available at inference from a flow exporter.

## Packet block (15 features)

Header-derived only, payload never retained: `packet_length`,
`ip_total_length`, `ttl_or_hop_limit`, `ip_fragmented` (IPv4; explicit
missing for IPv6), `tcp_window`, TCP flag booleans
(SYN/ACK/PSH/RST/FIN/URG/ECE/CWR), `payload_length` (derived count), and
`possible_retransmission` (same flow+direction sequence and payload length
seen before in the capture — an indicator, not proof of retransmission).
Non-TCP packets have explicit missing TCP features.

## Excluded, with reasons

Labels (`Activity`, `Stage`, `DefenderResponse`, `Signature`), NIDS
output, raw IPs/MACs/OUIs, VLAN/tunnel/capture-point identity, row and
exporter identifiers, timestamps (window index/alignment metadata), DPI
application strings, requested server name, client/server fingerprints,
user-agent and content-type. Full per-field reasons are in
`configs/features.yaml` under `excluded_fields`. Feature construction
iterates the allowlist, so excluded fields cannot enter by column
selection; `assert_no_leakage` guards proposed feature lists in code.

## State representation

Per UTC window: separate flow and packet blocks (count, feature means
over present values, per-feature coverage, missing counts) and a separate
label block (malicious flow count, stage counts). Empty windows have zero
counts/coverage and `None` means. Window duration is configurable;
history/horizon are frozen in Phase 3, not here.

## Phase 4 causal window features

Prediction features assign each flow to its completion window
(`last_seen`), never its first-seen window: completed-flow totals are
unavailable before completion (see
`reports/v2/feature_causality_audit.md`). Fifteen label-blind global
base series (completed counts, byte/packet sums, duration/packet-size/
inter-arrival means, distinct ports, TCP share, flag sums) are
summarised over the frozen 60-window history; schema in
`src/sentinelgraph_v2/features/window_features.py`, checked
programmatically against label/identity/campaign fields.
