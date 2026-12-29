# Phase 2 packet-alignment report

Sampled capture only (Phase 1 provenance): `Week5_Day4_06242021/net1013x.pcap`
against its labelled flow file. Aggregates only; no packet or flow rows are
reproduced here. Reproduce with `scripts/benchmark_pipeline.py` (see
`docs/v2/data_pipeline.md`); machine-readable output in
`reports/v2/phase2_benchmark.json`.

## Packet parsing

- Input packets: 257,356. Parsed IP packets: 234,334
  (TCP 218,961; UDP 15,314; ICMP 59). Unsupported: 23,022 ARP frames
  (ethertype 0x0806), counted, not parsed as IP. Malformed IP/TCP/UDP
  headers: 0. One truncated record at end of file.
- Capture span 2021-06-24T07:05:02Z to 2021-06-25T07:21:30Z, Ethernet link
  type. IPv4 frames 234,285; IPv6 frames 49.
- Feature coverage over parsed packets: length/TTL-or-hop-limit/payload
  length 234,334 (100%); IPv4 fragmentation 234,285; TCP window and flags
  218,961 (all TCP); possible-retransmission indicator evaluated on
  106,766 TCP payload packets. Payload bytes were counted, never retained.

## Alignment (tolerance ±1000 ms, unordered 5-tuple)

- Flows after canonical ingestion/dedupe: 9,862.
- Packets matched to exactly one flow: 234,222 of 234,334 parsed
  (99.95%); ambiguous (multiple candidate flows, never force-matched): 4;
  unmatched: 108, of which 59 are ICMP without ports.
- Direction: forward 117,575; reverse 116,647.
- Flows with at least one matched packet: 9,762 (99.0%); without: 100.
- Matched packet count exactly equals `bidirectional_packets` for 9,760
  flows (99.0%); mismatch for 102 flows, reported, not adjusted.

This independently reproduces the Phase 1 sample finding (exact alignment
on sampled flows) at full-file scale for this one capture. It does not
verify the other captures in the 476.6 GB corpus, which was not mirrored.
