# Observable campaign-conditioning audit (Phase 5)

Question: does the distributed Unraveled data contain a signal that
could legitimately identify, at inference time and before the
prediction origin, which campaign a prediction is conditioned on?
Criteria (preregistration): observable before origin, present at
deployment, independent of the future target, documented provenance,
deterministic extraction, no circular dependence on ground-truth
Signature, no Stage/Activity/DefenderResponse/future NIDS output, no
raw IP/MAC or capture-point identity shortcuts.

## Candidate signals

| Signal | Source | Availability | Independence | Coverage | Reliability | Deployment | Leakage risk | Decision |
|---|---|---|---|---|---|---|---|---|
| `Signature` annotation | Flow CSV label columns | Offline annotation only | It *is* the campaign label | 100% of malicious flows | Exact by construction | Not available at inference | Total — circular | **Reject** |
| `Stage` / `Activity` | Flow CSV label columns | Offline annotation only | Near-deterministic with campaign/stage | 100% | High | Not available at inference | Total — label leakage | **Reject** |
| `DefenderResponse` | Flow CSV label columns | Offline; `Detected` exactly on Reconnaissance | Deterministic function of labels | 100% | No independent signal (no `Mitigated`) | Not an independent defender feed | Total | **Reject** |
| NIDS / Snort outputs | `processed/nids/` aggregate, raw Snort logs | Alert timing/provenance unverified; `all_snort` is a libpcap file, not alerts (Phase 1) | Unverified; likely derived from the same traffic/annotation process | Partial, unquantified | Unknown | A real NIDS feed is plausible in principle, but this distribution does not establish one | High — unproven independence, future-output risk | **Reject** (unknown provenance) |
| Source IP identity | Flow identity fields | Observable in telemetry | Independent of future label mechanically | 100% | Only 6 malicious source IPs total; AA uses one IP (Phase 1) | Raw IP is a memorisation shortcut, not campaign context; prohibited | High — identity shortcut, does not generalise, effectively encodes the annotation | **Reject** |
| MAC / OUI / VLAN / tunnel | Flow identity fields | Observable | Mechanical | 100% | Capture-topology artefacts | Prohibited identity shortcuts | High | **Reject** |
| Capture-point identity | Source file / folder prefix | Known at collection | Two of six capture points never see malicious flows (Phase 1) | 100% | Strongly associated with malicious presence | Prohibited shortcut; topology-specific | High | **Reject** |
| Host telemetry | Raw host logs (130 files, 13 hosts) | Unlabelled; `processed/host-logs/` empty; clock offsets unverified, naive 12-hour timestamps (Phase 1) | Cannot establish campaign association or temporal alignment | Unknown | Unknown | Host agents are plausible in principle, not established here | High — provenance/alignment unverified | **Reject** (unknown) |
| Packet-level features | One sampled PCAP (validation only) | Causal packet features possible within capture | Independent mechanically | Zero development coverage; 1,398 common-support validation origins, all-positive | Untestable for campaign discrimination | Plausible in principle | Medium — but no evidence it identifies campaign, and coverage cannot support training/evaluation | **Reject** (insufficient evidence/coverage) |
| External incident/campaign context | None distributed | — | — | 0% | — | Would be the legitimate route (analyst-supplied campaign context at inference) | Low if genuinely external | **Absent** — does not exist in this dataset |

## Verdict

**No legitimate observable campaign-conditioning signal exists in the
distributed data.** Every candidate is either the label itself, a
deterministic function of the labels, a prohibited identity/topology
shortcut, or of unverified provenance/coverage. Campaign conditioning
cannot be claimed because an annotation field can be read from the
CSV. A conditioned target would require an external, deployment-time
context source that this dataset does not contain; inventing one is
prohibited. The conditioned candidate is therefore rejected for
Unraveled, leaving G1 (global target) and APT-only retrospective
ranking as the assessable formulations.
