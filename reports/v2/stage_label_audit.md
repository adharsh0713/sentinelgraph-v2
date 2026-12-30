# Stage label audit (Phase 3, exploratory only)

Native stages, original spelling: Reconnaissance, Establish Foothold,
Lateral Movement, Data Exfiltration, Cover up. No Maintain Access
stage; no SH signature; stages are dataset-author campaign phases, not
ATT&CK tactics, and no MITRE mapping is claimed for prediction.
Statistics below are pre-sealed (development+validation) unless marked
Phase 1 aggregate; sealed stage outcomes are not summarised.

| Stage | Pre-sealed flows | Campaigns | 60 s windows | Episodes (>1 h gap) | First pre-sealed |
|---|---:|---|---:|---:|---|
| Lateral Movement | 15,231 | APT | 7,042 | 43 | 2021-05-26 |
| Establish Foothold | 14,701 | APT + 6 nan-signature | 7,785 | 2 | 2021-06-22 |
| Reconnaissance | 5,151 | AA 4,466, APT 685 | 827 | 6 | 2021-06-03 |
| Data Exfiltration | 2,904 | APT | 2,895 | 3 | 2021-06-21 |
| Cover up | 0 | — | 0 | 0 | Phase 1: 362 flows, one ~1.7 h window, inside sealed interval |

Findings:

- **Multi-label reality:** 7,579 pre-sealed campaign-windows carry
  more than one stage simultaneously (e.g. Establish Foothold +
  Lateral Movement in 4,685). A mutually exclusive five-class softmax
  would misrepresent the annotation; the sidecar
  (`build_stage_sidecar`) preserves stage sets per window.
- **Non-monotonic:** Lateral Movement precedes Reconnaissance and
  Establish Foothold by weeks; no linear kill-chain order is imposed.
- **Activity≈Stage:** near-deterministic association (Phase 1), so
  stage and activity targets would double-count one annotation.
- **Support verdict:** Lateral Movement, Establish Foothold,
  Reconnaissance and Data Exfiltration have enough pre-sealed windows
  for exploratory multi-label modelling with per-stage support
  reported; episode counts are small (2–43), so uncertainty is
  descriptive only. **Cover up is unevaluable** — zero pre-sealed
  support and a single sealed window; it must be listed as
  unsupported, never silently dropped or scored.
- Unknown/missing stages cannot occur in accepted rows (exact
  13-tuple validation); contradictory tuples are excluded, not mapped.
