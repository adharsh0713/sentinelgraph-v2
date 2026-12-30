# Dataset architecture strategy and acquisition plan (Phase 6)

## Strategy A — single primary dataset
No candidate qualifies alone: CAM-LDS lacks benign traffic and verified
licence/alignment; CSE-CIC-IDS2018 lacks progression/onset ground truth
and is prior-exposed; CTU-13 lacks ATT&CK and symmetric PCAP;
UWF-ZeekData22 lacks progression and PCAP; AIT-LDS is promising but
licence/alignment unverified and chain diversity limited. **Rejected as
currently evidenced.**

## Strategy B — multi-dataset research design (RECOMMENDED, conditional)
Different datasets, different tasks, records never naïvely merged;
dataset identity kept separate from target identity; campaign/scenario
boundaries intact; dataset-held-out evaluation; domain shift reported.

Proposed roles, each gated on the verification in the acquisition plan:
- **AIT-LDS v2 (one scenario first):** primary enterprise
  flow/packet + benign + step-progression qualification. This supersedes
  the initial CAM-LDS-primary hypothesis: same lab lineage, but with
  simulated benign users, which CAM-LDS explicitly lacks.
- **CAM-LDS:** ATT&CK technique/progression and log-alert explainability
  supplement, only if both Zenodo licences and PCAP run-mapping verify.
- **CSE-CIC-IDS2018 (corrected derivative):** disclosed retrospective
  benign-vs-attack flow/packet stress data. Prior v1 exposure disclosed;
  never confirmation, onset, or progression evidence.
- **CTU-13:** flow-only scenario/family generalisation stress test.
- **UWF-ZeekData24:** clean CC-BY ATT&CK-labelled Zeek comparator.
- **AInception / CICAPT-IIoT2024:** conditional, licence-gated timeline
  diversity.
- Confirmation/holdout must come from a corpus/run the project has not
  used for design decisions; none of the above is automatically that.

## Strategy C — controlled AttackBed capture
Feasible but heavy (OpenStack, custom benign workload generation, lab
isolation, repeated variants; resource requirements unverified). Hold as
fallback if AIT-LDS/CAM-LDS verification fails; do not build in Phase 6.

## Acquisition plan (no full acquisition without approval)
Order is cheapest-verification-first; each step is a stop/go gate.
1. **Metadata verification (no download):** Zenodo records 18861762,
   18701095, 5789064, 17659656 — exact licences per component, per-file
   inventory/sizes/checksums, PCAP per-run structure. Zenodo was
   unreachable from this environment in Phase 6; retry via API/browser.
2. **Small samples:** one AIT-LDS scenario (7.1 GB smallest; prefer
   russellmitchell/santos per discovery) — audit NetFlow schema,
   PCAP/flow/step timestamp alignment, benign lead-in, label leakage
   fields. One CAM-LDS run's logs + attackmate.json (schema, timestamp
   precision); PCAP sample only if per-run files exist. UWF-ZeekData24
   metadata/sample. CSE-CIC-IDS2018: corrected-derivative inventory only,
   selective infiltration/botnet-day PCAP if ever needed (~0.5 TB corpus
   never synced wholesale). CTU-13: flow files only.
3. **Resource envelope:** sample stage ≤ ~25 GB; full AIT-LDS 130.6 GB
   compressed (unpacked larger, unknown) and CAM-LDS PCAP ~182 GB
   (unverified) require explicit storage/compute approval. Parsing:
   Suricata/Zeek/CICFlowMeter re-extraction is CPU-heavy; budget per-file
   SHA-256 manifesting on ingest.
4. **Reproducibility:** manifest with source URL, retrieval date, licence
   snapshot, file sizes, publisher checksums or self-computed SHA-256,
   extractor versions; derived data outside Git.

## Formulation mapping (targets vs evidence)
Presence: benign-bearing corpora only (AIT-LDS/CIC/CTU/UWF24).
Onset: only where benign lead-in + step timestamps coexist (AIT-LDS
candidate; CTU approximate; CAM-LDS/CIC/UWF22 fail). Next-state/rollout:
requires aligned flow+packet state sequences — unproven everywhere until
sample audits. Progression/ATT&CK: CAM-LDS and AIT-LDS step labels;
never ATT&CK-graph order as observed order, never technique
classification relabelled as future-stage prediction. Detection ≠
forecasting; continuation ≠ onset; dynamics ≠ progression.

## Requirements traceability (original problem → Phase 6 status)
Flow+packet ingestion: candidate-dependent, alignment unproven (gate).
State/graph representation: design exists (Phase 2 canonical pipeline,
completion-time causality lesson carries over). Transition dynamics /
rollout: no dataset yet qualified; Phase 7+ only after sample audit.
Future activity/progression likelihood: progression labels exist
(CAM-LDS/AIT-LDS), benign baselines only in AIT-LDS/CIC/CTU. ATT&CK
mapping: native in CAM-LDS, partial elsewhere. Explainability: host/log
provenance strongest in CAM-LDS/AIT-LDS. Offline CLI: later phase.
Baselines: persistence/heuristic/logistic/HistGB protocol from Phase 4
carries over as method, not results.
