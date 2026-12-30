# Dataset architecture strategy and acquisition plan (Phase 6)

## Strategy A — single primary dataset
No candidate qualifies alone: CAM-LDS lacks benign traffic, its PCAP
licence is UNKNOWN and alignment is unverified; CSE-CIC-IDS2018 lacks
progression/onset ground truth and is prior-exposed; CTU-13 lacks
ATT&CK and symmetric PCAP; UWF-ZeekData22 lacks progression and PCAP
and its dataset licence is UNKNOWN; AIT-LDS v2.0 is promising but
packet-to-flow alignment is unproven and chain diversity limited.
**Rejected as currently evidenced.**

## Strategy B — multi-dataset research design (ACCEPTED conditionally)
Different datasets, different tasks, records never naïvely merged;
dataset identity kept separate from target identity; campaign/scenario
boundaries intact; dataset-held-out evaluation; domain shift reported.

Proposed roles, each gated on the verification in the acquisition plan:
- **AIT-LDS v2.0 + matching AIT-NDS v2 (first sample qualification
  candidates):** primary enterprise flow/packet + benign +
  step-progression qualification. AIT-LDS v2.0 (Zenodo 5789064,
  DOI 10.5281/zenodo.5789064, CC BY-NC-SA 4.0) and AIT-NDS v2
  (Zenodo 13168643, DOI 10.5281/zenodo.13168643, CC BY 4.0) licences
  are separate (checked 2026-12-30). AIT-NDS NetFlows are documented as
  generated from AIT-LDS v2.0 PCAPs: source-level provenance, not proof
  of individual packet-to-flow alignment. A newer AIT-LDS version
  exists; v2.0 is recorded specifically, the newer version is to be
  investigated separately, and versions must not be switched without
  checking provenance, contents and licence. This supersedes the
  initial CAM-LDS-primary hypothesis: same lab lineage, but with
  simulated benign users, which CAM-LDS explicitly lacks.
- **CAM-LDS:** supplementary ATT&CK technique/progression and log-alert
  explainability dataset. Main log/flow record 18861762 is CC BY 4.0;
  separate PCAP record 18701095 is licence UNKNOWN — conditional on
  that PCAP licence being verified before acquisition (the main
  record's licence does not apply to the PCAP archive), plus PCAP
  run-mapping verification.
- **CSE-CIC-IDS2018 (corrected derivative):** disclosed retrospective
  benign-vs-attack flow/packet stress data. Prior v1 exposure disclosed;
  never confirmation, onset, or progression evidence.
- **CTU-13:** flow-only scenario/family generalisation stress test.
- **UWF-ZeekData24:** ATT&CK-labelled Zeek comparator (dataset paper
  states CC-BY, version unspecified, separate from the article's
  CC BY 4.0 licence).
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
1. **Remaining metadata verification (no download):** CAM-LDS PCAP
   record 18701095 licence (UNKNOWN; hard gate before any PCAP
   acquisition), AInception record 17659656 licence (UNKNOWN), the
   newer AIT-LDS version's provenance/contents/licence (separate
   investigation; do not switch from v2.0 unchecked), per-file
   inventories/checksums and PCAP per-run structure where still
   unknown. Licence entries verified 2026-12-30 are in the licence
   register; compressed and unpacked sizes are never mixed.
2. **First sample (not authorised automatically):** AIT-LDS v2.0
   `russellmitchell.zip` — 7.1 GB compressed, 14 GB unpacked — plus
   matching AIT-NDS v2 `russellmitchell_netflows.zip` — 20.8 MB
   compressed. Audit NetFlow schema, PCAP/flow/step timestamp
   alignment (individual packet-to-flow alignment is unproven),
   benign lead-in, label leakage fields. One CAM-LDS run's logs +
   attackmate.json (schema, timestamp precision); PCAP sample only
   after its licence verifies and if per-run files exist.
   UWF-ZeekData24 metadata/sample. CSE-CIC-IDS2018:
   corrected-derivative inventory only, selective
   infiltration/botnet-day PCAP if ever needed (~0.5 TB corpus never
   synced wholesale). CTU-13: flow files only.
3. **Resource envelope:** first sample ≈7.1 GB compressed download
   (14 GB unpacked) + 20.8 MB compressed NetFlows; full AIT-LDS v2.0
   ~130.6 GB compressed total, ~206 GB sum of listed unpacked testbed
   sizes; CAM-LDS PCAP ~182 GB (unverified, licence UNKNOWN). Full
   corpora require explicit storage/compute approval. Parsing:
   Suricata/Zeek/CICFlowMeter re-extraction is CPU-heavy; budget
   per-file SHA-256 manifesting on ingest.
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
