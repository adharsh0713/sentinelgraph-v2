# Phase 6 completion report — dataset expansion and qualification

Overall: **PARTIAL — a defensible multi-dataset strategy exists, but no
dataset is yet qualified for acquisition or modelling.** No model trained,
no large download, Unraveled track remains closed/retrospective, Phase
1–5 reports unaltered.

Answers to the Definition of Done:
1. Supporting datasets: none alone and none fully qualified; Strategy B
   accepted conditionally — AIT-LDS v2.0 + matching AIT-NDS v2 (first
   sample qualification candidates), CAM-LDS (supplementary progression
   dataset, conditional on its separate PCAP licence), CSE-CIC-IDS2018
   corrected derivative (retrospective stress, prior-exposure disclosed),
   CTU-13 (flow generalisation), UWF-ZeekData24 (comparator).
2. Onset/progression labels: step timestamps in CAM-LDS/AIT-LDS;
   onset additionally needs benign lead-in (AIT-LDS candidate only).
3. Flow/packet same-capture alignment: **unproven for every candidate**
   until sample audits; released-form alignment fails for
   CSE-CIC-IDS2018 and UWF-ZeekData22.
4. Benign/false-alarm: AIT-LDS simulated users, CIC profile-generated,
   CTU verified-Normal subset; CAM-LDS fails outright.
5. Temporal sequences: preserved in AIT-LDS/CAM-LDS step chains.
6. Independent holdout: scenario/variant/family holdout possible;
   untouched confirmation not yet identified — prior exposure and public
   corpora must be designed around, not ignored.
7. Interview-defensible targets: presence/progression/ATT&CK as mapped
   in the strategy report; onset only if AIT-LDS audit passes.
8. Acquisition cost: first sample AIT-LDS v2.0 `russellmitchell.zip`
   7.1 GB compressed / 14 GB unpacked plus AIT-NDS v2
   `russellmitchell_netflows.zip` 20.8 MB compressed (compressed and
   unpacked sizes never mixed); full AIT-LDS v2.0 ~130.6 GB compressed,
   ~206 GB sum of listed unpacked testbed sizes; CAM-LDS PCAP ~182 GB
   unverified. Full corpora need explicit approval.
9. Next stages: (a) remaining licence/metadata verification (CAM-LDS
   PCAP licence, newer AIT-LDS version investigated separately),
   (b) sample qualification only when authorised, (c) dataset-selection
   approval, (d) acquisition + canonical pipeline adaptation,
   (e) baselines, (f) dynamics/world model only if gates pass.

Licences (checked 2026-12-30, primary sources, per component):
AIT-LDS v2.0 CC BY-NC-SA 4.0 (DOI 10.5281/zenodo.5789064); AIT-NDS v2
CC BY 4.0 (DOI 10.5281/zenodo.13168643), NetFlows documented as
generated from AIT-LDS v2.0 PCAPs — source provenance only, not
packet-to-flow alignment proof; CAM-LDS main record CC BY 4.0, separate
PCAP record licence UNKNOWN (main licence does not transfer);
CSE-CIC-IDS2018 official redistribution permission with attribution and
AWS-link requirements, no SPDX identifier; CTU-13 CC-BY version
unspecified; UWF-ZeekData22 licence UNKNOWN (not inferred from the
paper); UWF-ZeekData24 dataset paper CC-BY version unspecified,
separate from the article CC BY 4.0; AInception and CICAPT-IIoT2024
UNKNOWN.

Key risks: CAM-LDS PCAP licence UNKNOWN; AIT-LDS chain diversity and
scripted benign; CAM-LDS benign absence; CIC label/leakage defects and
prior exposure; no proven flow+packet+benign+progression conjunction
yet; newer AIT-LDS version uninvestigated (do not switch unchecked).

Recommendation: Strategy B accepted conditionally. Stop for explicit
sample-qualification authorization; do not download datasets, start
sample qualification, Phase 7, full acquisition, or training
automatically.
