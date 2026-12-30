# Phase 6 completion report — dataset expansion and qualification

Overall: **PARTIAL — a defensible multi-dataset strategy exists, but no
dataset is yet qualified for acquisition or modelling.** No model trained,
no large download, Unraveled track remains closed/retrospective, Phase
1–5 reports unaltered.

Answers to the Definition of Done:
1. Supporting datasets: none alone; conditionally AIT-LDS v2 (primary
   qualification), CAM-LDS (progression supplement), CSE-CIC-IDS2018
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
8. Acquisition cost: metadata verification first, ≤~25 GB sample stage;
   full corpora 130–182 GB each need explicit approval.
9. Next stages: (a) licence/metadata verification, (b) one-scenario
   sample audits, (c) dataset-selection approval, (d) acquisition +
   canonical pipeline adaptation, (e) baselines, (f) dynamics/world
   model only if gates pass.

Key risks: Zenodo licences/inventories unverified (records unreachable
from this environment — retry required, not assumed); AIT-LDS chain
diversity and scripted benign; CAM-LDS benign absence; CIC label/leakage
defects and prior exposure; no proven flow+packet+benign+progression
conjunction yet.

Recommendation: approve Strategy B verification steps 1–2 only. Stop for
dataset-selection authorization; no Phase 7, no full acquisition, no
training.
