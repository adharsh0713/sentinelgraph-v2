# Licence and provenance register (Phase 6)

Licences are recorded per dataset component from primary sources.
One component's licence never transfers to another by assumption; in
particular a paper/article licence is not a dataset licence, and a main
record's licence does not apply to a separately hosted archive.
Every entry below was checked on 2026-12-30.

| Dataset/component | Version / DOI | Licence | Primary source | Date checked | Status |
|---|---|---|---|---|---|
| AIT-LDS | v2.0 / DOI 10.5281/zenodo.5789064 | CC BY-NC-SA 4.0 | https://zenodo.org/records/5789064 | 2026-12-30 | Verified; NC-SA restricts commercial use. A newer version exists — v2.0 recorded specifically; investigate the newer version separately, do not switch without checking provenance, contents and licence |
| AIT-NDS | v2 / DOI 10.5281/zenodo.13168643 | CC BY 4.0 | https://zenodo.org/records/13168643 | 2026-12-30 | Verified; licence separate from AIT-LDS. NetFlows documented as generated from AIT-LDS v2.0 PCAPs — source-level provenance, not proof of individual packet-to-flow alignment |
| CAM-LDS main log/flow record | Zenodo 18861762 | CC BY 4.0 | https://zenodo.org/records/18861762 | 2026-12-30 | Verified for this record only |
| CAM-LDS PCAP record | Zenodo 18701095 | UNKNOWN | https://zenodo.org/records/18701095 | 2026-12-30 | Hard gate: verify independently before acquisition; the main record's CC BY 4.0 does not apply to this archive |
| AttackBed / interpretation code | — | GPL-3.0 (code, not data) | https://github.com/ait-testbed/attackbed | 2026-12-30 | Verified as code licence only |
| CSE-CIC-IDS2018 | — | Official redistribution permission: redistribute/republish/mirror in any form, including attribution (citation) and AWS-link requirements. No SPDX identifier is claimed or invented | https://www.unb.ca/cic/datasets/ids-2018.html and https://registry.opendata.aws/cse-cic-ids2018/ | 2026-12-30 | Verified; prior v1 exposure disclosed |
| CTU-13 | — | CC-BY, version unspecified, cite | https://www.stratosphereips.org/datasets-ctu13/ (García et al. 2014, DOI 10.1016/j.cose.2014.05.011) | 2026-12-30 | Verified |
| UWF-ZeekData22 | — | UNKNOWN — do not infer a data licence from the research paper's licence | https://datasets.uwf.edu/ (paper: Bagui et al. 2023, DOI 10.3390/data8010018) | 2026-12-30 | Hard gate |
| UWF-ZeekData24 | — | CC-BY, version unspecified (dataset paper states CC-BY; kept separate from the article's CC BY 4.0 licence) | https://datasets.uwf.edu/ | 2026-12-30 | Verified as stated; version unspecified |
| AInception | Zenodo 17659656 | UNKNOWN | https://zenodo.org/records/17659656 | 2026-12-30 | Hard gate |
| CICAPT-IIoT2024 | — | UNKNOWN | https://www.unb.ca/cic/datasets/iiot-dataset-2024.html | 2026-12-30 | Hard gate |
| DAPT 2020 / SCVIC-APT-2021 | — | UNKNOWN | See landscape report | 2026-12-30 | Hard gate; low priority |
| DARPA TC/OpTC | — | Public domain / Distribution A (as previously recorded) | DARPA programme pages (see landscape report) | 2026-12-30 | Complement only, not a packet corpus |
| LANL 2015/2017 | — | CC0 (as previously recorded) | LANL data pages (see landscape report) | 2026-12-30 | Complement only |
| Unraveled (closed track) | — | Unverified (Phase 1) | https://dapt2021.s3.amazonaws.com/README.txt | 2026-12-30 | Closed, no redistribution |

## Sizes (compressed vs unpacked, never mixed)

- AIT-LDS v2.0: ~130.6 GB compressed total; ~206 GB sum of listed
  uncompressed testbed sizes.
- First sample: AIT-LDS `russellmitchell.zip` 7.1 GB compressed,
  14 GB unpacked; matching AIT-NDS `russellmitchell_netflows.zip`
  20.8 MB compressed.
- CAM-LDS PCAP scale ~182 GB remains unverified, and its licence is
  UNKNOWN.

Strategy B is accepted conditionally as a multi-dataset research
architecture. AIT-LDS v2.0 + matching AIT-NDS v2 are the first sample
qualification candidates; CAM-LDS is a supplementary progression
dataset conditional on its separate PCAP licence being verified before
acquisition. Phase 6 overall remains PARTIAL; no candidate is fully
qualified.

No dataset content is committed to Git. Acquisition, if approved, records
source URL, retrieval date, file inventory, sizes (compressed and
unpacked separately), publisher checksums where available and
self-computed SHA-256 otherwise.
