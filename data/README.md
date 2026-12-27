# Data

No dataset files are committed to this repository. This directory holds only
download instructions, provenance, and manifests
(`data/manifests/dataset_manifest.json`).

## Qualified dataset: Unraveled (DAPT2021), Phase 1 audit PARTIAL

- Paper: Myneni et al., "Unraveled — A semi-synthetic dataset for Advanced
  Persistent Threats", *Computer Networks* 227 (2023), 109688.
  DOI: 10.1016/j.comnet.2023.109688. Cite the paper in any use.
- Source: public AWS S3 bucket `dapt2021`
  (`https://dapt2021.s3.amazonaws.com/README.txt`). Download selectively by
  prefix, for example with the AWS CLI:
  `aws --region us-east-1 s3 cp --no-sign-request --recursive s3://dapt2021/processed/network-flows/ <local-dir>/processed/network-flows/`
  The full bucket is 480.7 GB (raw captures alone are 476.6 GB); do not
  mirror it. The Phase 1 audit downloaded all processed flows, processed
  and raw NIDS, raw host logs (326 objects, 4.11 GB) plus one sampled PCAP.
- Licence: **unverified** — no explicit licence was verified from a primary source as of
  2026-12-27 (bucket README: public bucket, intended for research purposes;
  the named GitLab source repository was unreachable from the audit
  environment). This is separate from this repository's MIT code licence.
  Until clarified: research use with citation, and **no redistribution** of
  dataset files or derived fixtures through this repository. Test fixtures
  are synthetic.
- Audit and decision: `docs/v2/dataset_audit.md`,
  `docs/v2/annotation_mapping.md`, `docs/v2/timeline_analysis.md`,
  `docs/v2/dataset_decision.md`; machine-readable results in
  `reports/v2/dataset_audit.json`, reproduced by `scripts/audit_dataset.py`.
- Every downloaded file is recorded in the manifest with source URL, size,
  and SHA-256. Local data mirrors bucket keys outside git; pass its root to
  scripts as `--data-dir`.
