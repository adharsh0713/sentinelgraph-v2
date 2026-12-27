# Data

No dataset files are committed to this repository. This directory holds only
download instructions, provenance, and manifests
(`data/manifests/dataset_manifest.json`).

The candidate dataset for v2 is qualified in Phase 1 before any model design
depends on it. Until that audit is reviewed, no dataset is assumed suitable,
and this file records no download route as approved.

Rules:

- Raw captures, flow datasets, and host logs stay outside git.
- Every downloaded file is recorded in the manifest with its source, size,
  and SHA-256 checksum.
- The dataset licence is verified from the primary source and stated here;
  it is separate from this repository's MIT code licence. Derived artefacts
  and test fixtures are redistributed only if that licence permits it.
