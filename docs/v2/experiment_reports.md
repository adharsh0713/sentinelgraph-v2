# Experiment report convention

Every experiment, passing or failing, produces a report under `reports/`
(committed) containing:

- hypothesis and the phase/gate it informs;
- exact configuration (file plus overrides) and random seed;
- dataset manifest hash and split identifiers;
- sealed-partition exposure statement (none, unless this is the confirmation
  run);
- metrics with the baselines they are compared against, distinguishing
  development results from confirmation results;
- limitations and what the result does not establish;
- the commit hash that produced it.

Machine-readable results (JSON/CSV) accompany the prose report. Negative and
inconclusive results are kept with the same completeness as positive ones;
deleting a failed run to rerun until it passes is prohibited. A result that
cannot be reproduced from its recorded config, seed, split, and manifest is
not a result and is not quoted.
