# Formulation review — campaign-specific input–target mismatch (Phase 5)

Phase 4 findings are preserved verbatim and treated as established:
global label-blind input, identical APT/AA feature vectors at the same
origin, 230/253 shared eligible origins (90.9%) with conflicting A1
labels, deployable campaign-specific prediction FAILS
identifiability, oracle persistence dominates (AP 0.987 vs prevalence
0.739), HistGB AP 0.873 with recall@0.5 0.115 and Brier 0.580,
packet modality PARTIAL/untestable. This document formalises why.

## Mathematical formulation

Let X_t be the global label-blind network state available at
prediction origin t (causal completion-window aggregates over history
windows j-59..j; flows are never selected by label). Let Y_{c,t,H} be
future malicious presence of campaign c in windows j+1..j+H.

Phase 4 measured, for every shared eligible origin:

    X_{t,APT} = X_{t,AA}        (identical input by construction)

while

    Y_{APT,t,H} != Y_{AA,t,H}   at 230 of 253 shared origins.

A predictor is a function f(X_t) (deterministic) or a distribution
p(Y | X_t) (probabilistic). Neither receives c. At a conflicting
origin, any deterministic f outputs one value that is wrong for one
of the two campaign questions; any probabilistic p assigns the same
probability to two events with opposite realised labels, so it cannot
be calibrated for both campaign-conditional questions at once. The
best achievable campaign-conditional performance is bounded by the
mixture the input cannot resolve: this is not a capacity, sample-size
or optimisation problem. Adding parameters, history or a latent
state cannot create information about which campaign is being asked
about, because that information is not in X_t. That is mathematical
non-identifiability of the campaign-conditional target given the
permitted input, distinct from ordinary underfitting (where the
information exists in X_t but the model class fails to extract it).

The only escapes are to change the question (a target that is a
function of the global state, e.g. G1), or to add a legitimately
observable conditioning variable Z_t supplied at inference time so
the predictor is f(X_t, Z_t) with Z_t identifying the campaign
without label leakage. Filtering input flows by ground-truth
Signature is not such a variable; it is label leakage even with the
column dropped.

## Cause attribution

1. **Unsuitable prediction target for the input — primary cause.**
   A1 is campaign-conditional; X_t is campaign-blind. The mismatch
   is in the formulation, not the model.
2. **Missing observable conditioning information — contributing.**
   No deployment-available signal in the distributed data identifies
   which campaign a prediction concerns (see
   `observable_conditioning_audit.md`).
3. **Temporal representation — not the cause.** Longer history or
   finer windows still produce one global vector per origin shared by
   both campaign questions.
4. **Network-state definition — not the cause at permitted scope.**
   A state definition that separated campaigns would need
   label-derived flow selection or raw identity shortcuts, both
   prohibited leakage.
5. **Annotation/campaign structure — enabling condition.** Two
   campaigns overlap in one timeline with very different activity
   rates (validation prevalences 0.739 APT vs 0.091 AA), which is
   what makes identical inputs carry opposite labels at 90.9% of
   shared origins rather than rarely.

## Consequences

- A1 remains a coherent retrospective, APT-labelled ranking question
  (one campaign's label stream against global telemetry) and Phase 4
  metrics stand as that. It is not a deployable campaign-specific
  predictor and must not be presented as one.
- A1 is not quietly redefined. G1 is a separate candidate target,
  assessed in `global_presence_feasibility.md`.
- Any future architecture (including a world model) trained on A1
  with global inputs would at best learn global activity continuation
  and could look like campaign forecasting while being neither.
  Formulation must be resolved before architecture.
