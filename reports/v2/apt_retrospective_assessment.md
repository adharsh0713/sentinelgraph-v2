# APT-only retrospective ranking assessment (Phase 5)

## What the Phase 4 experiment actually means

- Inputs are global, label-blind network-state features; flows are
  never selected by Signature.
- Training labels are APT future-presence (A1) on development origins;
  primary evaluation is APT future-presence on validation origins.
- The prediction is **not conditioned on any observable APT
  identity**: at inference there is no input that says "this question
  is about APT". The same vector at the same origin is simultaneously
  the AA sample, whose label conflicts at 230/253 shared origins.
- It therefore cannot be interpreted as campaign-specific
  attribution, campaign forecasting, or a deployable predictor that
  answers "will campaign X act in the next hour?".

## What it does establish

As a retrospective temporal ranking experiment — "does global
telemetry rank hours by subsequent APT-labelled presence beyond a
traffic heuristic?" — it is internally coherent and its metrics stand
unchanged: HistGB AP 0.873 vs heuristic 0.824 (prevalence 0.739),
oracle persistence 0.987, recall@0.5 0.115, Brier 0.580, advantage
concentrated in the one non-saturated validation block, history
logistic regression inverting under shift. These are honest negative
and mixed findings about ranking signal and calibration under
prevalence shift; they are not evidence of forecasting ability for a
named campaign.

## Decision

**Retain as a retrospective research benchmark only** (options 1+2 of
the Phase 5 spec), and **reject as a deployable formulation**
(option 3 applies to the deployable reading). Historical Phase 4
metrics are not altered. Any future citation must carry the
retrospective, APT-labelled, non-conditioned qualifier; dropping the
qualifier would recreate the identifiability failure this phase
formalised.
