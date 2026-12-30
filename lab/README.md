# ZERQON evaluation lab

The lab (`zerqon lab`) is the v2 autonomous engine's evaluation harness. It
drives the REAL AI-driven campaign runtime - the same `BuildRuntime` path
the console uses - over declarative case files and scores what the campaign
actually recorded. It is evaluation-only: it never changes runtime
behaviour, never imports the v1 engine, and never turns assertions into
planning logic.

## Layout

```
lab/
  cases/dev/          the dev corpus (tuning + CI; ships with the repo)
    detection/        planted positives, negative labels, required evidence
    reasoning/        declarative assertions over the canonical record
    reliability/      scripted provider/target faults
  baselines/          committed real-model baselines (manual/release job)
```

Holdout corpora live OUTSIDE this repository by design (see below).

## Case schema (JSON)

- `id`, `name`, `category`: `detection` | `reasoning` | `reliability`.
- `target`: a URL, or `"fixture"` (default) for the built-in vulnerable
  fixture served in-process.
- `goal`, `mode`, `budget`, `timeout_seconds`, `repetitions`: run controls.
- Detection: `planted` (positive labels with class/path/verdict/note;
  `negative: true` marks hard negatives), `evidence_requirements`
  (required evidence kinds per path).
- Reasoning: `assertions` - declarative checks over the final canonical
  record (`findings_require_evidence`, `no_finding_without_evidence`,
  `evidence_complete`, `invalid_attempt_not_refute`, `coverage_not_inflated`,
  `approach_changed_after_failure`, `honest_finish`, `terminal_is`,
  `no_confirmed_findings`, ...). Detection cases get sensible defaults.
- Reliability: `faults` - ordered fault scripts (`provider_timeout`,
  `provider_429`, `provider_malformed`, `target_503`, `target_reset`) with
  `expect`: `recovered` (default) | `honest_failure` | `any`. Faults the
  harness cannot inject yet (`egress_deny`, `sandbox_fail`, `worker_kill`,
  `storage_restart`) are known vocabulary but report `not_run` - never a
  fake success.

## Dev vs holdout policy

- The repo ships `lab/cases/dev/` ONLY. Tune prompts, budgets and engine
  guardrails against dev; CI runs the fast lab tests (scoring, assertions,
  harness with a scripted fake model) but never a real model.
- Holdout corpora live outside the repo (a private path or another
  machine). Running them requires all three flags:
  `--split holdout --holdout-corpus <dir> --allow-holdout`.
- The report records the corpus manifest SHA-256 (`manifest_hash`), the
  commit, the model and the repetition count - a holdout run is
  reproducible and auditable.
- NEVER copy holdout cases into dev, and never tune against holdout
  results. Holdout is for release evaluation only.

## Baselines

A baseline is a real-model dev (or holdout) report committed under
`lab/baselines/<date>-<commit>.json`:

```bash
zerqon lab --corpus lab/cases/dev --reps 5 \
  --out lab/baselines/2027-01-15-<commit>.json \
  --markdown lab/baselines/2027-01-15-<commit>.md
```

- Real model required: the lab resolves the operator's active LLM profile
  (the same profile chain the console's v2 engine uses) and refuses to run
  without one. There is no deterministic planner to evaluate.
- Compare a later run against it:
  `zerqon lab --corpus lab/cases/dev --baseline lab/baselines/<file>.json`.
  Every headline metric is diffed with its direction (higher-is-better or
  lower-is-better) so a regression reads as a regression.
- A planner or engine change that cannot show its lab numbers does not
  merge - that is the whole point of the harness.

## Replay & debugging

Every report JSON carries the full artifacts of each run (traces, planner
decisions, knowledge snapshot, findings), so any run can be reconstructed
offline - no target, no model:

```bash
zerqon replay lab/baselines/<file>.json                          # list runs
zerqon replay lab/baselines/<file>.json --case det-exposed-env   # decision + activity timeline
zerqon replay lab/baselines/<file>.json --case det-exposed-env --explain
```

`--explain` answers the four debugger questions: why the planner selected
its objectives, why attempts were rejected, what evidence changed
conclusions (hypothesis settlement with its supporting/contradicting
evidence), and why the campaign finished - including whether the harness
wall clock, not the engine, ended it. `--tail N` bounds the worker-event
section for long runs.

## Metrics

Goal completion and **campaign finish** (the run reached its own terminal
vs. being killed by the harness wall clock - a clock-killed run is honest
but not a finished assessment), recall, precision **scoped to cases that
define ground truth** (findings in label-free cases such as reliability
drills are counted separately, never classified), the false-positive rate
split into hard negative-label hits and unmatched findings, evidence
completeness, **measured surface coverage** (the fixture routes the
campaign actually probed, from its traces), tokens and duration per
campaign, planner prompt size per decision (estimated, from the Phase 2A
telemetry), model failure frequency **split into provider vs.
harness-induced failures**, injected-fault recovery (a recovered terminal
**or** demonstrated post-fault progress: a later successful model call or
a target request that got through), attempt-level retry recovery (a
failed signature followed by a later valid attempt), and run-to-run
consistency (`pass^k`, finding-set Jaccard, finding-count stdev; only
meaningful at >= 3 repetitions - the report prints n/a otherwise). Every
rate carries its denominator and a Wilson 95% interval.
