# Preliminary experiments on the CasinoLimit benchmark

Branch `experiments`, started 2026-12-12. Benchmark snapshot: commit
`cf9dbf5` (469 items, 66 incidents, split seed 382). Every run records the
hashes of `items.csv`, `split.csv` and the prepared input in its `meta.json`.

## Setup

**Input.** `experiments/prepare.py` turns each item's `item_input()` into a
short text (about 1,000–2,000 tokens with the network context):
- the alerts of the window, grouped by source and destination host, with
  ports, connection states, services, bytes, packets and the longest
  duration; copies from several sensors count once;
- the earlier alerts of the same incident, grouped the same way, with the
  time since the first alert;
- the network context (`network_context.md` with the subnet filled in).

All methods read this one file. It also holds a numeric feature vector per
item for the ML baselines.

**Methods.**

| Method | What it uses |
| --- | --- |
| `ml-majority` | The most common dev truth (`T1046`) for every item |
| `ml-port` | Each target conn votes with its proto/port; a pair predicts the techniques of at least half of its dev conns |
| `ml-tree` | One decision tree per technique on the features (as RADAR: per-TTP decision trees on flow features) |
| `ml-forest` | Random forest on the features |
| `ml-knn` | 5 nearest dev items on the standardized features |
| LLM `zeroshot` | System prompt + network context + item text; JSON answer |
| LLM `attack_rag` | Also the K ATT&CK v20.1 techniques closest to the item text (qwen3-embedding:0.6b, with a query instruction) |
| LLM `example_rag` | Also the K most similar dev items of *other* incidents, with their truth |

**Evaluation.** Dev scores of the trained baselines are out-of-fold: 5 folds
grouped by incident, so an item is never predicted with its own incident in
training. Example retrieval also skips the item's own incident. Every method
is scored on all 170 dev items (missing = empty). Test (69 items) is used
only for the final configurations, chosen on dev.

**Models.** Local (Ollama on this machine, one request at a time):
`qwen3.8:27b`, `llama3.1:8b`. Ollama cloud: listed per run. All with
temperature 0 and seed 42. Cloud runs are not fully deterministic (see
nids2ttp: differences of a few items are noise).

## Changes to the benchmark during these experiments

- **Cap of 3 windows per incident and truth set** (commit `9f60ebe`). The
  first local zero-shot run (qwen3.8:27b, no thinking) took 4.5 s per item
  on average, so about 25 minutes for the 336 dev windows and 35 minutes
  for all 469. The cloud models were slower when run in parallel. The cap
  keeps 239 items (170 dev, 69 test); the split still passes its checks.
  This was decided on run time, before any LLM score was computed. Runs
  started before the cap reused their responses for the kept items (same
  prompt hash), and every score below is on the 170 capped dev items.

## Test scores seen during development

Readers should know which test scores existed before the final runs:
- `docs/benchmark.md` gives the test scores of the two trivial baselines
  (`scripts/baselines.py`, majority and port), computed before any
  experiment. Nothing is tuned on them.
- The first version of `experiments/run_ml.py` also predicted test for all
  five ML baselines, and logged test metrics to MLflow (16:20–16:25). I did
  not print or read them; they were deleted from MLflow, and test
  predictions are now an explicit final step (`--split test`, commit
  `52ee1d6`). The supervisor found no sign that they influenced a choice.

## Decisions taken on dev

- `ml-forest`: `class_weight="balanced"` made the forest predict rare
  techniques far too often (dev window micro F1 0.56 on the uncapped items,
  below `majority`). It now uses no class weights (0.86 on the uncapped
  items).
- `attack_rag`: Qwen3-embedding needs an instruction on the query side. For
  a port-scan summary, T1046 is not in the top 5 without it and first with
  it. Checked on hand-written queries, not on items.
- The prepared input was rebuilt with earlier alerts taken only from the
  visible rows of `item_input()` (as the supervisor asked). It is
  byte-identical to the input used by the first runs (SHA-256 `e478f0bd…`,
  called **input v1**).
- **Input v2** (SHA-256 `953b0a6f…`): the target alerts are described by
  their *most complete* copy instead of the copy that ended first. In v1,
  the metadata request of most T1082 windows showed as "S0, 1 packet, 0
  bytes", a partial copy from another sensor, although the connection was a
  full HTTP exchange of 10 packets. All copies of a target are visible, so
  this is allowed; earlier alerts still use the copy that ended first.
  110 of 239 item texts changed (58 T1046, 38 T1082 items). Found while
  reading the errors of the first two LLM runs (qwen3.8:27b 0.453 and
  gpt-oss:120b 0.448 window micro F1 on dev with v1). All results below
  use v2; the v1 runs are kept in `build/experiments/runs_v1/` and tagged
  `input = v1 (superseded…)` in MLflow.

## Dev results: trivial and ML baselines

Out-of-fold, 170 dev windows, 47 incidents (W = per window, I = per incident).

| Method | W micro F1 | W exact | W macro F1 | I micro F1 |
| --- | ---: | ---: | ---: | ---: |
| ml-majority | 0.529 | 0.512 | 0.058 | 0.541 |
| ml-port | 0.555 | 0.518 | 0.143 | 0.564 |
| ml-tree | 0.686 | 0.641 | 0.298 | 0.697 |
| ml-forest | 0.797 | 0.788 | 0.298 | 0.836 |
| ml-knn | 0.802 | 0.794 | 0.313 | 0.824 |

(Input v2. `majority` and `port` do not use the text or features, so they do
not change.)
