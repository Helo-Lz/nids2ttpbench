# Preliminary experiments on the CasinoLimit benchmark

Branch `experiments`, 2026-12-12. Benchmark snapshot: commit `9f60ebe`
(239 items after the cap below, 66 incidents, split seed 382). Every run records the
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

## Dev results: LLMs

170 dev windows, input v2, all runs with 170/170 answers and 0 failed
requests unless noted. `s/item` is the mean model time per item (cloud:
with 2 parallel requests). A fresh dev run takes about `170 × s/item`
(local) or half of it (cloud, 2 workers).

| Method | Model | W micro F1 | W exact | W macro F1 | I micro F1 | s/item |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| zeroshot | gemma4:31b | 0.517 | 0.500 | 0.139 | 0.473 | 1.1 |
| zeroshot | deepseek-v4.1-flash | 0.465 | 0.447 | 0.226 | 0.420 | 18.3 |
| zeroshot | qwen3.8:27b (local) | 0.453 | 0.435 | 0.098 | 0.386 | 4.4 |
| zeroshot | gpt-oss:120b (think low) | 0.452 | 0.429 | 0.080 | 0.418 | 2.6 |
| zeroshot | mimo-v2.6-flash | 0.424 | 0.406 | 0.150 | 0.374 | 12.4 |
| zeroshot | glm-5.3-flash | 0.419 | 0.406 | 0.151 | 0.408 | 23.6 |
| zeroshot | kimi-k3 | 0.413 | 0.400 | 0.128 | 0.415 | 12.2 |
| zeroshot | llama3.1:8b (local) | 0.000 | 0.000 | 0.000 | 0.000 | 1.4 |
| attack_rag k=8 | qwen3.8:27b | 0.465 | 0.447 | 0.063 | 0.395 | 5.2 |
| example_rag k=5 | deepseek-v4.1-flash | 0.785 | 0.771 | 0.292 | 0.795 | 7.9 |
| example_rag k=5 | qwen3.8:27b | 0.779 | 0.765 | 0.284 | 0.800 | 6.8 |
| example_rag k=5 | gemma4:31b | 0.762 | 0.753 | 0.272 | 0.784 | 3.2 |
| example_rag k=5 | gpt-oss:120b | 0.707 | 0.694 | 0.239 | 0.720 | 1.7 |
| vote k=5 (no LLM) | — | 0.738 | 0.729 | 0.235 | 0.780 | — |

Vote over the retrieved examples (the `example_rag` retrieval without the
LLM), other k: k=1 0.703, k=3 0.715, k=10 0.698.

### What the dev results show

- **Zero-shot LLMs are below the majority baseline** (0.413–0.517 vs 0.529
  window micro F1). The main reason is the labelling convention, not the
  input: 38 of the 39 dev T1082 windows are one HTTP request from `start` to
  `169.254.169.254` (cloud instance metadata). CasinoLimit labels it T1082
  (System Information Discovery), from the command that made it. Every
  zero-shot model says T1552 (Unsecured Credentials), T1016 or T1041
  instead: a reasonable reading of the traffic, but not the label. T1082
  has F1 0.00 for zero-shot qwen and gemma, and T1125 (video downloads from
  meetingcam) too.
- Describing targets with their complete copy (input v2) did not change
  the zero-shot scores (qwen 0.453 → 0.453, gpt-oss 0.448 → 0.452).
- **ATT&CK retrieval does not help** (qwen 0.453 → 0.465, macro F1 lower).
  The retrieved descriptions add general knowledge, not the dataset's
  conventions.
- **Example retrieval is what helps** (qwen 0.453 → 0.779). The examples
  give the labelling convention. Most of the gain comes from the examples
  alone: a vote over the same 5 examples, without an LLM, gets 0.738. The
  LLM gives the vote's answer on 135–139 of 170 windows. It fixes 7–13
  windows and breaks 5–13:

  | Model (example_rag k=5) | same as vote | fixes vote | breaks vote |
  | --- | ---: | ---: | ---: |
  | qwen3.8:27b | 137 | 13 | 7 |
  | deepseek-v4.1-flash | 139 | 12 | 5 |
  | gemma4:31b | 138 | 10 | 6 |
  | gpt-oss:120b | 135 | 7 | 13 |

- **Simple ML on flow features is as good as the best LLM pipeline**
  (k-NN 0.802, forest 0.797 vs deepseek with examples 0.785), and costs no
  model call. The dev set is small (170 windows, 47 incidents), so
  differences of 0.01–0.02 are within noise.
- **Rare techniques are not found by any method.** T1572, T1018, T1021 and
  the single-instance techniques have F1 0 everywhere; macro F1 stays below
  0.32. The dataset has 1–7 dev windows for each of them.
- **Reasoning does not help zero-shot.** qwen3.8:27b with thinking on gets
  0.385 (without: 0.453) and takes 22.5 s per item, 64 min for a fresh dev
  run: over the 30-minute target. The cloud reasoning models (deepseek,
  mimo, kimi, glm) are not better than the fast ones either.
- llama3.1:8b answers with valid JSON but never with the right technique
  (F1 0.000): it is too small for this task without examples.
- More examples do not help: vote k=10 gets 0.698, and qwen with k=10
  examples 0.740. In the qwen k=10 run, 9 of 170 requests fail with HTTP
  400 from the local server, also on retry (probably the prompt length);
  they count as empty answers.

## Test results (final configurations)

69 test windows, 19 incidents, input v2. Configurations fixed on dev
before these runs. All runs have 69/69 answers and 0 failed requests.

| Method | Model | W micro F1 | W exact | W macro F1 | I micro F1 | I macro F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| ml-forest | — | **0.780** | **0.768** | 0.300 | **0.783** | 0.335 |
| ml-knn | — | 0.752 | 0.754 | 0.303 | 0.740 | 0.317 |
| ml-tree | — | 0.752 | 0.696 | **0.386** | 0.753 | 0.402 |
| example_rag k=5 | gemma4:31b | 0.723 | 0.739 | 0.324 | 0.761 | 0.366 |
| example_rag k=5 | qwen3.8:27b | 0.723 | 0.710 | 0.313 | 0.761 | 0.369 |
| example_rag k=5 | deepseek-v4.1-flash | 0.722 | 0.710 | 0.343 | 0.763 | **0.445** |
| vote k=5 (no LLM) | — | 0.704 | 0.696 | 0.252 | 0.735 | 0.291 |
| example_rag k=5 | gpt-oss:120b | 0.676 | 0.667 | 0.300 | 0.727 | 0.396 |
| ml-port | — | 0.483 | 0.464 | 0.149 | 0.516 | 0.161 |
| ml-majority | — | 0.440 | 0.420 | 0.056 | 0.429 | 0.070 |
| zeroshot | gemma4:31b | 0.426 | 0.406 | 0.145 | 0.435 | 0.194 |
| attack_rag k=8 | qwen3.8:27b | 0.411 | 0.391 | 0.064 | 0.303 | 0.067 |
| zeroshot | kimi-k3 | 0.383 | 0.348 | 0.176 | 0.354 | 0.235 |
| zeroshot | deepseek-v4.1-flash | 0.380 | 0.362 | 0.115 | 0.338 | 0.174 |
| zeroshot | gpt-oss:120b | 0.355 | 0.333 | 0.068 | 0.308 | 0.125 |
| zeroshot | glm-5.3-flash | 0.326 | 0.304 | 0.102 | 0.329 | 0.180 |
| zeroshot | qwen3.8:27b | 0.326 | 0.304 | 0.066 | 0.293 | 0.109 |
| zeroshot | mimo-v2.6-flash | 0.298 | 0.275 | 0.065 | 0.296 | 0.144 |
| zeroshot | llama3.1:8b | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |

Window F1 per technique (test support in brackets), for the six methods
above the vote (ML forest, k-NN, tree; LLM with examples: gemma, qwen,
deepseek): T1046 (31) 0.78–0.87; T1082 (19) 0.87–0.92; T1125 (6)
0.50–0.83, but 0.00 for the vote; T1572 (3) 0.50 for the LLMs with examples,
0.40 for the tree, 0.00 for the forest and k-NN. T1105, T1018, T1570,
T1021, T1518 and T1219 are 0.00 for all methods.

The order on test is the same as on dev: ML baselines ≥ LLM with examples >
vote > trivial baselines > zero-shot LLMs. All zero-shot LLMs are below the
majority baseline on test too. Test has a smaller share of T1046 than dev,
so majority is lower (0.440 vs 0.529).

`ml-port` (0.483) differs from `scripts/baselines.py --port` in
`docs/benchmark.md` (0.493): `ml-port` learns from items, the script from
single alerts.

**Run time.** A local qwen3.8:27b run without thinking takes about 5 s per
item: 13–19 min for dev (170 items), 6–7 min for test (69 items). The
benchmark is under the 30-minute target for a simple LLM run, so I did not
reduce it further. Cloud times depend on the load: the test runs ran in 2
parallel lanes, and the reasoning models took up to 47 min (mimo, 69
items) because of HTTP 429 retries and long reasoning.

## Conclusions for the benchmark

1. The benchmark measures mostly **the labelling convention** of
   CasinoLimit: which network behaviour the dataset calls T1082, T1046 or
   T1125. A model that sees labelled dev examples learns it, and a model
   without examples cannot guess it. Zero-shot scores say little about
   ATT&CK knowledge.
2. 75% of the items contain T1046 or T1082. Micro F1 is close
   to the score on these two; macro F1 (0.25–0.39 for the best methods) is
   the number that separates methods on the rest, but it rests on 1–7
   windows per technique.
3. Simple baselines must be reported next to any LLM pipeline: k-NN or a
   forest on 20 flow features matches or beats every LLM pipeline tried,
   and a vote over retrieved examples gets most of the RAG gain.
4. Open questions for the maintainer (not changed here):
   - Should the benchmark give the model labelled dev examples as part of
     the task (few-shot as the default setting)?
   - Should scoring weight techniques (macro F1 as the main metric)?
   - The cap (3 windows per incident and truth) is on this branch only.

## How to reproduce

```sh
uv sync --all-groups
uv run experiments/prepare.py                     # build/experiments/items.jsonl
uv run experiments/run_ml.py                      # ML baselines, dev out-of-fold
uv run experiments/run_vote.py --k 5              # vote over retrieved examples
uv run experiments/run_llm.py --model qwen3.8:27b --mode zeroshot --split dev --think false
uv run experiments/run_llm.py --model gemma4:31b --backend cloud --key-file ../nids2ttp/.env \
    --mode example_rag --k 5 --split dev --workers 2
uv run experiments/report.py --split dev          # table of all runs
```

Add `--split test` for final runs. Runs, responses and `meta.json` are in
`build/experiments/runs/`; metrics and LLM traces are in MLflow
(`uv run mlflow ui --backend-store-uri sqlite:///build/mlflow.db`,
experiment `casinolimit-preliminary`).
