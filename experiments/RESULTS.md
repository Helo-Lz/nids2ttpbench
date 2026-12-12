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
is scored on all 336 dev items (missing = empty). Test (133 items) is used
only for the final configurations, chosen on dev.

**Models.** Local (Ollama on this machine, one request at a time):
`qwen3.8:27b`, `llama3.1:8b`. Ollama cloud: listed per run. All with
temperature 0 and seed 42. Cloud runs are not fully deterministic (see
nids2ttp: differences of a few items are noise).
