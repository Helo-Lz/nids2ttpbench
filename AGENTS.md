# AGENTS.md

Instructions for coding agents working on nids2ttpbench. Read this file
first, then `docs/benchmark.md`.

## What this project is

A benchmark for one task: a network intrusion detection system (NIDS) flags
connections as alerts, and a model must give the MITRE ATT&CK techniques
that the alerts show, to characterize the incident. The model answers per
60 s window of alerts; the score is per window and per incident (one
CasinoLimit instance). The benchmark uses the CasinoLimit dataset and Zeek
conn logs. It is meant to be a git submodule of other projects that build
pipelines (LLMs, tools, RAG). This repository holds **no pipeline**: only
data loading, ground truth, items, the model's input and scoring.

It replaces the earlier experiments in the sibling project `nids2ttp`. Their
results were hard to read because they were not a proper benchmark: no
held-out set, features computed from future traffic, wrong labels, many
windows from one command. See `nids2ttp/tex/report.pdf` for that history.

## The benchmark rules (do not break them)

The full rules are in `docs/benchmark.md`. The ones that are easy to break
by accident:

- **Perfect alerts.** A Zeek conn is an alert if and only if it carries a
  technique label after the build.
- **Past only.** At the decision time `t` (the end of an item's window), the
  model sees only conns that **ended** by `t` (`ts + duration <= t`). Zeek
  writes a conn record when the connection ends.
- **No labels in the input.** The model sees conns, the binary `alert` flag,
  the target uids and the network context. It never sees techniques, event
  UIDs, label IDs, command lines (`proctitles`), host logs, or anything
  derived from them. All model input goes through
  `casinolimit.item_input()`. Do not add another path to the data.
- **The network context has no scenario.** `benchmark/casinolimit/network_context.md`
  is an asset inventory. Never add the attack path, users, credentials,
  vulnerabilities, the flag, or the fact that this is a CTF.
- **Alerts are CasinoLimit's labelled flows, and nothing else.** The only
  change to them is `label_corrections.csv` (documented label errors). Do not
  add labels from other sources (host logs, Manatee relations, heuristics).
  All other conns are unlabelled context that a pipeline may use, but they
  are never alerts.
- **The dev/test split is by instance and is fixed once.** Never change
  `benchmark/casinolimit/split.csv` after it exists, and never tune anything
  on test instances. It covers all 140 instances (seed 382, rule in
  `docs/benchmark.md`). After a change to the truth, report what
  `casinolimit.split_problems(split, items)` returns, but do not redraw.
- Changes to the truth, the items, what the model sees or the scoring
  change what the benchmark measures. Propose them and wait for approval.

## Layout

| Path | Content |
| --- | --- |
| `src/nids2ttpbench/casinolimit.py` | Loading, label corrections, label transfer to Zeek, items, model input, scoring |
| `src/nids2ttpbench/config.py` | Reads `config.toml` |
| `scripts/build_casinolimit.py` | Builds the alerts and `items.csv`; `--make-split` writes the split once |
| `scripts/show_item.py` | Prints one item's model input, then its truth, to check for leakage |
| `scripts/score.py` | Scores a predictions CSV (`item_id,techniques`) per window and per incident |
| `scripts/baselines.py` | Writes the predictions of two trivial baselines learned on dev |
| `benchmark/casinolimit/` | Committed benchmark definition: network context, label corrections, items, split |
| `docs/benchmark.md` | The rules, how the truth is made, known limits |
| `docs/casinolimit_label_issues.md` | Evidence for each label correction |
| `tests/` | Unit tests (`unittest`) |

`items.csv` and `split.csv` are generated but committed, so
that changes to the truth show up in diffs. The per-instance alert tables go
to `build_dir` and are not committed.

## Setup

1. `uv sync`.
2. Copy `config.example.toml` to `config.toml` (ignored by git) and set
   `data_dir`. Relative paths are relative to the config file's folder.
3. `data_dir` must hold, from Zenodo record 17256954:
   `flows_zeek/` and `labelled_flows/`, unzipped.

On the maintainer's machine, the data is already in place and `config.toml`
exists. Never copy the dataset into this repository, and never commit an
absolute path or `config.toml`.

A parent project must install this package as **editable**
(`uv add --editable ./nids2ttpbench`): the code finds `config.toml` and
`benchmark/` relative to the source folder.

## Commands

```sh
uv run python -m unittest discover -s tests -v   # tests, a few seconds
uv run ruff check src scripts tests              # lint (line length 110)
uv run scripts/build_casinolimit.py --instances lumieres   # build one instance, seconds
uv run scripts/build_casinolimit.py              # full build, about 10 minutes
uv run scripts/show_item.py ITEM_ID              # inspect one item
uv run scripts/score.py PREDICTIONS.csv --split dev   # score predictions
uv run scripts/baselines.py --out DIR            # baseline predictions, a few minutes
```

Run the full build and the baselines in the background: they take minutes. Check a change on one or two instances first.

## Data facts that cost time to find

- Times in `labelled_flows` are local time, **UTC+2**, although the
  CasinoLimit README says UTC+1. Zeek `ts` is UTC epoch.
- `labelled_flows` CSVs are not valid CSV: `proctitles` and `labels` are
  Python lists with commas inside. Use `parse_labelled_line`.
- Some label entries have only an `event_uid` and no technique. They give no
  truth and are skipped.
- The bastion sensor is called `bastion.casinolimit.bzh` in the labelled
  flows and `bastion.csv` in Zeek. `load_labels` keeps the name up to the
  first `.`.
- harmonie has no `flows_zeek/harmonie/start.csv`.
- The same connection appears once per sensor that saw it, with different
  uids. Zeek uids are unique across the sensors of an instance.
- Only 66 of the 140 instances have any technique label in the flows, so
  only 66 have items (469 alert windows, 239 items after `cap_items`). Most
  alerts are nmap probes (T1046).
- CasinoLimit's flow labels miss most plain SSH logins between the hosts
  (Manatee made no relation for them). They stay unlabelled on purpose. Two
  ways to add them were tried and dropped: Manatee relations applied to Zeek
  also label concurrent scan probes, and links from audit logs added labels
  that are not CasinoLimit's (git commit `bfaf907`).

## How to work here

This is a research prototype. The maintainer owns the design.

- **Plan first.** For anything beyond a small fix, write a short plan: goal
  and scope, decisions already made, open decisions (with options, the
  trade-off and your recommendation), changes per file, and verification.
  Wait for approval before you write code.
- **Ask before** you add a module, a dependency, a persistent output, a
  config key, or a change to a public function, the truth, the items, the
  model input or the scoring.
- **Keep it small.** Prefer one module and plain functions. Add no config
  classes, registries, base classes or compatibility layers. Edit code in
  place instead of adding a `_v2`.
- **Fail loudly** where a mistake would silently give a wrong result: a
  correction that matches nothing, an unknown config key.
  Do not wrap code in `try/except` to keep going.
- **Comments say why**: the data fact or limit behind a line, not what the
  line does.
- **Tests**: one or two per function with real logic, small hand-written
  frames, a test name that states the behaviour, and a short comment on why
  the input is interesting. Paths that need the full dataset are checked
  with a script run, not with a unit test.
- **Verify on real data.** After a change to the truth, rebuild, report the
  counts before and after (items per technique and per instance), and look
  at a few changed items with `show_item.py`.
- **Report back** in short, plain English for readers who are not native
  speakers: what changed per file, the choices you made yourself, what you
  verified and how, and what you did not do.
- **Git**: do not commit, push or create branches unless asked. Never
  commit data or `config.toml`.
