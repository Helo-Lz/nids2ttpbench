# nids2ttpbench

A benchmark for mapping network intrusion detection (NIDS) alerts to MITRE
ATT&CK techniques. It uses CasinoLimit
([paper](https://inria.hal.science/hal-05224264),
[data](https://zenodo.org/records/17256954)), with Zeek conn logs as the
input. The rules (items, what the model may and may not see, scoring) are in
[docs/benchmark.md](docs/benchmark.md).

## Setup

You need:
- [uv](https://docs.astral.sh/uv/);
- `flows_zeek.zip` (1.1 GB) and `labelled_flows.zip` (0.85 GB, 11.3 GB
  unzipped) from Zenodo record 17256954.

1. Unzip both files into one folder outside this repository. It then holds
   `flows_zeek/<instance>/<sensor>.csv` and `labelled_flows/<instance>.csv`.
2. Copy `config.example.toml` to `config.toml` and set `data_dir` to that
   folder. `config.toml` is not committed. Relative paths in it are relative
   to its own folder. All scripts take `--config PATH` to use another file.
3. Install the dependencies: `uv sync`.

## Build

```sh
uv run scripts/build_casinolimit.py
```

For each instance, the script prints how many labels it matched to Zeek
conns and what each label correction changed. It writes:
- `<build_dir>/<instance>_alerts.csv`: the labelled Zeek conns (not
  committed; `build_dir` is set in the config);
- `benchmark/casinolimit/items.csv`: the items. `--instances A B` rebuilds
  only these instances and keeps the other rows.

The dev/test split (`benchmark/casinolimit/split.csv`) is committed and
fixed. `--make-split` made it once; the rule and its seed are in
`docs/benchmark.md`.

To print what a pipeline gets for one item, followed by its truth:

```sh
uv run scripts/show_item.py snoopy-1716000600
```

## Scoring a pipeline

A pipeline writes its predictions as CSV `item_id,techniques`, with
technique IDs joined by `;` (`casinolimit.save_predictions`). Then:

```sh
uv run scripts/score.py predictions.csv --split dev
```

It prints the scores per window and per incident (instance), overall and
per technique. Two trivial baselines, learned on dev, give the scores to
beat:

```sh
uv run scripts/baselines.py --out build/baselines
uv run scripts/score.py build/baselines/port.csv --split dev
```

Their scores are in `docs/benchmark.md`.

## Tests

```sh
uv run python -m unittest discover -s tests -v
uv run ruff check src scripts tests
```

## Layout

| Path | Content |
| --- | --- |
| `benchmark/casinolimit/network_context.md` | Network description given to the model (no attack scenario) |
| `benchmark/casinolimit/label_corrections.csv` | Corrections of wrong CasinoLimit labels |
| `benchmark/casinolimit/items.csv`, `split.csv` | Items and the dev/test split (generated, committed) |
| `config.example.toml` | Template of the local config (`config.toml`, not committed) |
| `src/nids2ttpbench/config.py` | Reads the config |
| `src/nids2ttpbench/casinolimit.py` | Loading, label transfer, items, the model's input, scoring |
| `scripts/` | Build, inspection, scoring and baseline scripts |
| `docs/benchmark.md` | The benchmark rules |
| `docs/casinolimit_label_issues.md` | Evidence for the label corrections |
