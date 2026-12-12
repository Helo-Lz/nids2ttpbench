"""Print a Markdown table of all runs in build/experiments/runs.

Usage:
    uv run experiments/report.py [--split dev] [--per-technique RUN ...]

Each run folder holds `predictions.csv`; its split is the end of its name
(`-dev` or `-test`). Scores use `casinolimit.score` on all items of that
split; an item without a prediction counts as empty, so a partial run scores
low on purpose (the `items` column shows how many items have a prediction).
"""

import argparse
import json
from pathlib import Path

import pandas as pd

from nids2ttpbench import casinolimit as cl

RUNS = Path(__file__).resolve().parents[1] / "build" / "experiments" / "runs"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    parser.add_argument("--per-technique", nargs="*", default=[], help="Runs to show per technique")
    args = parser.parse_args()

    all_items = cl.load_items()
    items = cl.load_items(args.split)
    rows, per_technique = [], {}
    for run in sorted(RUNS.iterdir()):
        if not run.name.endswith(f"-{args.split}") or not (run / "predictions.csv").exists():
            continue
        predictions = cl.load_predictions(run / "predictions.csv", all_items)
        r = cl.score(predictions, items)
        meta = json.loads((run / "meta.json").read_text()) if (run / "meta.json").exists() else {}
        rows.append({
            "run": run.name.removesuffix(f"-{args.split}"),
            "items": f"{items['item_id'].isin(predictions.keys()).sum()}/{len(items)}",
            "W micro F1": r["micro"]["f1"], "W P": r["micro"]["precision"], "W R": r["micro"]["recall"],
            "W exact": r["exact_match"], "W macro F1": r["macro_f1"],
            "I micro F1": r["incident"]["micro"]["f1"], "I P": r["incident"]["micro"]["precision"],
            "I R": r["incident"]["micro"]["recall"], "I macro F1": r["incident"]["macro_f1"],
            "s/item": meta.get("mean_seconds_per_item"), "errors": meta.get("errors"),
            "wall min": (meta.get("wall_seconds_total", meta.get("wall_seconds_this_call")) or 0) / 60 or None,
            "calls": meta.get("calls"),
        })
        if run.name.removesuffix(f"-{args.split}") in args.per_technique:
            per_technique[run.name] = {t: m["f1"] for t, m in r["per_technique"].items() if m["support"]}
    table = pd.DataFrame(rows).sort_values("W micro F1", ascending=False)
    print(f"Split {args.split}: {len(items)} items (W = window), {items['instance'].nunique()} incidents (I)\n")
    print(table.to_markdown(index=False, floatfmt=".3f"))
    if per_technique:
        support = items["techniques"].str.split(";").explode().value_counts().rename("support")
        frame = pd.DataFrame(per_technique).join(support, how="outer").fillna(0)
        print("\nWindow F1 per technique:\n")
        print(frame.sort_values("support", ascending=False).to_markdown(floatfmt=".2f"))


if __name__ == "__main__":
    main()
