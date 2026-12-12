"""Score a predictions file per window and per incident.

Usage:
    uv run scripts/score.py PREDICTIONS.csv [--split dev|test|all]

PREDICTIONS.csv has the columns `item_id,techniques`, with technique IDs
joined by `;` (`casinolimit.save_predictions`). An item of the split without
a row counts as an empty prediction. Only the items of `--split` are scored,
so one file can hold the predictions of both splits.
"""

import argparse
from pathlib import Path

import pandas as pd

from nids2ttpbench import casinolimit as cl


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("predictions", type=Path)
    parser.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    args = parser.parse_args()

    predictions = cl.load_predictions(args.predictions, cl.load_items())
    items = cl.load_items(None if args.split == "all" else args.split)
    found = items["item_id"].isin(predictions.keys()).sum()
    print(f"{args.predictions}, split {args.split}: {found} of {len(items)} items have a prediction, "
          f"{items['instance'].nunique()} incidents")

    result = cl.score(predictions, items)
    levels = {"window": result, "incident": result["incident"]}
    summary = pd.DataFrame({level: {
        "n": r["items"], "exact match": r["exact_match"], "micro P": r["micro"]["precision"],
        "micro R": r["micro"]["recall"], "micro F1": r["micro"]["f1"], "macro F1": r["macro_f1"],
    } for level, r in levels.items()}).T
    print(summary.to_string(float_format="{:.3f}".format))

    per_technique = pd.concat({level: pd.DataFrame(r["per_technique"]).T[["precision", "recall", "f1", "support"]]
                               for level, r in levels.items()}, axis=1).fillna(0)
    per_technique = per_technique.sort_values(("window", "support"), ascending=False)
    print("\nper technique (support = items or incidents with the technique in the truth):")
    print(per_technique.to_string(float_format="{:.2f}".format))


if __name__ == "__main__":
    main()
