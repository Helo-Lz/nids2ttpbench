"""Print what a pipeline gets for one item, and then its truth, to check for leakage.

Usage:
    uv run scripts/show_item.py ITEM_ID [--config config.toml] [--rows 20]
"""

import argparse
from pathlib import Path

import pandas as pd

from nids2ttpbench import casinolimit as cl
from nids2ttpbench.config import CONFIG_PATH, load_config


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("item_id")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    parser.add_argument("--rows", type=int, default=20, help="Target rows to print")
    args = parser.parse_args()

    items = cl.load_items()
    item = items[items["item_id"] == args.item_id]
    if item.empty:
        raise SystemExit(f"unknown item {args.item_id}")
    item = item.iloc[0]
    config = load_config(args.config)
    conns = cl.load_conns(cl.data_dir(config), item["instance"], config["casinolimit"]["build_dir"])
    model_input = cl.item_input(item, conns)

    visible = model_input["conns"]
    targets = visible[visible["uid"].isin(model_input["target_uids"])]
    print(model_input["network_context"])
    print(f"=== item {item['item_id']}, decision time {model_input['decision_time']:.0f} "
          f"({pd.to_datetime(model_input['decision_time'], unit='s')} UTC)")
    print(f"visible conns: {len(visible)} of {len(conns)}, of which {int(visible['alert'].sum())} alerts")
    print(f"latest end of a visible conn: {visible['end_ts'].max():.3f}")
    print(f"columns: {list(visible.columns)}")
    print(f"targets: {len(targets)}")
    with pd.option_context("display.width", 250, "display.max_columns", 40):
        print(targets.head(args.rows).to_string(index=False))
    print(f"\n=== truth (not part of the input): {item['techniques']}")


if __name__ == "__main__":
    main()
