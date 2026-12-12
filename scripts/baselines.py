"""Write the predictions of two trivial baselines, learned on dev, for all items.

Usage:
    uv run scripts/baselines.py --out DIR [--config config.toml]
    uv run scripts/score.py DIR/port.csv --split dev

The baselines show which scores need no understanding of the traffic:
- `majority`: every item gets the most common truth of the dev items.
- `port`: each target alert votes with its protocol and destination port.
  From the dev alerts, a (proto, port) pair learns the techniques that at
  least half of its alerts carry. An item gets the union of the techniques
  of its targets' pairs. A pair never seen in dev gives nothing.

Training reads technique labels of dev alerts only (allowed, see
docs/benchmark.md). Predictions use only `casinolimit.item_input()`.
"""

import argparse
from pathlib import Path

import pandas as pd

from nids2ttpbench import casinolimit as cl
from nids2ttpbench.config import CONFIG_PATH, load_config


def port_key(conns: pd.DataFrame) -> pd.Series:
    return conns["proto"] + "/" + conns["id_resp_p"].astype("Int64").astype(str)


def learn_ports(root: Path, build_dir: Path, dev_instances: list[str]) -> dict[str, set[str]]:
    """Return, per (proto, port) of the dev alerts, the techniques of at least half of its alerts."""
    frames = []
    for instance in dev_instances:
        alerts = pd.read_csv(build_dir / f"{instance}_alerts.csv", usecols=["uid", "techniques"])
        zeek = cl.load_zeek(root, instance)[["uid", "proto", "id_resp_p"]]
        frames.append(alerts.merge(zeek, on="uid", validate="one_to_one"))
    alerts = pd.concat(frames, ignore_index=True)
    alerts["key"] = port_key(alerts)
    n_alerts = alerts["key"].value_counts()
    techniques = alerts.assign(technique=alerts["techniques"].str.split(";")).explode("technique")
    techniques["technique"] = techniques["technique"].map(cl.parent_technique)
    # One alert counts once per technique, also if it has the technique and a sub-technique of it.
    counts = techniques.drop_duplicates(["uid", "technique"]).groupby(["key", "technique"]).size()
    counts = counts.rename("n").reset_index()
    kept = counts[counts["n"] / counts["key"].map(n_alerts) >= 0.5]
    return kept.groupby("key")["technique"].agg(set).to_dict()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, required=True, help="Folder for the predictions CSVs")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    args = parser.parse_args()

    config = load_config(args.config)
    root, build_dir = cl.data_dir(config), config["casinolimit"]["build_dir"]
    items, dev = cl.load_items(), cl.load_items("dev")
    args.out.mkdir(parents=True, exist_ok=True)

    majority = set(dev["techniques"].mode().iloc[0].split(";"))
    print(f"majority: {sorted(majority)}")
    cl.save_predictions({i: majority for i in items["item_id"]}, args.out / "majority.csv")

    ports = learn_ports(root, build_dir, sorted(dev["instance"].unique()))
    print(f"port: {len(ports)} (proto, port) pairs learned from dev alerts")
    predictions = {}
    for instance, group in items.groupby("instance"):
        conns = cl.load_conns(root, instance, build_dir)
        for item in group.itertuples(index=False):
            model_input = cl.item_input(pd.Series(item._asdict()), conns)
            visible = model_input["conns"]
            targets = visible[visible["uid"].isin(model_input["target_uids"])]
            predictions[item.item_id] = set().union(*(ports.get(k, set()) for k in port_key(targets)))
    cl.save_predictions(predictions, args.out / "port.csv")
    print(f"wrote {args.out / 'majority.csv'} and {args.out / 'port.csv'} ({len(items)} items)")


if __name__ == "__main__":
    main()
