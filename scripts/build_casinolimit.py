"""Build the CasinoLimit benchmark: alerts per instance, items, and the split.

Usage:
    uv run scripts/build_casinolimit.py [--instances A B ...] [--window 60]
        [--config config.toml] [--make-split]

Paths come from the config file (`config.example.toml`). For each instance,
it writes `<build_dir>/<instance>_alerts.csv` (the labelled Zeek
conns, not committed) and prints how many labels matched a Zeek conn, what
each label correction changed, and what the SSH links of
`benchmark/casinolimit/ssh_links.csv` (from scripts/link_ssh.py) added. Then it updates
`benchmark/casinolimit/items.csv`: the items of the built instances replace
their old rows, and the other rows stay.

`--make-split` writes `benchmark/casinolimit/split.csv` for all instances
in data_dir, with the first seed that passes the split rule
(`casinolimit.split_problems`, docs/benchmark.md). It refuses to overwrite
an existing split: the split is fixed before any experiment.
"""

import argparse
import time
from pathlib import Path

import pandas as pd

from nids2ttpbench import casinolimit as cl
from nids2ttpbench.config import CONFIG_PATH, load_config


def build_instance(root: Path, instance: str, corrections: pd.DataFrame, ssh_links: pd.DataFrame,
                   out: Path, window_s: float) -> pd.DataFrame:
    began = time.time()
    zeek = cl.load_zeek(root, instance)
    labels = cl.load_labels(root, instance)
    labels, report = cl.apply_corrections(labels, corrections, instance)
    for line in report:
        print("  correction:", line)
    alerts, unmatched = cl.label_conns(zeek, labels)
    links = ssh_links[ssh_links["instance"] == instance]
    if len(links):
        ssh_alerts, status = cl.label_ssh_conns(zeek, links)
        before = dict(zip(alerts["uid"], alerts["techniques"]))
        alerts = cl.merge_alerts(alerts, ssh_alerts)
        changed = sum(before.get(u) != t for u, t in zip(alerts["uid"], alerts["techniques"]))
        print(f"  ssh links: {status.value_counts().to_dict()}, {changed} conns got new techniques")
    alerts.to_csv(out / f"{instance}_alerts.csv", index=False)
    items = cl.make_items(instance, alerts, window_s)
    print(f"{instance}: {len(zeek)} conns, {len(labels)} labels, "
          f"{len(unmatched)} unmatched ({len(unmatched) / max(len(labels), 1):.2%}), "
          f"{len(alerts)} alerts, {len(items)} items ({time.time() - began:.0f} s)")
    if len(unmatched):
        by = unmatched.groupby(["sensor", "technique"]).size().to_dict()
        print("  unmatched by sensor and technique:", by)
    return items


def print_split(split: pd.DataFrame, items: pd.DataFrame) -> None:
    rows = items.assign(side=items["instance"].map(split.set_index("instance")["split"]),
                        technique=items["techniques"].str.split(";")).explode("technique")
    print("items per split:", rows.drop_duplicates("item_id")["side"].value_counts().to_dict())
    table = rows.groupby(["technique", "side"]).agg(items=("item_id", "size"), instances=("instance", "nunique"))
    print(table.unstack("side", fill_value=0).sort_values(("items", "dev"), ascending=False).to_string())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--instances", nargs="+", help="Default: all instances in data_dir")
    parser.add_argument("--window", type=float, default=60.0, help="Item window in seconds")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    parser.add_argument("--make-split", action="store_true")
    args = parser.parse_args()

    config = load_config(args.config)
    root = cl.data_dir(config)
    out = config["casinolimit"]["build_dir"]
    names = args.instances or cl.instances(root)
    corrections = cl.load_corrections()
    ssh_links = cl.load_ssh_links()
    unknown = set(corrections["instance"]) - set(cl.instances(root))
    if not args.instances and unknown:
        raise SystemExit(f"corrections for instances not in {root}: {sorted(unknown)}")
    out.mkdir(parents=True, exist_ok=True)

    built = pd.concat([build_instance(root, n, corrections, ssh_links, out, args.window) for n in names],
                      ignore_index=True)
    if cl.ITEMS_CSV.exists():
        old = pd.read_csv(cl.ITEMS_CSV)
        built = pd.concat([old[~old["instance"].isin(names)], built], ignore_index=True)
    built = built.sort_values(["instance", "window_start"]).reset_index(drop=True)
    built.to_csv(cl.ITEMS_CSV, index=False)
    print(f"{len(built)} items of {built['instance'].nunique()} instances in {cl.ITEMS_CSV}")

    if args.make_split:
        if cl.SPLIT_CSV.exists():
            raise SystemExit(f"{cl.SPLIT_CSV} exists; delete it by hand to make a new split")
        split, seed = cl.make_split(cl.instances(root), built)
        split.to_csv(cl.SPLIT_CSV, index=False)
        print(f"split: seed {seed}, {split['split'].value_counts().to_dict()} instances in {cl.SPLIT_CSV}")
        print_split(split, built)

    techniques = built.assign(t=built["techniques"].str.split(";")).explode("t")
    print("items per technique:", techniques["t"].value_counts().to_dict())


if __name__ == "__main__":
    main()
