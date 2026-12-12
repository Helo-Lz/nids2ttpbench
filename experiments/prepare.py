"""Turn each item's model input into a compact text and a feature vector.

Usage:
    uv run experiments/prepare.py [--instances A B ...] [--config config.toml]

Writes `build/experiments/items.jsonl`, one line per item:
`item_id, instance, split, context, text, features, ports`
(`ports`: count of target conns per `proto/port`, copies counted once). Every experiment reads this file,
so all methods see the same input. It uses only `casinolimit.item_input()`:
the network context, the visible conns with alert flags, and the target
uids. The truth is not read here.

The text has three parts:
- the alerts of the window, grouped by source and destination host, with
  copies from several sensors counted once;
- the earlier alerts of the same instance (the incident so far), grouped the
  same way, with the time since the first alert;
- the host roles come from the network context, which experiments add to the
  prompt themselves.
"""

import argparse
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

from nids2ttpbench import casinolimit as cl
from nids2ttpbench.config import CONFIG_PATH, load_config

OUT = Path(__file__).resolve().parents[1] / "build" / "experiments" / "items.jsonl"
MAX_PAIRS = 8
MAX_PORTS = 12


def roles(x: int) -> dict[str, str]:
    return {f"10.35.{x}.10": "start", f"10.35.{x}.11": "meetingcam", f"10.35.{x}.20": "bastion",
            f"10.135.{x}.10": "intranet", f"10.135.{x}.20": "bastion", f"10.35.{x}.1": "gateway1",
            f"10.135.{x}.1": "gateway2"}


def host_label(ip: str, role: dict[str, str]) -> str:
    if ip in role:
        return f"{role[ip]} ({ip})"
    if ip.startswith("172.18."):
        return f"intranet container ({ip})"
    if ip.startswith("169.254."):
        return f"link-local ({ip})"
    if ip.startswith(("10.", "192.168.", "172.")):
        return f"internal ({ip})"
    return f"external ({ip})"


def unique_conns(conns: pd.DataFrame, keep: str = "first_end") -> pd.DataFrame:
    """Keep one row per connection: copies from several sensors have the same 5-tuple and start.

    `keep="first_end"` keeps the copy that ended first (for earlier alerts, see below);
    `keep="most_packets"` keeps the most complete copy. Use it only when all copies are visible,
    as for the targets: a sensor can record a partial copy (1 packet, state S0) of a full HTTP
    exchange, and that copy often ends first.
    """
    key = conns["proto"].astype(str) + "|" + conns["ts"].round(0).astype("Int64").astype(str)
    for column in ("id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p"):
        key = key + "|" + conns[column].astype(str)
    pkts = conns["orig_pkts"].fillna(0) + conns["resp_pkts"].fillna(0)
    # Keep the copy that ended first: a connection then has a kept row ending before a time t
    # exactly when one of its copies does, so deduplicating before a time cutoff is safe.
    by = "end_ts" if keep == "first_end" else "_pkts"
    ordered = conns.assign(_key=key, _pkts=pkts).sort_values(by, kind="stable", ascending=keep == "first_end")
    return ordered.drop_duplicates("_key")


def port_text(ports: pd.Series) -> str:
    counts = ports.value_counts()
    if len(counts) <= MAX_PORTS:
        return ", ".join(f"{p}" + (f" x{n}" if n > 1 else "") for p, n in counts.sort_index().items())
    low = ", ".join(str(p) for p in sorted(counts.index)[:MAX_PORTS])
    return f"{len(counts)} distinct ports ({low}, ...)"


def pair_lines(conns: pd.DataFrame, role: dict[str, str]) -> list[str]:
    lines = []
    groups = sorted(conns.groupby(["id_orig_h", "id_resp_h"]), key=lambda g: -len(g[1]))
    for (src, dst), g in groups[:MAX_PAIRS]:
        parts = [f"{host_label(src, role)} -> {host_label(dst, role)}: {len(g)} conn(s)"]
        for proto, gp in g.groupby("proto"):
            ports = gp["id_resp_p"].astype("Int64")
            parts.append(f"{proto} dst ports: {port_text(ports)}")
        states = g["conn_state"].value_counts()
        parts.append("states: " + ", ".join(f"{s} {n}" for s, n in states.head(5).items()))
        services = g["service"].dropna().value_counts()
        if len(services):
            parts.append("services: " + ", ".join(f"{s} {n}" for s, n in services.head(4).items()))
        parts.append(f"bytes sent {int(g['orig_bytes'].fillna(0).sum())}, received "
                     f"{int(g['resp_bytes'].fillna(0).sum())}")
        parts.append(f"packets {int(g['_pkts'].sum())}, max duration {g['duration'].fillna(0).max():.1f} s")
        lines.append("- " + "; ".join(parts))
    if len(groups) > MAX_PAIRS:
        rest = sum(len(g) for _, g in groups[MAX_PAIRS:])
        lines.append(f"- ... {len(groups) - MAX_PAIRS} more host pairs with {rest} conn(s)")
    return lines


def features(targets: pd.DataFrame, earlier: pd.DataFrame, role: dict[str, str]) -> dict[str, float]:
    """Numeric summary of the alerts of the window, for the ML baselines."""
    t = targets
    n = len(t)
    f: dict[str, float] = {
        "n_conns": n, "log_n_conns": float(np.log1p(n)),
        "n_src": t["id_orig_h"].nunique(), "n_dst": t["id_resp_h"].nunique(),
        "n_dst_ports": t["id_resp_p"].nunique(), "log_n_dst_ports": float(np.log1p(t["id_resp_p"].nunique())),
        "max_duration": float(t["duration"].fillna(0).max()),
        "log_bytes_sent": float(np.log1p(t["orig_bytes"].fillna(0).sum())),
        "log_bytes_received": float(np.log1p(t["resp_bytes"].fillna(0).sum())),
        "log_pkts": float(np.log1p(t["_pkts"].sum())),
        "mean_pkts": float(t["_pkts"].mean()),
        "n_earlier_alerts": len(earlier), "log_n_earlier_alerts": float(np.log1p(len(earlier))),
    }
    for proto in ("tcp", "udp", "icmp"):
        f[f"frac_{proto}"] = float((t["proto"] == proto).mean())
    for state in ("SF", "S0", "REJ", "RSTO", "RSTR", "RSTOS0", "SH", "OTH", "S1", "S3"):
        f[f"frac_state_{state}"] = float((t["conn_state"] == state).mean())
    for port in (21, 22, 25, 53, 80, 443, 5000, 8080, 3306):
        f[f"frac_port_{port}"] = float((t["id_resp_p"] == port).mean())
    for service in ("ssh", "http", "ssl", "dns", "smtp"):
        f[f"frac_service_{service}"] = float((t["service"] == service).mean())
    names = ("start", "meetingcam", "bastion", "intranet")
    src = t["id_orig_h"].map(lambda ip: role.get(ip, "external" if not ip.startswith(("10.", "172.")) else "other"))
    dst = t["id_resp_h"].map(lambda ip: role.get(ip, "external" if not ip.startswith(("10.", "172.")) else "other"))
    for name in (*names, "external", "other"):
        f[f"frac_src_{name}"] = float((src == name).mean())
        f[f"frac_dst_{name}"] = float((dst == name).mean())
    return f


class EarlierAlerts:
    """The alerts of an instance that ended before the current window, copies counted once.

    Filled only from the visible rows of each `item_input()`, in window order:
    each call adds the visible alerts that ended since the previous window
    start. Increments come in time order and `unique_conns` keeps the copy that
    ended first, so a connection keeps its earliest visible copy.
    """

    def __init__(self) -> None:
        self.rows = pd.DataFrame()
        self.upto = float("-inf")

    def update(self, visible: pd.DataFrame, window_start: float) -> pd.DataFrame:
        if window_start < self.upto:
            raise ValueError("items must come in window order")
        new = unique_conns(visible[visible["alert"] & (visible["end_ts"] >= self.upto)
                                   & (visible["end_ts"] < window_start)])
        if len(self.rows):
            new = new[~new["_key"].isin(self.rows["_key"])]
        self.rows = pd.concat([self.rows, new], ignore_index=True) if len(self.rows) else new
        self.upto = window_start
        return self.rows


def subnet_from_context(context: str) -> int:
    found = re.search(r"\b10\.35\.(\d+)\.10\b", context)
    if found is None:
        raise ValueError("no start address 10.35.X.10 in the network context")
    return int(found.group(1))


def describe(item: pd.Series, model_input: dict, earlier: pd.DataFrame) -> tuple[str, dict, dict]:
    """`earlier`: from `EarlierAlerts`, built only from visible rows."""
    conns = model_input["conns"]
    role = roles(subnet_from_context(model_input["network_context"]))
    targets = unique_conns(conns[conns["uid"].isin(model_input["target_uids"])], keep="most_packets")
    first_alert_ts = earlier["end_ts"].min() if len(earlier) else None
    start = pd.to_datetime(item["window_start"], unit="s")
    lines = [(f"Window: {start:%Y-%m-%d %H:%M:%S} to +60 s (UTC). "
              f"{len(targets)} alerted connection(s) ended in this window:")]
    lines += pair_lines(targets, role)
    if len(earlier):
        since = (item["window_start"] - first_alert_ts) / 60
        lines.append(f"\nEarlier alerts in this incident: {len(earlier)} connection(s), "
                     f"the first {since:.0f} min before this window:")
        lines += pair_lines(earlier, role)
    else:
        lines.append("\nNo earlier alerts in this incident: this is its first alert window.")
    ports = (targets["proto"] + "/" + targets["id_resp_p"].astype("Int64").astype(str)).value_counts()
    return "\n".join(lines), features(targets, earlier, role), {k: int(v) for k, v in ports.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--instances", nargs="+")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    out = args.out

    config = load_config(args.config)
    root, build_dir = cl.data_dir(config), config["casinolimit"]["build_dir"]
    items = cl.load_items()
    split = pd.read_csv(cl.SPLIT_CSV).set_index("instance")["split"]
    names = args.instances or sorted(items["instance"].unique())
    out.parent.mkdir(parents=True, exist_ok=True)
    done = {}
    if out.exists():
        done = {r["item_id"]: r for r in map(json.loads, out.read_text().splitlines())}
    for instance in names:
        conns = cl.load_conns(root, instance, build_dir)
        earlier = EarlierAlerts()
        for _, item in items[items["instance"] == instance].sort_values("window_start").iterrows():
            model_input = cl.item_input(item, conns)
            rows = earlier.update(model_input["conns"], item["window_start"])
            text, feats, ports = describe(item, model_input, rows)
            done[item["item_id"]] = {"item_id": item["item_id"], "instance": instance,
                                     "split": split[instance], "context": model_input["network_context"],
                                     "text": text, "features": feats, "ports": ports}
        print(f"{instance}: {int((items['instance'] == instance).sum())} items", flush=True)
    rows = [done[i] for i in items["item_id"] if i in done]
    out.write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(f"{len(rows)} items in {out}")


if __name__ == "__main__":
    main()
