"""CasinoLimit benchmark: Zeek conn logs, alerts with perfect detection, alert windows.

The benchmark definition (what the model may see, items, scoring) is in
`docs/benchmark.md`. In short:

- The input is the Zeek conn log of one instance (`flows_zeek/<instance>/<sensor>.csv`).
- Zeek has no labels. Labels come from `labelled_flows/<instance>.csv`. They
  are corrected with `benchmark/casinolimit/label_corrections.csv` and moved to
  the Zeek conns by endpoints and time (`label_conns`).
- A conn with at least one label is an alert (perfect detection).
- An item is a fixed time window of one instance that contains at least one
  alert end. Its truth is the union of the techniques of its alerts.
- A conn is visible at time `t` only if it ended by `t`: Zeek writes a conn
  record when the connection ends.
"""

import ast
import math
import random
import re
from collections.abc import Iterable
from pathlib import Path

import pandas as pd

BENCHMARK_DIR = Path(__file__).resolve().parents[2] / "benchmark" / "casinolimit"
CORRECTIONS_CSV = BENCHMARK_DIR / "label_corrections.csv"
ITEMS_CSV = BENCHMARK_DIR / "items.csv"
SPLIT_CSV = BENCHMARK_DIR / "split.csv"
CONTEXT_TEMPLATE = BENCHMARK_DIR / "network_context.md"
SSH_LINKS_CSV = BENCHMARK_DIR / "ssh_links.csv"

SENSORS = ("start", "meetingcam", "bastion", "intranet")

# Times in labelled_flows are local time. The dataset README says UTC+1, but the
# data is UTC+2 (French summer time in May): in emotionia the labelled record at
# 17:44:36.815 is the Zeek conn with ts 1715874276.816 (15:44:36.816 UTC).
LOCAL_UTC_OFFSET_S = 2 * 3600

# Tolerance between the start of a labelled flow record and the Zeek conn. The
# two come from different exporters of the same packets, so a few ms apart.
MATCH_TOLERANCE_S = 1.0

LABEL_COLUMNS = ["sensor", "start", "duration", "src_ip", "dst_ip", "src_port",
                 "dst_port", "proto", "event_uid", "label_id", "technique"]


def data_dir(config: dict) -> Path:
    """Return the CasinoLimit folder of `config` (`config.load_config()`).

    It must hold the unzipped Zenodo files `labelled_flows/` and `flows_zeek/`.
    """
    path = config["casinolimit"]["data_dir"]
    for sub in ("labelled_flows", "flows_zeek"):
        if not (path / sub).is_dir():
            raise RuntimeError(f"{path / sub} does not exist; unzip the Zenodo file there")
    return path


def instances(root: Path) -> list[str]:
    """Return the instances that have both Zeek logs and labelled flows."""
    zeek = {p.name for p in (root / "flows_zeek").iterdir() if p.is_dir()}
    labelled = {p.stem for p in (root / "labelled_flows").glob("*.csv")}
    return sorted(zeek & labelled)


def parent_technique(technique: str) -> str:
    """Return the parent technique ID: `T1016.001` -> `T1016`."""
    return technique.split(".")[0]


# ---------------------------------------------------------------------------
# Loading


def load_zeek(root: Path, instance: str) -> pd.DataFrame:
    """Return the Zeek conns of all sensors of `instance`, sorted by `ts`.

    Adds `sensor` (the file the record comes from) and `end_ts`. The same
    connection can appear once per sensor that saw it.
    """
    frames = []
    for sensor in SENSORS:
        path = root / "flows_zeek" / instance / f"{sensor}.csv"
        if not path.exists():
            continue
        frame = pd.read_csv(path, na_values=["-"], keep_default_na=False,
                            dtype={"uid": str, "service": str, "history": str,
                                   "tunnel_parents": str}, low_memory=False)
        frame.insert(0, "sensor", sensor)
        frames.append(frame)
    if not frames:
        raise FileNotFoundError(f"no Zeek files for {instance}")
    zeek = pd.concat(frames, ignore_index=True)
    # A missing duration means a single packet or no reply.
    zeek["end_ts"] = zeek["ts"] + zeek["duration"].fillna(0.0)
    if zeek["uid"].duplicated().any():
        raise ValueError(f"{instance}: Zeek uids are not unique across sensors")
    return zeek.sort_values(["ts", "sensor"], kind="stable").reset_index(drop=True)


def local_to_epoch(values: pd.Series) -> pd.Series:
    times = pd.to_datetime(values, format="%Y-%m-%d %H:%M:%S.%f")
    return (times - pd.Timestamp("1970-01-01")).dt.total_seconds() - LOCAL_UTC_OFFSET_S


def _duration_s(values: pd.Series) -> pd.Series:
    return pd.to_timedelta(values).dt.total_seconds()


def parse_labelled_line(line: str) -> list | None:
    """Parse one line of a labelled_flows CSV; return None if it has no label.

    The files are not valid CSV: `proctitles` and `labels` are Python lists
    with commas inside. The labels are the last field, and the proctitles never
    end the line, so the labels start at the last ", [{".
    """
    if "label_technique" not in line:
        return None
    line = line.rstrip("\n")
    fields = [f.strip() for f in line.split(",", maxsplit=10)]
    if len(fields) != 11:
        raise ValueError(f"malformed row: {line!r}")
    labels = ast.literal_eval(line[line.rfind(", [{") + 2:])
    return fields[:10] + [labels]


def load_labels(root: Path, instance: str) -> pd.DataFrame:
    """Return one row per (labelled flow record, label) of `instance`.

    `start` is converted to UTC epoch seconds. `technique` is the ID only
    (`T1046`, not `T1046: Network Service Discovery`). Unlabelled records are
    skipped: only labels move to Zeek.
    """
    rows = []
    with open(root / "labelled_flows" / f"{instance}.csv", encoding="utf-8") as f:
        next(f)
        for line in f:
            parsed = parse_labelled_line(line)
            if parsed is None:
                continue
            for label in parsed[10]:
                # Some entries hold only an event_uid: the flow is linked to an
                # event that has no technique label. They give no truth.
                if "label_technique" not in label:
                    continue
                rows.append(parsed[:10] + [label["event_uid"], label["label_id"],
                                           label["label_technique"].split(":")[0].strip()])
    columns = ["sensor", "start", "duration", "src_ip", "dst_ip", "src_port", "dst_port",
               "bytes", "packets", "proto", "event_uid", "label_id", "technique"]
    labels = pd.DataFrame(rows, columns=columns)
    labels["start"] = local_to_epoch(labels["start"])
    labels["duration"] = _duration_s(labels["duration"])
    labels["src_port"] = labels["src_port"].astype(int)
    labels["dst_port"] = labels["dst_port"].astype(int)
    labels["proto"] = labels["proto"].str.lower()
    # The bastion records are named after its FQDN, its Zeek file is bastion.csv.
    labels["sensor"] = labels["sensor"].str.split(".").str[0]
    return labels[LABEL_COLUMNS]


# ---------------------------------------------------------------------------
# Labels


def load_corrections(path: Path = CORRECTIONS_CSV) -> pd.DataFrame:
    return pd.read_csv(path, dtype=str, keep_default_na=False, comment="#")


def apply_corrections(labels: pd.DataFrame, corrections: pd.DataFrame,
                      instance: str) -> tuple[pd.DataFrame, list[str]]:
    """Apply the corrections of `instance` to its label rows.

    A row selects the labels of `event_uid` with `old_technique`. With
    `keep_before` (local time, as written in labelled_flows), the selected
    labels on records that start at or after that time are removed. Then the
    remaining selected labels get `new_technique`, or are removed if it is
    empty.

    Returns the corrected labels and one report line per correction.

    Raises:
        ValueError: If a correction selects no label: then the data is not what
            the evidence in docs/casinolimit_label_issues.md describes.
    """
    labels = labels.copy()
    report = []
    for row in corrections[corrections["instance"] == instance].itertuples():
        selected = (labels["event_uid"] == row.event_uid) & (labels["technique"] == row.old_technique)
        if not selected.any():
            raise ValueError(f"{instance}: correction for {row.event_uid} {row.old_technique} "
                             "matches no labelled record")
        n_selected = int(selected.sum())
        dropped = pd.Series(False, index=labels.index)
        if row.keep_before:
            cutoff = local_to_epoch(pd.Series([row.keep_before + ".000"])).iloc[0]
            dropped = selected & (labels["start"] >= cutoff)
        if not row.new_technique:
            dropped = selected
        labels.loc[selected & ~dropped, "technique"] = row.new_technique
        labels = labels[~dropped]
        report.append(f"{instance} {row.event_uid} (issue {row.issue}): {n_selected} labels "
                      f"{row.old_technique}, {int(dropped.sum())} removed, "
                      f"{n_selected - int(dropped.sum())} -> {row.new_technique or '-'}")
    return labels, report


def _endpoint_key(sensor, proto, ip_a, port_a, ip_b, port_b) -> pd.Series:
    """Direction-free key of a connection as seen by one sensor.

    ICMP keys leave out the ports: Zeek puts the ICMP type and code there, the
    labelled flows do not.
    """
    icmp = proto.str.startswith("icmp")
    a = ip_a + ":" + port_a.astype(str).where(~icmp, "")
    b = ip_b + ":" + port_b.astype(str).where(~icmp, "")
    low, high = a.where(a <= b, b), b.where(a <= b, a)
    return sensor + "|" + proto.where(~icmp, "icmp") + "|" + low + "|" + high


def _joined(values) -> str:
    """Join IDs, or ";"-joined lists of IDs, into one sorted ";"-joined list."""
    return ";".join(sorted({v for value in values for v in value.split(";")}))


def label_conns(zeek: pd.DataFrame, labels: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Move labels from labelled flow records to Zeek conns.

    A record matches the conn of the same sensor and endpoints (either
    direction) that started last before it, if the record starts within
    `MATCH_TOLERANCE_S` of the conn's lifetime. One conn can match many
    records: both directions, and the exporter's cuts of long connections.

    Returns:
        alerts: one row per labelled conn: `sensor, uid, ts, end_ts,
            techniques, event_uids` (sorted IDs joined with ";").
        unmatched: the label rows that matched no conn.
    """
    conns = zeek[["sensor", "uid", "ts", "end_ts"]].copy()
    conns["key"] = _endpoint_key(zeek["sensor"], zeek["proto"], zeek["id_orig_h"],
                                 zeek["id_orig_p"], zeek["id_resp_h"], zeek["id_resp_p"])
    records = labels.copy()
    records["key"] = _endpoint_key(labels["sensor"], labels["proto"], labels["src_ip"],
                                   labels["src_port"], labels["dst_ip"], labels["dst_port"])
    records["search"] = records["start"] + MATCH_TOLERANCE_S
    matched = pd.merge_asof(
        records.sort_values("search"), conns.sort_values("ts").drop(columns="sensor"),
        left_on="search", right_on="ts", by="key", direction="backward")
    ok = matched["uid"].notna() & (matched["start"] <= matched["end_ts"] + MATCH_TOLERANCE_S)
    unmatched = matched.loc[~ok, LABEL_COLUMNS]
    matched = matched[ok]

    alerts = (matched.groupby("uid")
              .agg(techniques=("technique", _joined), event_uids=("event_uid", _joined))
              .reset_index())
    alerts = conns.drop(columns="key").merge(alerts, on="uid")
    return alerts.sort_values(["end_ts", "uid"]).reset_index(drop=True), unmatched


# ---------------------------------------------------------------------------
# SSH links. CasinoLimit rarely links ssh commands to their flows. We link them
# with the audit log: a labelled ssh process -> its connect() calls (exact
# destination and time) -> the Zeek conn. Only certain links give labels; the
# rest stays unlabelled. scripts/link_ssh.py writes the links to SSH_LINKS_CSV,
# so the build needs only the flows.

# connect() time relative to the labelled event of the same process. The event
# can be the execve, socket or connect of the process.
SSH_WINDOW_S = (-10.0, 60.0)

HOST_ADDRESSES = {"start": ["10.35.{X}.10"], "meetingcam": ["10.35.{X}.11"],
                  "bastion": ["10.35.{X}.20", "10.135.{X}.20"], "intranet": ["10.135.{X}.10"]}

_AUDIT_ID = re.compile(rb"msg=audit\(([\d.]+):(\d+)\)")
_AUDIT_PID = re.compile(rb" pid=(\d+) ")
_AUDIT_ADDR = re.compile(rb" laddr=([0-9a-fA-F.:]+) lport=(\d+)")


def host_name(name: str) -> str:
    """Return the short host name: `start-95`, `bastion.casinolimit.bzh` -> `start`, `bastion`."""
    return re.split(r"[-.]", name)[0]


def parse_ssh_connects(lines: Iterable[bytes], pids: set[str]) -> list[tuple[str, float, str, int]]:
    """Return `(pid, time, dst_ip, dst_port)` of the connect() calls of `ssh` processes in `pids`.

    `lines` are the lines of one audit.log. One audit event is several lines
    with the same `audit(time:serial)` id: the SYSCALL line has the pid, the
    SOCKADDR line the destination, in no fixed order. Records without an IP
    address (unix sockets) are skipped. Repeated lines are counted once.
    """
    syscalls: dict[bytes, tuple[str, float]] = {}  # audit id -> (pid, time)
    sockaddrs: dict[bytes, tuple[str, int]] = {}  # recent audit id -> (ip, port)
    found: dict[bytes, tuple[str, float, str, int]] = {}
    for line in lines:
        if line.startswith(b"type=SYSCALL"):
            if b" syscall=42 " not in line or b'comm="ssh"' not in line:
                continue
            pid = _AUDIT_PID.search(line).group(1).decode()
            if pid not in pids:
                continue
            m = _AUDIT_ID.search(line)
            syscalls[m.group(0)] = (pid, float(m.group(1)))
        elif line.startswith(b"type=SOCKADDR"):
            addr = _AUDIT_ADDR.search(line)
            if addr is None:
                continue
            sockaddrs[_AUDIT_ID.search(line).group(0)] = (addr.group(1).decode(), int(addr.group(2)))
            if len(sockaddrs) > 10000:  # keep memory bounded: lines of one event are adjacent
                sockaddrs.pop(next(iter(sockaddrs)))
        else:
            continue
        key = _AUDIT_ID.search(line).group(0)
        if key in syscalls and key in sockaddrs and key not in found:
            found[key] = syscalls[key] + sockaddrs[key]
    return list(found.values())


def is_loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip == "::1"


def select_ssh_links(events: pd.DataFrame, connects: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    """Join labelled ssh events with the connect() calls of their process.

    `events`: `instance, host, pid, event_ts, event_uid, technique`.
    `connects`: `instance, host, pid, connect_ts, dst_ip, dst_port`.
    A connect belongs to an event if it is within `SSH_WINDOW_S` of it and
    leaves the host (not loopback, which covers DNS via 127.0.0.53 and the
    local end of `-L` forwards).

    Returns:
        links: one row per (connect, technique), with the event UIDs joined.
        status: per (instance, host, pid): `linked`, `loopback only` or `no connect`.
    """
    keys = ["instance", "host", "pid"]
    joined = events.merge(connects, on=keys, how="left")
    delta = joined["connect_ts"] - joined["event_ts"]
    in_window = delta.between(*SSH_WINDOW_S)
    outside = in_window & ~joined["dst_ip"].fillna("127.0.0.1").map(is_loopback)
    links = (joined[outside]
             .groupby(keys + ["connect_ts", "dst_ip", "dst_port", "technique"], as_index=False)
             .agg(event_uids=("event_uid", _joined)))
    links["dst_port"] = links["dst_port"].astype(int)
    status = (joined.assign(outside=outside, in_window=in_window).groupby(keys)
              .apply(lambda g: "linked" if g["outside"].any()
                     else "loopback only" if g["in_window"].any() else "no connect",
                     include_groups=False))
    return links, status


def load_ssh_links(path: Path = SSH_LINKS_CSV) -> pd.DataFrame:
    return pd.read_csv(path, dtype={"pid": str, "event_uids": str})


def label_ssh_conns(zeek: pd.DataFrame, links: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    """Move the techniques of the SSH links of one instance to its Zeek conns.

    A link matches the conns from one of the host's own addresses to its
    destination that start within `MATCH_TOLERANCE_S` of the connect(). It is
    certain if they all share one 5-tuple (copies seen by several sensors).
    Otherwise it gives no label.

    Returns:
        alerts: as in `label_conns`.
        status: per link: `linked`, `no conn` or `ambiguous`.
    """
    x = subnet_id(zeek)
    rows, status = [], []
    for link in links.itertuples():
        sources = [a.format(X=x) for a in HOST_ADDRESSES[link.host]]
        found = zeek[(zeek["id_resp_h"] == link.dst_ip) & (zeek["id_resp_p"] == link.dst_port)
                     & zeek["id_orig_h"].isin(sources)
                     & ((zeek["ts"] - link.connect_ts).abs() <= MATCH_TOLERANCE_S)]
        tuples = found[["id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p", "proto"]].drop_duplicates()
        if len(tuples) != 1:
            status.append("no conn" if tuples.empty else "ambiguous")
            continue
        status.append("linked")
        rows.append(found[["sensor", "uid", "ts", "end_ts"]].assign(
            techniques=link.technique, event_uids=link.event_uids))
    alerts = merge_alerts(*rows) if rows else pd.DataFrame(
        columns=["sensor", "uid", "ts", "end_ts", "techniques", "event_uids"])
    return alerts, pd.Series(status, index=links.index, dtype=str)


def merge_alerts(*frames: pd.DataFrame) -> pd.DataFrame:
    """Merge alert tables: one row per conn, with the union of techniques and event UIDs."""
    frames = [f for f in frames if not f.empty]
    if not frames:
        return pd.DataFrame(columns=["sensor", "uid", "ts", "end_ts", "techniques", "event_uids"])
    alerts = (pd.concat(frames, ignore_index=True)
              .groupby(["sensor", "uid", "ts", "end_ts"], as_index=False)
              .agg(techniques=("techniques", _joined), event_uids=("event_uids", _joined)))
    return alerts.sort_values(["end_ts", "uid"]).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Items


def make_items(instance: str, alerts: pd.DataFrame, window_s: float) -> pd.DataFrame:
    """Group the alerts of `instance` into fixed windows by their end time.

    Windows are aligned on multiples of `window_s` (epoch), so they do not
    depend on the first alert. Windows without alerts are not items. The
    decision time of an item is `window_end`.
    """
    starts = (alerts["end_ts"] // window_s) * window_s
    rows = []
    for start, group in alerts.groupby(starts):
        techniques = {parent_technique(t) for value in group["techniques"] for t in value.split(";")}
        rows.append({
            "item_id": f"{instance}-{int(start)}",
            "instance": instance,
            "window_start": int(start),
            "window_end": int(start + window_s),
            "n_alerts": len(group),
            "techniques": ";".join(sorted(techniques)),
        })
    return pd.DataFrame(rows, columns=["item_id", "instance", "window_start", "window_end",
                                       "n_alerts", "techniques"])


def draw_split(instance_names: list[str], seed: int, test_fraction: float = 0.3) -> pd.DataFrame:
    names = sorted(set(instance_names))
    test = set(random.Random(seed).sample(names, math.ceil(test_fraction * len(names))))
    return pd.DataFrame({"instance": names, "split": ["test" if n in test else "dev" for n in names]})


def split_problems(split: pd.DataFrame, items: pd.DataFrame) -> list[str]:
    """Return why `split` fails the split rule of docs/benchmark.md (empty if it passes).

    - A technique in at least 2 instances has items in dev and in test.
    - A technique in at least 5 instances has 15-45% of its items in test.
    - Test has 25-35% of all items.
    """
    side = items["instance"].map(split.set_index("instance")["split"])
    if side.isna().any():
        raise ValueError(f"instances without a split: {sorted(items.loc[side.isna(), 'instance'].unique())}")
    rows = items.assign(side=side, technique=items["techniques"].str.split(";")).explode("technique")
    problems = []
    for technique, group in rows.groupby("technique"):
        n_instances = group["instance"].nunique()
        test_share = (group["side"] == "test").mean()
        if n_instances >= 2 and not 0 < test_share < 1:
            problems.append(f"{technique}: all items in one split")
        if n_instances >= 5 and not 0.15 <= test_share <= 0.45:
            problems.append(f"{technique}: {test_share:.0%} of items in test")
    total_share = (side == "test").mean()
    if not 0.25 <= total_share <= 0.35:
        problems.append(f"all items: {total_share:.0%} in test")
    return problems


def make_split(instance_names: list[str], items: pd.DataFrame, max_seed: int = 1000) -> tuple[pd.DataFrame, int]:
    """Return the split of the first seed that passes `split_problems`, and that seed.

    `instance_names` should be all instances, also those without items yet, so
    that an instance that gets items after a change to the truth already has a
    split.
    """
    for seed in range(max_seed):
        split = draw_split(instance_names, seed)
        if not split_problems(split, items):
            return split, seed
    raise ValueError(f"no seed below {max_seed} passes the split rule")


def load_items(split: str | None = None) -> pd.DataFrame:
    """Return the items, optionally only those of the `dev` or `test` split."""
    items = pd.read_csv(ITEMS_CSV, dtype={"techniques": str})
    if split is None:
        return items
    splits = pd.read_csv(SPLIT_CSV)
    missing = set(items["instance"]) - set(splits["instance"])
    if missing:
        raise ValueError(f"instances without a split: {sorted(missing)}")
    return items[items["instance"].isin(splits.loc[splits["split"] == split, "instance"])]


# ---------------------------------------------------------------------------
# What a pipeline may see (docs/benchmark.md). Pipelines read data only through
# these functions: they never see labels, techniques or event UIDs.


def load_conns(root: Path, instance: str, build_dir: Path) -> pd.DataFrame:
    """Return all Zeek conns of `instance` with the binary `alert` flag."""
    zeek = load_zeek(root, instance)
    alerts = pd.read_csv(build_dir / f"{instance}_alerts.csv", usecols=["uid"])
    zeek["alert"] = zeek["uid"].isin(alerts["uid"])
    return zeek


def visible_conns(conns: pd.DataFrame, t: float) -> pd.DataFrame:
    """Return the conns whose record exists at time `t`: those that ended by `t`."""
    return conns[conns["end_ts"] <= t]


def subnet_id(conns: pd.DataFrame) -> int:
    """Return X of the instance networks 10.35.X.0/24 and 10.135.X.0/24.

    Taken from the host addresses (.10, .11, .20) seen by any sensor: one
    instance (harmonie) has no start sensor file.
    """
    addresses = pd.concat([conns["id_orig_h"], conns["id_resp_h"]])
    found = addresses.str.extract(r"^10\.1?35\.(\d+)\.(?:10|11|20)$")[0].dropna()
    if found.empty:
        raise ValueError("no host address 10.35.X.* or 10.135.X.* in the conns")
    return int(found.mode().iloc[0])


def network_context(conns: pd.DataFrame) -> str:
    """Return the network description of the instance of `conns`."""
    return CONTEXT_TEMPLATE.read_text().replace("{X}", str(subnet_id(conns)))


def item_input(item: pd.Series, conns: pd.DataFrame) -> dict:
    """Return everything a pipeline may use to answer `item`.

    `conns` are all conns of the item's instance (`load_conns`). The result
    holds the network context, the conns visible at the decision time (with
    alert flags), and the uids of the item's alerts (the targets).
    """
    t = item["window_end"]
    visible = visible_conns(conns, t)
    # Same bounds as make_items: an alert ending exactly at window_end belongs to the next item.
    in_window = (visible["end_ts"] >= item["window_start"]) & (visible["end_ts"] < t)
    targets = visible[visible["alert"] & in_window]
    return {
        "item_id": item["item_id"],
        "decision_time": t,
        "network_context": network_context(conns),
        "conns": visible,
        "target_uids": targets["uid"].tolist(),
    }


# ---------------------------------------------------------------------------
# Scoring


def score(predictions: dict[str, set[str]], items: pd.DataFrame) -> dict:
    """Score predicted technique sets against the item truths.

    A missing item counts as an empty prediction. IDs are compared at the
    parent technique level. Macro F1 averages the techniques that occur in
    the truth.
    """
    counts: dict[str, list[int]] = {}  # technique -> [tp, fp, fn]
    exact = 0
    for item in items.itertuples():
        truth = set(item.techniques.split(";"))
        predicted = {parent_technique(t) for t in predictions.get(item.item_id, set())}
        exact += predicted == truth
        for t in truth | predicted:
            c = counts.setdefault(t, [0, 0, 0])
            c[0] += t in truth and t in predicted
            c[1] += t in predicted and t not in truth
            c[2] += t in truth and t not in predicted

    def prf(tp, fp, fn):
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
                "support": tp + fn}

    per_technique = {t: prf(*c) for t, c in sorted(counts.items())}
    supported = [m["f1"] for m in per_technique.values() if m["support"]]
    totals = [sum(c[i] for c in counts.values()) for i in range(3)]
    return {
        "items": len(items),
        "exact_match": exact / len(items) if len(items) else 0.0,
        "micro": prf(*totals),
        "macro_f1": sum(supported) / len(supported) if supported else 0.0,
        "per_technique": per_technique,
    }
