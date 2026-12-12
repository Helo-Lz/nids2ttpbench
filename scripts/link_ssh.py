"""Link labelled ssh processes of CasinoLimit to their connect() calls in the audit log.

Usage:
    uv run scripts/link_ssh.py [--instances A B ...] [--config config.toml]

Reads three Zenodo files from `data_dir`, without unzipping them:
- `output.zip`: the system labels (technique and audit events of each label);
- `cache.zip`: host, pid and time of each audit event;
- `syslogs.zip`: the raw audit logs, for the connect() calls.

Writes `benchmark/casinolimit/ssh_links.csv`: one row per (connect, technique),
for connects that leave the host. With `--instances`, only the rows of these
instances are replaced. The build moves these links to Zeek conns
(`casinolimit.label_ssh_conns`).
"""

import argparse
import json
import zipfile
from pathlib import Path

import pandas as pd

from nids2ttpbench import casinolimit as cl
from nids2ttpbench.config import CONFIG_PATH, load_config


def labelled_ssh_events(output: zipfile.ZipFile, cache: zipfile.ZipFile, instance: str) -> pd.DataFrame:
    """Return `instance, host, pid, event_ts, event_uid, technique` of the labelled ssh events."""
    labels = json.loads(output.read(f"output/system_labels/{instance}.json")).values()
    events = {e["event_uid"]: e for e in json.loads(cache.read(f"cache/syslog/{instance}.json"))["events"]}
    rows = []
    for label in labels:
        for uid in label["event_uids"]:
            event = events.get(uid)
            syscall = (event or {}).get("records", {}).get("SYSCALL", [{}])[0]
            if syscall.get("comm") != "ssh":
                continue
            rows.append({"instance": instance, "host": cl.host_name(event["machine_name"]),
                         "pid": syscall["pid"], "event_ts": event["timestamp"], "event_uid": uid,
                         "technique": label["technique"].split(":")[0].strip()})
    frame = pd.DataFrame(rows, columns=["instance", "host", "pid", "event_ts", "event_uid", "technique"])
    # Cache times are local time, like labelled_flows.
    frame["event_ts"] = cl.local_to_epoch(frame["event_ts"])
    return frame


def ssh_connects(syslogs: zipfile.ZipFile, instance: str, events: pd.DataFrame) -> pd.DataFrame:
    """Return the connect() calls of the pids of `events`, from the audit logs of their hosts."""
    rows = []
    for name in syslogs.namelist():
        parts = name.split("/")
        if len(parts) != 4 or parts[1] != instance or parts[3] != "audit.log":
            continue
        host = cl.host_name(parts[2])
        pids = set(events.loc[events["host"] == host, "pid"])
        if not pids:
            continue
        with syslogs.open(name) as f:
            for pid, t, ip, port in cl.parse_ssh_connects(f, pids):
                rows.append((instance, host, pid, t, ip, port))
    return pd.DataFrame(rows, columns=["instance", "host", "pid", "connect_ts", "dst_ip", "dst_port"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--instances", nargs="+", help="Default: all instances with system labels")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    args = parser.parse_args()

    root = load_config(args.config)["casinolimit"]["data_dir"]
    output = zipfile.ZipFile(root / "output.zip")
    cache = zipfile.ZipFile(root / "cache.zip")
    syslogs = zipfile.ZipFile(root / "syslogs.zip")
    names = args.instances or sorted(
        Path(n).stem for n in output.namelist()
        if n.startswith("output/system_labels/") and n.endswith(".json"))

    all_links, totals = [], pd.Series(dtype=int)
    for instance in names:
        events = labelled_ssh_events(output, cache, instance)
        if events.empty:
            continue
        links, status = cl.select_ssh_links(events, ssh_connects(syslogs, instance, events))
        counts = status.value_counts()
        totals = totals.add(counts, fill_value=0)
        print(f"{instance}: {len(status)} labelled ssh processes, {counts.to_dict()}, {len(links)} links")
        all_links.append(links)

    links = pd.concat(all_links, ignore_index=True)
    if args.instances and cl.SSH_LINKS_CSV.exists():
        old = cl.load_ssh_links()
        links = pd.concat([old[~old["instance"].isin(names)], links], ignore_index=True)
    links = links.sort_values(["instance", "connect_ts", "technique"]).reset_index(drop=True)
    links.to_csv(cl.SSH_LINKS_CSV, index=False)
    print(f"processes: {totals.astype(int).to_dict()}")
    print(f"{len(links)} links of {links['instance'].nunique()} instances in {cl.SSH_LINKS_CSV}")
    print("links per technique:", links["technique"].value_counts().to_dict())


if __name__ == "__main__":
    main()
