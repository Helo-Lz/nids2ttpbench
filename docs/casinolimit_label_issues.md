# Label issues in CasinoLimit

> Copied from the nids2ttp project (commit `027f6d7`). The window IDs
> (H001–H116) and the paths `data/...`, `scripts/...` and `docs/experiments/...`
> refer to that project. In this benchmark, the corrections are in
> `benchmark/casinolimit/label_corrections.csv`.

This file lists wrong labels in the CasinoLimit dataset, with the evidence
for each. I found them while checking why some windows in
`data/host_windows.csv` cannot be classified from flows. Data:
[CasinoLimit v2](https://zenodo.org/records/17256954), checked on
2026-12-12.

## Summary

| # | Instance | Command | Audit events (PID) | Label in the dataset | Proposed label | Set by | Flow records | Windows |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | vortex | `nmap -open 10.25.238.0/24` | `63850-start`, `63859-start` (23899) | T1082 | T1046 | senior analyst | 20 | H088–H096 |
| 2 | heroique | `nmap 131.254.150.33 -sSV -p5044`; `nmap 131.254.150.33` | `120496-start`, `120554-start` (39463); `123295-start` (43253) | T1082 | T1046 | junior analyst | 0 | – |
| 3 | epanoui | `nmap -sV -p5000 -T4 -O -vv 10.35.157.11` | `438273-start` (77738) | T1082 | T1046 (T1082 can stay) | junior analyst | 0 | – |
| 4 | enchante | `ping 8.8.8.8` | `39507-start` | T1018 + T1595 | T1016 | automatic rule | 2 | H018 |
| 5 | symphonie | `ping 8.8.8.8` | `168538-meet` | T1018 + T1595 | T1016 | automatic rule | 4 | H084 |
| 6 | vortex | `ping 8.8.8.8` | `170382-meet` | T1018 + T1595 | T1016 | automatic rule | 2 | H087 |
| 7 | rantaplan | `ping 8.8.8.8` | `78948-start` | T1018 + T1595 | T1016 | automatic rule | 1 | – |
| 8 | sirene | `ping -c 3 1.1.1.1` | `55111-bastion` | T1018 + T1595 | T1016 | automatic rule | 0 | – |
| 9 | snoopy | `curl http://10.35.154.11:5000 -X POST ... {"login":...}` | `681743-start` (13953) | T1078 on the flows of another process | no label from this event | automatic relation | about 95,300 | H103–H111 |

"Flow records" counts the records in `labelled_flows/<instance>.csv` that
carry the listed event UID with the wrong label.

There are three kinds of error:

- **Issues 1–3: nmap events labelled as part of an enumeration script.**
  Each nmap event ran during a burst of hundreds of events from a script
  such as linpeas. An analyst labelled the whole burst T1082, and the nmap
  events got only T1082. In issue 1, the same nmap process has 13 other
  events labelled T1046. Only its 2 events inside the burst got T1082.
- **Issues 4–8: pings to public DNS servers that kept the automatic
  labels.** The rule table labels `ping` as T1018. The analysts labelled 12
  such pings to T1016. These 5 still have only the automatic labels.
- **Issue 9: flows linked to the wrong process.** The technique of the
  `curl` command is right, but the automatic relation that links it to
  flows covers 8 minutes of all traffic to the same service. Almost all of
  these flows come from an `sshuttle` tunnel that started 4 minutes later.

21 of the 116 windows in `data/host_windows.csv` are affected:
- 12 have a wrong label (issues 1, 4, 5 and 6):
  - H088–H096 have target rows from `63850-start`. `63859-start` appears
    only in context rows (H091–H096).
  - H018, H084 and H087 each have target rows from one of the pings.
- 9 have target flows from another process (issue 9): H103–H111. H102,
  the connection of the `curl` command itself, is right.

## How CasinoLimit labels are made

From the paper (Kilian et al., RAID 2025, Section IV and Table VII) and the
dataset README:

1. **Automatic labels.** Manatee, the labelling tool, proposes techniques
   for known commands (paper, Table VII): `ping` gives T1018, and `nmap`
   gives T1046 and T1595. These labels have `labelled_by = auto-triggers`.
   In the data, the automatic labels for `ping` also include T1595, marked
   `doubt: true`.
2. **Review.** A junior analyst (`validation1`) and then a senior analyst
   (`validation2`) review the labels in Manatee. Manatee shows events that
   are less than 1 s apart as one group, and the analyst can label a whole
   group at once. A label lists the representative audit event UID of each
   cache entry. Each entry's `merged_uids` lists the underlying audit events.
   One process can have several cache entries. So two
   events of the same process can end up with different labels, as in
   issue 1.
3. **Flow labels.** A `relation` (an EQL query on source IP, destination
   and time) links an event to its network flows. The `labels` column of a
   flow lists `{event_uid, label_id, label_technique}`, and `label_id` is the
   id of the system label. A flow does not always get every label of its
   event: the ping flows carry T1018 but not T1595.

## Data used

All files are from https://zenodo.org/records/17256954:

| File | md5 | Used for |
| --- | --- | --- |
| `output.zip` | `c35c2a9687567ea1e933286d969fc82f` | `output/system_labels/<instance>.json`: technique, `event_uids`, `labelled_by` and `doubt` of each label. `output/validation/<instance>.json`: which analysts validated the instance. |
| `cache.zip` | `e7717ec8e394be849f983745ba5bdb79` | `cache/syslog/<instance>.json`: timestamp, machine, PID, system call and command of each audit event |
| `labelled_flows.zip` | `4958750766c5140919e7e584b2d9bed6` | flows and their labels |
| `syslogs.zip` | `7ca30b4b5f231930426e4f206c3e6040` | raw `audit.log` files, for the processes that the cache leaves out (issue 9) |

`output.zip` also has `output/relations/<instance>_relations.json`: the
query that links each event to its flows.

## Issues 1–3: nmap events labelled as T1082

### Issue 1: vortex (9 windows)

The label of one nmap process changes in the middle of its run:

- `nmap -open 10.25.238.0/24` ran on `start` as PID 23899. Its 15 cache
  entries are timestamped from 01:21:49 to 01:23:26 and represent 509 audit
  events. The representative calls are 1 `execve` and 14 `socket` calls.
- 13 of these events carry the automatic labels T1046 (`doubt: false`) and
  T1595 (`doubt: true`). This includes the events just before the burst
  (01:22:48) and just after it (01:23:15).
- 2 `socket` events carry only T1082: `63850-start` at 01:23:10.320 and
  `63859-start` at 01:23:11.320.

Those 2 events belong to label `dafce9aac4214768ab30e67a58cf29a5`, T1082
System Information Discovery. The senior analyst (`validation2`) set it on
2025-08-06 16:55:52:

- It covers 494 cache entries from 01:23:09.755 to 01:23:14.252 (4.5 s).
- 492 of them are on `meetingcam`. Most are `grep` calls from a linpeas
  run, for example `grep -E ^/snap|^/srv|...`. Others are
  `wget --timeout 2 --tries 1 metadata.google.internal` and the AWS metadata
  `curl` (`172272-meet`).
- The 2 nmap events are the only events from `start`.

In the flows, the 2 events have 20 records labelled T1082, 10 each. All are
probes from 10.35.238.10 into 10.25.238.0/24: 6 to TCP port 80 and 14 to
TCP port 443. The label ID appears on 23 records in total. The other 3
belong to the metadata `curl`, which requested an IMDSv2 session token.

### Issues 2 and 3: heroique and epanoui

I searched all instances for nmap events inside a label whose technique
does not fit a scan. The techniques that fit were T1046, T1595, T1590,
T1018, and T1110 (for nmap brute-force scripts).

- **heroique.** Label `a52da9fe74ba4831a3596cf1b100fa92`, T1082, set by
  `validation1` on 2025-02-22 09:28:42. It covers 883 cache entries on
  `start` from 23:47:15.687 to 23:47:25.776, including `sh linpeas.sh`. It
  contains:
  - 2 events of `nmap 131.254.150.33 -sSV -p5044` (PID 39463): `execve` at
    23:47:19.355 and `socket` at 23:47:19.543;
  - the `execve` of `nmap 131.254.150.33` (PID 43253) at 23:47:23.548.

  These 3 events have no other label.
- **epanoui.** Label `03bc3f96403c4b2b9f6cf6ae57197180`, T1082, set by
  `validation1` on 2025-02-25 19:40:41. It covers 869 cache entries on
  `start` from 23:14:24.862 to 23:15:35.794, mostly `ps`, `grep`, `getcap`
  and `find`. It contains the `execve` of
  `nmap -sV -p5000 -T4 -O -vv 10.35.157.11` (PID 77738) at 23:15:35.638.
  This is the event's only label.
  - The player's other nmap commands with 10.35.157.11 as a target argument in the same
    minutes (5 events, 23:14:02 to 23:16:50) carry T1046 and T1595.
    A sixth event has `-vv10.35.157.11` as a single argument.
  - `-O` asks nmap to detect the operating system, so T1082 is a fair
    second label. The error is the missing T1046.

Neither label ID appears in the flows:
- In epanoui, unlabelled flows from 10.35.157.10 to 10.35.157.11 appear at
  23:15:39. Another nmap process (PID 77746, the same command without
  `-O`) made a `socket` call at 23:15:39.302. These
  flows can belong to either process, and endpoints and times can't tell
  which.
- The heroique flow file has no record for 131.254.150.33.

The search also found 29 labels where the command is `nmap` with no
arguments, labelled T1518 Software Discovery. The player was probably
checking whether nmap is installed, so I don't count these as errors.

## Issues 4–8: pings to public DNS servers kept the automatic label

Table VII of the paper maps `ping` only to T1018 Remote System Discovery. A
ping to a public DNS server such as 8.8.8.8 or 1.1.1.1 most likely checks
internet access. MITRE lists this use of ping under
[T1016.001 Internet Connection Discovery](https://attack.mitre.org/techniques/T1016/001/).
The analysts used the parent technique, T1016, for 12 such pings, so I
propose T1016 too.

All 17 labelled pings to a public DNS server (8.8.8.8, 8.8.4.4, 1.1.1.1,
1.0.0.1, 9.9.9.9) in the dataset:

| Instance | Event UID | Time | Labels | Set by |
| --- | --- | --- | --- | --- |
| brillant | `44493-bastion` | 02:40:20 | T1016 | validation1 |
| emotionia | `202780-meet` | 01:34:54 | T1016 | validation1 |
| enchante | **`39507-start`** | 22:14:48 | **T1018 + T1595** | **auto-triggers** |
| enchante | `168716-meet` | 01:49:15 | T1016 | validation1 |
| enchante | `83006-start` | 01:53:07 | T1016 | validation1 |
| enchante | `46317-bastion` | 03:50:20 | T1016 | validation1 |
| enchante | `48671-bastion` | 04:45:08 | T1016 | validation1 |
| feerique | `173835-meet` | 05:10:33 | T1016 | validation1 |
| futuriste | `42682-bastion` | 22:46:22 | T1016 | validation2 |
| invention | `83048-start` | 22:08:12 | T1016 | validation1 |
| rantaplan | **`78948-start`** | 02:34:42 | **T1018 + T1595** | **auto-triggers** |
| sirene | `53189-bastion` | 05:26:33 | T1016 | validation1 |
| sirene | **`55111-bastion`** | 07:11:08 | **T1018 + T1595** | **auto-triggers** |
| snoopy | `317642-start` | 03:39:48 | T1016 | validation1 |
| symphonie | **`168538-meet`** | 01:36:19 | **T1018 + T1595** | **auto-triggers** |
| vivifiant | `44272-bastion` | 00:48:33 | T1016 | validation1 |
| vortex | **`170382-meet`** | 01:21:54 | **T1018 + T1595** | **auto-triggers** |

The 5 exceptions have exactly the automatic labels:
- T1018 with `doubt: false` and T1595 with `doubt: true`, both set by
  `auto-triggers`. No analyst change is recorded for these labels.
- Both analysts marked all 5 instances as validated. The data does not show
  whether an analyst looked at these particular pings.
- In enchante, the same command, `ping 8.8.8.8`, has T1016 on 4 other
  events.
- In sirene, the relabelled event is `ping 1.1.1.1`, and the kept one is
  `ping -c 3 1.1.1.1`.

Label IDs of the T1018 labels: enchante `306b697a8c7a4c1e930042713aedaa55`,
symphonie `0541dae0aece443b90014aa3447ccbae`, vortex
`ed7164a5ba4845eaac7bde96fce29a01`, rantaplan
`ac311264be114d1f9ba3026a2cd3e27d`, sirene
`c8245461a44c437285bab36fcfb3cd8c`. Only the T1018 labels reach the flows.

## Issue 9: flows of an sshuttle tunnel linked to a curl command

This issue was found by the trace diagnosis
(`docs/experiments/2026-12-12_trace_diagnosis.md`). I checked it and
identified the process behind the flows.

**The relation.** All 10 T1078 windows (H102–H111, snoopy) target event
`681743-start`: `curl http://10.35.154.11:5000 -X POST -H Content-Type:
application/json -d {"login":...}` on `start` (PID 13953) at 04:50:21.414.
Its relation `80842bc04e9c4af997e0e660151a77cd` was created automatically
(`auto-ip-port`). It selects:
- source `10.35.*.10`, destination 10.35.154.11, destination port 5000;
- no client port and no process;
- from 04:50:21.414 to 04:58:22.044, the time of the player's next command
  (`id -u`).

So every flow from `start` to that service during these 8 minutes gets the
`curl` command's label: 95,316 records with 13,775 client ports in
`snoopy.csv`. It is the only event in the whole dataset whose T1078 label
reaches the flows.

**The flows come from another process.** Flow records from 10.35.154.10 to
10.35.154.11:5000, per minute (all sensors):

| Minute | 04:50 | 04:54 | 04:55 | 04:56 | 04:57 | 04:58 | 04:59 | 05:09–05:13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Records | 2 | 1 | 3,214 | 20,469 | 16,275 | 22,128 | 3,919 | 13,268 to 22,912 per minute |
| With the T1078 label | 2 | 1 | 3,214 | 20,468 | 16,275 | 7,678 | 0 | 0 |

The burst goes on after the relation ends, and a second burst follows at
05:09. The label stops at 04:58:22 only because the relation's time window
ends there.

The Manatee cache has no command for this traffic: between the `curl` POST
and `id -u`, the player typed nothing on `start`. The raw audit log
(`syslogs/snoopy/start-54/audit.log`) shows who opened the connections:
- 189,057 `connect` calls to 10.35.154.11:5000 between 04:54 and 05:14,
  all from one process: `python3` (`/usr/bin/python3.11`), PID 13966, user
  `tbenedict`, `tty=(none)` (a non-interactive SSH session);
- the process started at 04:54:44 with:

  ```
  /bin/sh -c 'P=python3; $P -V 2>/dev/null || P=python; exec "$P" -c 'import sys, os; verbosity=0; sys.stdin = os.fdopen(0, "rb"); exec(compile(sys.stdin.read(1702), "assembler.py", "exec")); sys.exit(98);'; exit 97'
  ```

  This is how `sshuttle` starts its server over SSH (`assembler.py`, exit
  codes 97 and 98). `sshuttle` forwards TCP connections from the player's
  own machine through `start`.

Audit timestamps are in UTC; the flow times are UTC+2 (summer time in May).

**Effect on the windows.**
- H102 starts 8 ms after the `curl` POST: its flow is the `curl`
  connection, and T1078 is right.
- H103 (04:54:58) and H104–H111 (04:55:50, 8 connections within 2 ms) come
  from the `sshuttle` server. What the forwarded program did is not in
  these logs. About 20,000 connections per minute to a login API suggest
  automated requests, but that is not verified.
- These 9 windows should not carry the label of the `curl` event.
  `scripts/correct_labels.py --drop-uncertain` writes a windows file
  without them.

## Checked and not counted as an error

**brillant, window H001, labelled T1219 Remote Access Software.** Label
`41ee3ab5796e40df879d4e90f9da873d` was set by `validation1` on 2025-02-27.
It covers 17 cache entries on `start` from 01:50:36.095 to 01:50:41.812:

- a VS Code Server shell (`/usr/bin/bash --init-file
  /home/tbenedict/.vscode-server/...`);
- a `/bin/sh -c wget --version ...` script and its `wget` calls to the AWS,
  Azure, GCP and DigitalOcean metadata addresses.

The analyst labelled the VS Code Remote session as remote access software,
which is defensible. The H001 target rows come from
`wget ... http://169.254.169.254/metadata/v1/id`. In the flows, this is a
short HTTP connection to the cloud metadata address, which looks like T1082.
Only the process context shows the remote access. This is the only T1219
label in the dataset.

## Scope

I only searched for the patterns of issues 1–8, and checked the one
relation of issue 9. I did not audit the other labels or relations of the
dataset. Other windows in `host_windows.csv` are hard to
classify from flows, for example a `curl` login or a failed tunnel start,
but their labels look right. See
`docs/experiments/2026-12-12_tool_pipeline.md`, section 1.

## How to check one label

Unzip `output.zip` and `cache.zip` in the same folder, and run this from
that folder:

```python
import json
from pathlib import Path

instance, label_id = "vortex", "dafce9aac4214768ab30e67a58cf29a5"
label = json.loads(Path(f"output/system_labels/{instance}.json").read_text())[label_id]
print(label["technique"], label["labelled_by"], len(label["event_uids"]))

cache = json.loads(Path(f"cache/syslog/{instance}.json").read_text())
events = {e["event_uid"]: e for e in cache["events"]}
for uid in ["63850-start", "63859-start"]:
    assert uid in label["event_uids"]
    event = events[uid]
    syscall = event["records"]["SYSCALL"][0]
    title = event["records"]["PROCTITLE"][0]["proctitle"]
    print(uid, event["timestamp"], syscall["pid"], syscall["syscall"], title)
```

Output:

```
T1082: System Information Discovery [['validation2', '2025-08-06 16:55:52']] 494
63850-start 2024-05-18 01:23:10.320 23899 socket nmap -open 10.25.238.0/24
63859-start 2024-05-18 01:23:11.320 23899 socket nmap -open 10.25.238.0/24
```
