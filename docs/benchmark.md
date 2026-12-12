# CasinoLimit benchmark

The task: a network intrusion detection system (NIDS) has flagged some
connections as alerts. For each time window that contains alerts, give the
MITRE ATT&CK techniques that the alerts show.

The benchmark assumes **perfect alerts**. Every connection that carries a
technique label in CasinoLimit is an alert, and no other connection is. The
model may only use what a NIDS would have logged **up to the decision time**.

## Items

- An item is one window of 60 s of one instance. Windows are aligned on
  multiples of 60 s since the Unix epoch.
- The alerts of an item are the alerted conns that **end** inside the window.
  A window without alerts is not an item.
- The decision time of an item is the end of its window.
- The truth of an item is the set of techniques of all its alerts, compared
  at the parent level (`T1016.001` counts as `T1016`). An item can have
  several techniques.
- `benchmark/casinolimit/items.csv` lists the items:
  `item_id, instance, window_start, window_end, n_alerts, techniques`.
- `benchmark/casinolimit/split.csv` puts each instance in `dev` or `test`
  (see the next section).

## Dev/test split

The split is by instance, so that the windows of one attack are all on the
same side. It covers all 140 instances, also the 56 that have no items yet:
if a later change to the truth adds items to an instance, that instance
already has a split. **The split is fixed: never redraw it**, also when a
change to the truth breaks the checks below.

The rule (`casinolimit.make_split`):

1. Sort the 140 instance names. For seed = 0, 1, 2, ..., draw 30% of them
   (42 instances) as test with `random.Random(seed).sample`.
2. Keep the first seed whose split passes these checks on the items
   (`casinolimit.split_problems`):
   - every technique that occurs in at least 2 instances has items in dev
     and in test;
   - every technique that occurs in at least 5 instances has 15-45% of its
     items in test;
   - test has 25-35% of all items.

The split was made on 2026-12-12 from the 915 items of that day
(`items.csv` with the SSH links). **Seed 23** was the first seed to pass.
The result:

| Technique | Items dev | Items test | Instances dev | Instances test |
| --- | ---: | ---: | ---: | ---: |
| T1021 | 301 | 119 | 48 | 18 |
| T1046 | 243 | 70 | 33 | 15 |
| T1078 | 79 | 26 | 31 | 11 |
| T1082 | 45 | 18 | 26 | 10 |
| T1125 | 31 | 17 | 3 | 3 |
| T1570 | 29 | 7 | 11 | 3 |
| T1572 | 22 | 7 | 8 | 4 |
| T1011 | 18 | 7 | 4 | 2 |
| T1110 | 11 | 5 | 3 | 2 |
| T1016 | 10 | 4 | 6 | 4 |
| T1105 | 9 | 3 | 3 | 3 |
| T1018 | 1 | 4 | 1 | 3 |
| T1550 | 1 | 0 | 1 | 0 |
| T1219 | 1 | 0 | 1 | 0 |
| T1518 | 1 | 0 | 1 | 0 |
| T1068 | 0 | 1 | 0 | 1 |
| **All items** | **675** | **240** | 63 of 98 | 21 of 42 |

The last row counts the instances that have items, out of all instances on
that side.

## What the model may see

A pipeline gets its input from `casinolimit.item_input(item, conns)`:

| Input | Content |
| --- | --- |
| `network_context` | `benchmark/casinolimit/network_context.md` with the instance subnet filled in: the networks, hosts, addresses, roles, services and sensors |
| `conns` | The Zeek conn records of the instance, from all four sensors, that ended by the decision time (`ts + duration <= decision time`). All Zeek columns, plus `sensor`, `end_ts` and the binary `alert` flag |
| `target_uids` | The `uid` of each alert of the item |
| `decision_time` | The end of the window, in UTC epoch seconds |

The pipeline may also use:
- public knowledge, such as the MITRE ATT&CK website;
- the labelled data of **dev** instances, for example for few-shot examples,
  retrieval or training.

## What the model may not see

- Any conn record that ends after the decision time. This includes the rest
  of the capture and long connections that are still open.
- Technique labels, event UIDs or label IDs of any alert, also of earlier
  windows. An alert says only "suspicious".
- From `labelled_flows`: the `proctitles` and `labels` columns. The input
  does not use these flows at all: they are only the source of the truth.
- Host data: `syslogs` (auditd), the Manatee `cache` and `output` (system
  labels, relations, validations, `steps.csv`), and
  `benchmark/casinolimit/ssh_links.csv`, which is made from them.
- The scenario: the CasinoLimit paper, the challenge description, and
  anything about the attack path, credentials or vulnerabilities.
- Anything about **test** instances, for tuning prompts, settings or models.
  Use test instances only for the final score.

## Scoring

`casinolimit.score(predictions, items)` takes a set of technique IDs per
`item_id`. An item without a prediction counts as an empty prediction. It
returns:
- the exact match rate (the predicted set equals the true set);
- micro precision, recall and F1 over all (item, technique) pairs;
- per-technique precision, recall and F1, and the macro F1 over the
  techniques that occur in the truth.

The macro F1 includes the techniques with a single item (see "Known
limits"). In the macro F1 each of them weighs as much as T1021, so read it
together with the per-technique scores.

## How the truth is made

1. `load_labels` reads the labelled records of `labelled_flows/<instance>.csv`.
   Their times are local time, UTC+2. The CasinoLimit README says UTC+1, but
   the data matches Zeek only with UTC+2. Some label entries hold only an
   `event_uid`, with no technique (11 instances, for example
   `{'event_uid': '850689-start'}` in aerien). They are skipped: a flow with
   only such entries is not an alert.
2. `apply_corrections` applies `benchmark/casinolimit/label_corrections.csv`.
   The evidence for each correction is in `docs/casinolimit_label_issues.md`:
   - issue 1: 2 nmap events in vortex, T1082 → T1046;
   - issues 4–7: `ping 8.8.8.8` events that kept the automatic label, T1018 → T1016;
   - issue 9: the `curl` login in snoopy (T1078) keeps its label only on its
     own connection. The sshuttle tunnel that the relation also covered
     loses the label.

   Issues 2, 3 and 8 change no flow record, so they have no row. A
   correction that matches no record stops the build.
3. `label_conns` moves each label to the Zeek conn of the same sensor and
   endpoints, in either direction. The conn must have started last before the
   record, and the record must start within 1 s of the conn's lifetime. ICMP
   matches on addresses only. A conn gets the union of the labels of its
   records.
4. `label_ssh_conns` adds the labels of `ssh` commands. CasinoLimit links
   almost no `ssh` command to its flows: Manatee made no relation for plain
   SSH logins. `scripts/link_ssh.py` finds them in the host data and writes
   `benchmark/casinolimit/ssh_links.csv`:
   - it takes every labelled audit event of an `ssh` process (cache and
     system labels), with its host and pid;
   - it finds the `connect()` calls of that pid in the raw `audit.log`, from
     10 s before to 60 s after the event. The audit log gives the exact
     destination and time;
   - it drops destinations on the host itself (`127.0.0.53` for DNS, the
     local end of `-L` forwards).

   The build then gives the techniques of the process to the Zeek conn from
   one of the host's own addresses to that destination, starting within 1 s
   of the `connect()`. All techniques of the process are kept, for example
   T1021 and T1572 for `ssh -L`. A link gives labels only if exactly one
   connection (one 5-tuple, possibly seen by several sensors) matches. A
   process without such a `connect()`, or with more than one candidate
   connection, gives no label: its traffic stays unlabelled.

## Known limits

- **Labels describe commands, not flows.** CasinoLimit links each command to
  its flows with a query on source, destination and time. Some techniques are
  only visible in the command line (a login with `curl`, a small download).
- **T1595.** The automatic rule labels nmap with T1046 and also with T1595
  (Active Scanning, marked as doubtful). In the 24 instances checked so far,
  T1595 never reaches the flows. If it does in other instances, the benchmark
  keeps it as it is.
- **Two techniques dominate.** Most alerts are nmap probes, and a window
  during a scan can have thousands of alerts. Of the 915 items, 313 contain
  T1046 and 420 contain T1021 (SSH sessions, often with T1078). Several
  techniques have fewer than 20 items. Report per-technique scores, not only
  micro scores.
- **Copies.** A connection between two monitored hosts appears once per
  sensor that saw it, so `n_alerts` counts copies.
- **Unlabelled attack traffic.** Traffic whose command was not linked to
  flows, such as the sshuttle tunnel of issue 9, is not an alert. The
  benchmark adds labels only where the link from command to connection is
  certain.
- **Teams in both splits.** 15 teams got a fresh instance during the
  event, so some teams played several instances. CasinoLimit does not
  publish which team played which instance, and the network data does not
  show it: in all 84 instances with items, the long SSH sessions come from
  the same two gateway addresses. So one team can be in dev and in test.
- **Techniques in one instance.** T1550, T1219 and T1518 occur only in dev,
  and T1068 only in test, each in one item. No split can put them on both
  sides. They stay in the scoring.
- **Small test sets.** T1011, T1110, T1105 and T1018 have only 2-3 test
  instances and 3-7 test items. Their test scores rest on very few events.
- **Late alerts for long sessions.** An SSH session becomes visible, and an
  alert, only when it ends. In lumieres, one `ssh -L` session lasts 7,549 s.
