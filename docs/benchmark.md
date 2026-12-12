# CasinoLimit benchmark

The task: a network intrusion detection system (NIDS) has flagged some
connections as alerts. For each time window that contains alerts, give the
MITRE ATT&CK techniques that the alerts show.

The benchmark assumes **perfect alerts**. Every connection that carries a
technique label in CasinoLimit's `labelled_flows`, after the corrections, is
an alert, and no other connection is. The benchmark adds no labels of its
own. All other conns are unlabelled context: a pipeline may use them, for
example in retrieval or in agent tools, but they are never alerts. The model
may only use what a NIDS would have logged **up to the decision time**.

## Items

- An item is one window of 60 s of one instance. Windows are aligned on
  multiples of 60 s since the Unix epoch.
- The alerts of an item are the alerted conns that **end** inside the window.
  A window without alerts is not an item.
- **At most 3 items per incident and truth.** A long scan fills dozens of
  consecutive windows with the same truth (39 alert windows in epique, 38
  of them T1046). `cap_items` keeps the first, middle and last window of
  each (instance, truth set) group; the other windows are not items. Their
  alerts stay visible conns for the later items. The cap keeps an LLM run
  short (about 13 minutes for dev with a local 27B model) and reduces the
  weight of scans: 239 items instead of 469 alert windows, 49% pure T1046
  instead of 66%. Added on 2026-12-12 before any LLM result was read.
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

The split was made on 2026-12-12 from the 469 alert windows of that day
(before the cap). **Seed 382** was the first seed to pass. After the cap,
it still passes all checks. The result with the 239 items:

| Technique | Items dev | Items test | Instances dev | Instances test |
| --- | ---: | ---: | ---: | ---: |
| T1046 | 91 | 31 | 36 | 12 |
| T1082 | 39 | 19 | 26 | 10 |
| T1125 | 12 | 6 | 4 | 2 |
| T1016 | 8 | 4 | 6 | 4 |
| T1572 | 7 | 3 | 3 | 2 |
| T1105 | 7 | 2 | 3 | 2 |
| T1018 | 3 | 2 | 3 | 1 |
| T1021 | 3 | 1 | 1 | 1 |
| T1570 | 1 | 2 | 1 | 1 |
| T1068 | 1 | 0 | 1 | 0 |
| T1011 | 1 | 0 | 1 | 0 |
| T1078 | 1 | 0 | 1 | 0 |
| T1518 | 0 | 1 | 0 | 1 |
| T1219 | 0 | 1 | 0 | 1 |
| **All items** | **170** | **69** | 47 of 98 | 19 of 42 |

The last row counts the instances that have items, out of all instances on
that side.

The split was drawn twice on the same day, before any experiment. The first
split (seed 23) was made on 915 items that included labels from SSH links in
the audit logs. When those labels were removed, the split was redrawn with
the same rule.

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
  labels, relations, validations, `steps.csv`). The benchmark does not use
  them.
- The scenario: the CasinoLimit paper, the challenge description, and
  anything about the attack path, credentials or vulnerabilities.
- Anything about **test** instances, for tuning prompts, settings or models.
  Use test instances only for the final score.

## Scoring

The goal is to characterize an incident: which ATT&CK techniques the
alerts of an incident show. In CasinoLimit, one instance is one incident
(one team's attack). The model answers per item (window), and the benchmark
scores at two levels.

`casinolimit.score(predictions, items)` takes a set of technique IDs per
`item_id`. An item without a prediction counts as an empty prediction. It
returns these metrics per **window** (top-level keys) and per **incident**
(key `incident`):
- the exact match rate (the predicted set equals the true set);
- micro precision, recall and F1 over all (item or incident, technique)
  pairs;
- per-technique precision, recall and F1, and the macro F1 over the
  techniques that occur in the truth.

For the incident level, the predicted set of an instance is the union of the
predictions of its items, and the true set is the union of their truths.
A technique predicted in one window and missed in another is therefore right
at the incident level. A wrong technique in any window is a false positive
of the incident.

The macro F1 includes the techniques with a single item (see "Known
limits"). In the macro F1 each of them weighs as much as T1021, so read it
together with the per-technique scores.

## Baselines

`scripts/baselines.py` writes the predictions of two trivial baselines,
learned on dev (2026-12-12, 239 items, split seed 382):
- `majority`: every item gets the most common dev truth, `{T1046}`.
- `port`: each target alert votes with its protocol and destination port;
  a (proto, port) pair predicts the techniques of at least half of its dev
  alerts.

Test scores (69 windows, 19 incidents):

| Baseline | Window micro F1 | Window exact | Window macro F1 | Incident micro F1 | Incident macro F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| majority | 0.440 | 0.420 | 0.056 | 0.429 | 0.070 |
| port | 0.493 | 0.478 | 0.149 | 0.533 | 0.161 |

A method must beat these numbers to show that it understands the traffic.
Before the cap, predicting T1046 everywhere gave a window micro F1 of 0.67
(0.44 after it). The
dev scores of `port` are in-sample (it learns from all dev instances), so
compare methods on dev only with out-of-fold versions.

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

The truth uses no other source. Labels from the host data were tried and
dropped, so that the alerts are exactly CasinoLimit's labelled flows:
- Manatee relations select by destination, port and time, so applying them
  to Zeek also labels concurrent scan probes.
- Linking labelled `ssh` processes to their `connect()` calls in the audit
  log found many SSH sessions that CasinoLimit did not label. It was removed
  on 2026-12-12 (the code is in git commit `bfaf907`).

## Known limits

- **Labels describe commands, not flows.** CasinoLimit links each command to
  its flows with a query on source, destination and time. Some techniques are
  only visible in the command line (a login with `curl`, a small download).
- **T1595.** The automatic rule labels nmap with T1046 and also with T1595
  (Active Scanning, marked as doubtful). T1595 reaches the flows in no
  instance, so no item has it.
- **One technique dominates.** Most alerts are nmap probes, and a window
  during a scan can have thousands of alerts. Of the 239 items, 122 contain
  T1046. The next are T1082 (58 items) and T1125 (18). The other 11
  techniques have 12 items or fewer. Report per-technique scores, not only
  micro scores.
- **Copies.** A connection between two monitored hosts appears once per
  sensor that saw it, so `n_alerts` counts copies.
- **Unlabelled attack traffic.** CasinoLimit did not link every attack
  command to its flows. Most plain SSH logins between the hosts, for
  example, have no flow label, because Manatee made no relation for them.
  Such traffic is in the conns the model sees, with `alert = 0`, and no item
  asks about it. The sshuttle tunnel of issue 9 is another example.
- **Teams in both splits.** 15 teams got a fresh instance during the
  event, so some teams played several instances. CasinoLimit does not
  publish which team played which instance, and the network data does not
  show it: in every instance checked, the long SSH sessions come from the
  same two gateway addresses. So one team can be in dev and in test.
- **Techniques in one instance.** T1068, T1011 and T1078 occur only in dev,
  and T1518 and T1219 only in test, each in one item. No split can put them
  on both sides. They stay in the scoring.
- **Small test sets.** T1021, T1570, T1018, T1105 and T1572 have only 1-2
  test instances and 1-3 test items. Their test scores rest on very few
  events.
- **Long sessions labelled as scans (not corrected).** In 6 instances
  (brillant, epique, intrepide, invention, vaillant, vortex), SSH sessions
  between the hosts that last up to 8.5 h carry T1046 in `labelled_flows`.
  In grandiose, a 5.8 h HTTP session to meetingcam carries T1018. They are
  probably caught by the time and destination query of a concurrent nmap
  or ping command, like issue 9. 5 items contain such alerts, and 4 items
  have no other alerts. They have not been checked against the host logs
  yet, so they are not in `label_corrections.csv`.
- **Late alerts for long connections.** A conn becomes visible, and an
  alert, only when it ends. Some alerts are sessions of several hours, such
  as those above.
