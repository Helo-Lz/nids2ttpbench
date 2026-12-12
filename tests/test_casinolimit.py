import unittest

import pandas as pd

from nids2ttpbench import casinolimit as cl

T0 = 1716000000.0  # 2024-05-18 02:40:00 UTC, 04:40:00 local time in labelled_flows


def zeek(*rows):
    """Zeek conns: (sensor, uid, ts, duration, proto, orig_h, orig_p, resp_h, resp_p)."""
    frame = pd.DataFrame(rows, columns=["sensor", "uid", "ts", "duration", "proto", "id_orig_h",
                                        "id_orig_p", "id_resp_h", "id_resp_p"])
    frame["end_ts"] = frame["ts"] + frame["duration"]
    return frame


def labels(*rows):
    """Label rows: (sensor, start, src_ip, src_port, dst_ip, dst_port, proto, event_uid, technique)."""
    frame = pd.DataFrame(rows, columns=["sensor", "start", "src_ip", "src_port", "dst_ip",
                                        "dst_port", "proto", "event_uid", "technique"])
    frame["duration"] = 0.0
    frame["label_id"] = "L"
    return frame[cl.LABEL_COLUMNS]


class TestParseLabelledLine(unittest.TestCase):
    def test_labels_are_found_after_a_proctitle_with_commas_and_brackets(self):
        # The file is not valid CSV; a command line can contain ", [" itself.
        line = ("start, 2024-05-18 04:50:21.422, 00:00:00.002, 10.0.0.1, 10.0.0.2, 1, 80, 9.0, 1, TCP, "
                "['curl -d {\"a\": [1, 2]}'], [{'event_uid': 'e1', 'label_id': 'L', "
                "'label_technique': 'T1078: Valid Accounts'}]\n")
        parsed = cl.parse_labelled_line(line)
        self.assertEqual(parsed[0], "start")
        self.assertEqual(parsed[9], "TCP")
        self.assertEqual(parsed[10][0]["event_uid"], "e1")

    def test_entry_without_technique_is_kept_in_the_parsed_list(self):
        # load_labels skips such entries; the parser must not fail on them.
        line = ("start, 2024-05-18 00:12:53.575, 00:00:00.038, 10.0.0.1, 10.0.0.2, 1, 5000, 9.0, 1, TCP, "
                "['curl x'], [{'event_uid': 'e1', 'label_id': 'L', 'label_technique': 'T1046: N'}, "
                "{'event_uid': 'e2'}]\n")
        self.assertEqual(len(cl.parse_labelled_line(line)[10]), 2)

    def test_unlabelled_line_is_skipped(self):
        self.assertIsNone(cl.parse_labelled_line("start, x, x, x, x, 1, 2, 3, 4, TCP, [], []\n"))


class TestLabelConns(unittest.TestCase):
    def test_both_directions_and_exporter_cuts_match_one_conn(self):
        # A 700 s connection: the labelled exporter cuts it into 300 s records,
        # in both directions, with a few ms of offset from Zeek.
        conns = zeek(("start", "C1", T0, 700.0, "tcp", "10.0.0.1", 4000, "10.0.0.2", 22))
        rows = labels(("start", T0 + 0.003, "10.0.0.1", 4000, "10.0.0.2", 22, "tcp", "e1", "T1572"),
                      ("start", T0 + 0.004, "10.0.0.2", 22, "10.0.0.1", 4000, "tcp", "e1", "T1572"),
                      ("start", T0 + 600.0, "10.0.0.1", 4000, "10.0.0.2", 22, "tcp", "e2", "T1021"))
        alerts, unmatched = cl.label_conns(conns, rows)
        self.assertTrue(unmatched.empty)
        self.assertEqual(alerts["uid"].tolist(), ["C1"])
        self.assertEqual(alerts.loc[0, "techniques"], "T1021;T1572")

    def test_reused_port_matches_only_the_conn_of_its_time(self):
        # The same 5-tuple is used again 100 s later: each record goes to its own conn,
        # and a record outside both lifetimes matches nothing.
        conns = zeek(("start", "C1", T0, 1.0, "tcp", "10.0.0.1", 4000, "10.0.0.2", 80),
                     ("start", "C2", T0 + 100, 1.0, "tcp", "10.0.0.1", 4000, "10.0.0.2", 80))
        rows = labels(("start", T0 + 100.2, "10.0.0.1", 4000, "10.0.0.2", 80, "tcp", "e1", "T1046"),
                      ("start", T0 + 50.0, "10.0.0.1", 4000, "10.0.0.2", 80, "tcp", "e1", "T1046"))
        alerts, unmatched = cl.label_conns(conns, rows)
        self.assertEqual(alerts["uid"].tolist(), ["C2"])
        self.assertEqual(len(unmatched), 1)

    def test_other_sensor_does_not_match(self):
        conns = zeek(("bastion", "C1", T0, 1.0, "tcp", "10.0.0.1", 4000, "10.0.0.2", 80))
        rows = labels(("start", T0, "10.0.0.1", 4000, "10.0.0.2", 80, "tcp", "e1", "T1046"))
        alerts, unmatched = cl.label_conns(conns, rows)
        self.assertTrue(alerts.empty)
        self.assertEqual(len(unmatched), 1)

    def test_icmp_matches_without_ports(self):
        # Zeek puts the ICMP type and code in the port fields, the labelled flows do not.
        conns = zeek(("start", "C1", T0, 2.0, "icmp", "10.0.0.1", 8, "8.8.8.8", 0))
        rows = labels(("start", T0 + 1, "8.8.8.8", 0, "10.0.0.1", 0, "icmp", "e1", "T1016"))
        alerts, _ = cl.label_conns(conns, rows)
        self.assertEqual(alerts["uid"].tolist(), ["C1"])


class TestCorrections(unittest.TestCase):
    def corrections(self, **row):
        base = {"instance": "x", "event_uid": "e1", "old_technique": "T1018",
                "new_technique": "T1016", "keep_before": "", "issue": "1"}
        return pd.DataFrame([base | row])

    def test_changes_only_the_selected_event_and_technique(self):
        rows = labels(("start", T0, "a", 1, "b", 2, "icmp", "e1", "T1018"),
                      ("start", T0, "a", 1, "b", 2, "icmp", "e2", "T1018"))
        fixed, _ = cl.apply_corrections(rows, self.corrections(), "x")
        self.assertEqual(fixed["technique"].tolist(), ["T1016", "T1018"])

    def test_keep_before_removes_later_records(self):
        # keep_before is local time (UTC+2): 04:41:00 local is T0 + 60 s.
        rows = labels(("start", T0 + 10, "a", 1, "b", 2, "tcp", "e1", "T1078"),
                      ("start", T0 + 70, "a", 3, "b", 2, "tcp", "e1", "T1078"))
        fixed, _ = cl.apply_corrections(
            rows, self.corrections(old_technique="T1078", new_technique="T1078",
                                   keep_before="2024-05-18 04:41:00"), "x")
        self.assertEqual(fixed["start"].tolist(), [T0 + 10])

    def test_correction_without_a_match_fails(self):
        # Guards against a correction that silently stops applying.
        rows = labels(("start", T0, "a", 1, "b", 2, "icmp", "e1", "T1016"))
        with self.assertRaises(ValueError):
            cl.apply_corrections(rows, self.corrections(), "x")

    def test_committed_corrections_parse(self):
        corrections = cl.load_corrections()
        self.assertEqual(list(corrections.columns),
                         ["instance", "event_uid", "old_technique", "new_technique", "keep_before", "issue"])


class TestItemsAndVisibility(unittest.TestCase):
    def test_window_truth_is_the_union_and_empty_windows_are_skipped(self):
        alerts = pd.DataFrame({"end_ts": [T0 + 1, T0 + 59, T0 + 300],
                               "techniques": ["T1046;T1595", "T1016.001", "T1082"]})
        items = cl.make_items("x", alerts, 60)
        self.assertEqual(items["techniques"].tolist(), ["T1016;T1046;T1595", "T1082"])
        self.assertEqual(items["n_alerts"].tolist(), [2, 1])

    def test_split_rule_flags_one_sided_and_unbalanced_techniques(self):
        # T1 is in 2 instances, both in test: one-sided. T2 is in 5 instances
        # with 1 of 5 items in test (20%): balanced. The total (3 of 8 items
        # in test) is above 35%.
        items = pd.DataFrame({
            "item_id": [f"i{k}" for k in range(8)],
            "instance": ["a", "b", "b", "c", "d", "e", "f", "f"],
            "techniques": ["T1;T2", "T1", "T9", "T2", "T2", "T2", "T2", "T9"],
        })
        split = pd.DataFrame({"instance": list("abcdef"),
                              "split": ["test", "test", "dev", "dev", "dev", "dev"]})
        self.assertEqual(cl.split_problems(split, items), ["T1: all items in one split",
                                                           "all items: 38% in test"])

    def test_split_rule_fails_on_instance_without_split(self):
        items = pd.DataFrame({"item_id": ["i0"], "instance": ["z"], "techniques": ["T1"]})
        with self.assertRaises(ValueError):
            cl.split_problems(pd.DataFrame({"instance": ["a"], "split": ["dev"]}), items)

    def test_open_conn_and_its_alert_flag_are_not_visible(self):
        # C2 started before the decision time but ends after it: Zeek has not written it yet.
        conns = zeek(("start", "C1", T0, 5.0, "tcp", "a", 1, "b", 2),
                     ("start", "C2", T0 + 10, 100.0, "tcp", "a", 3, "b", 2))
        conns["alert"] = [False, True]
        visible = cl.visible_conns(conns, T0 + 60)
        self.assertEqual(visible["uid"].tolist(), ["C1"])
        self.assertFalse(visible["alert"].any())


class TestParseSshConnects(unittest.TestCase):
    def test_syscall_and_sockaddr_pair_in_any_order_and_other_processes_are_skipped(self):
        # auditd writes the lines of one event in no fixed order; repeated lines are common.
        lines = [
            b'type=SOCKADDR msg=audit(100.5:7): saddr=02 SADDR={ saddr_fam=inet laddr=10.35.1.20 lport=22 }\n',
            b'type=SYSCALL msg=audit(100.5:7): arch=c000003e syscall=42 success=yes pid=55 comm="ssh"\n',
            b'type=SYSCALL msg=audit(100.5:7): arch=c000003e syscall=42 success=yes pid=55 comm="ssh"\n',
            b'type=SYSCALL msg=audit(101.0:8): arch=c000003e syscall=42 success=yes pid=66 comm="ssh"\n',
            b'type=SOCKADDR msg=audit(101.0:8): saddr=02 SADDR={ saddr_fam=inet laddr=10.35.1.11 lport=22 }\n',
            b'type=SYSCALL msg=audit(102.0:9): arch=c000003e syscall=42 success=yes pid=55 comm="curl"\n',
            b'type=SOCKADDR msg=audit(102.0:9): saddr=02 SADDR={ saddr_fam=inet laddr=1.2.3.4 lport=80 }\n',
        ]
        self.assertEqual(cl.parse_ssh_connects(lines, {"55"}), [("55", 100.5, "10.35.1.20", 22)])


class TestSshLinks(unittest.TestCase):
    def events(self):
        return pd.DataFrame({"instance": "x", "host": "start", "pid": ["1", "1", "2"],
                             "event_ts": [T0, T0, T0], "event_uid": ["e1", "e1", "e2"],
                             "technique": ["T1021", "T1078", "T1021"]})

    def test_loopback_and_late_connects_give_no_link(self):
        # pid 1: DNS lookup over loopback, then the SSH server; a connect 2 h later is pid reuse.
        connects = pd.DataFrame({"instance": "x", "host": "start", "pid": ["1", "1", "1", "2"],
                                 "connect_ts": [T0 + 0.01, T0 + 0.02, T0 + 7200, T0 + 1],
                                 "dst_ip": ["127.0.0.53", "10.35.7.20", "10.35.7.11", "127.0.0.1"],
                                 "dst_port": [53, 22, 22, 8080]})
        links, status = cl.select_ssh_links(self.events(), connects)
        self.assertEqual(sorted(links["technique"]), ["T1021", "T1078"])
        self.assertEqual(set(links["dst_ip"]), {"10.35.7.20"})
        self.assertEqual(status.to_dict(), {("x", "start", "1"): "linked",
                                            ("x", "start", "2"): "loopback only"})

    def link(self, **kw):
        base = {"instance": "x", "host": "start", "pid": "1", "connect_ts": T0, "dst_ip": "10.35.7.20",
                "dst_port": 22, "technique": "T1021", "event_uids": "e1"}
        return pd.DataFrame([base | kw])

    def test_copies_on_two_sensors_are_one_certain_link(self):
        conns = zeek(("start", "C1", T0 + 0.005, 40.0, "tcp", "10.35.7.10", 5000, "10.35.7.20", 22),
                     ("bastion", "C2", T0 + 0.006, 40.0, "tcp", "10.35.7.10", 5000, "10.35.7.20", 22))
        alerts, status = cl.label_ssh_conns(conns, self.link())
        self.assertEqual(sorted(alerts["uid"]), ["C1", "C2"])
        self.assertEqual(status.tolist(), ["linked"])

    def test_two_connections_in_the_window_give_no_label(self):
        # Another SSH connection from the same host at the same time: we cannot tell which one.
        conns = zeek(("start", "C1", T0 + 0.005, 40.0, "tcp", "10.35.7.10", 5000, "10.35.7.20", 22),
                     ("start", "C2", T0 + 0.300, 40.0, "tcp", "10.35.7.10", 5001, "10.35.7.20", 22))
        alerts, status = cl.label_ssh_conns(conns, self.link())
        self.assertTrue(alerts.empty)
        self.assertEqual(status.tolist(), ["ambiguous"])

    def test_merge_keeps_the_union_of_techniques(self):
        a = pd.DataFrame({"sensor": ["start"], "uid": ["C1"], "ts": [T0], "end_ts": [T0 + 1],
                          "techniques": ["T1046"], "event_uids": ["e9"]})
        b = a.assign(techniques="T1021;T1078", event_uids="e1")
        merged = cl.merge_alerts(a, b)
        self.assertEqual(merged.loc[0, "techniques"], "T1021;T1046;T1078")


class TestSubnetId(unittest.TestCase):
    def test_found_without_the_start_sensor(self):
        # harmonie has no start.csv; scanned addresses of another subnet must not win.
        conns = zeek(("bastion", "C1", T0, 1.0, "tcp", "10.135.7.10", 1, "10.135.7.20", 25),
                     ("bastion", "C2", T0, 1.0, "tcp", "10.35.7.20", 1, "10.25.9.10", 80))
        self.assertEqual(cl.subnet_id(conns), 7)


class TestScore(unittest.TestCase):
    def test_sub_techniques_count_as_parent_and_missing_items_are_empty(self):
        items = pd.DataFrame({"item_id": ["a", "b"], "techniques": ["T1016", "T1046;T1595"]})
        result = cl.score({"a": {"T1016.001"}}, items)
        self.assertEqual(result["exact_match"], 0.5)
        self.assertEqual(result["per_technique"]["T1016"]["f1"], 1.0)
        self.assertEqual(result["per_technique"]["T1046"]["recall"], 0.0)
        self.assertAlmostEqual(result["macro_f1"], 1 / 3)


if __name__ == "__main__":
    unittest.main()
