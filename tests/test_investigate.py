"""Tests for the scoping hunts (R2) and the one-call playbook (investigate.py).

Two kinds, like the rule tests: the real sample (the expected answer written in the test) and small
fake logs, one per edge case the sample cannot show.
"""
import json
import os
import shutil
import tempfile
import time
import unittest

from helpers import GUID, REAL_DATA, ROOT, WORD, SparkTestCase, ev1, ev3, ev10, ev22, line, sp
import investigate as inv
import usecases as uc

LKP_DIR = os.path.join(ROOT, "lookups")
HUNT_DIR = os.path.join(ROOT, "hunts")
HOST = "win-host-ctus-attack-range-212"
WORD_GUID = "{72106695-B5C3-63D3-3D04-00000000BD02}"
WINDOW = {"computer": HOST, "start": "2023-01-27 11:20:14.523", "end": "2023-01-27 12:00:14.523"}
SPLUNKD = "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunkd.exe"


def on_host(text, computer):
    """The same fake line, logged on another host."""
    d = json.loads(text)
    d["Computer"] = computer
    return json.dumps(d)


def proc(rec, guid, image, logon="0x24446e", t="2023-01-27 11:29:57.000"):
    """An Event 1 for any program, in a chosen logon session."""
    return line(1, {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": image,
                    "CommandLine": f'"{image}"', "ParentImage": "C:\\Windows\\explorer.exe",
                    "CurrentDirectory": "C:\\Temp\\", "IntegrityLevel": "High", "LogonId": logon,
                    "ProcessId": "77", "ParentProcessId": "1"}, user="LAB\\Administrator")


def file_event(rec, code, path, guid=GUID, t="2023-01-27 11:30:16.000", sha="AB12"):
    raw = {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": WORD, "TargetFilename": path}
    if code != 11:
        raw["Hashes"] = f"MD5=00,SHA256={sha},IMPHASH=00"
    return line(code, raw)


class SampleTests(SparkTestCase):
    """Every scoping step on the real sample, then the whole playbook in one call."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not os.path.exists(REAL_DATA):
            raise unittest.SkipTest("sample data file not present")
        uc.register_building_blocks(cls.spark, sp.parse_sysmon(sp.load_bronze(cls.spark, REAL_DATA)), LKP_DIR)
        cls.alerts = uc.run_detections(cls.spark)[0]

    def test_ip_pivot_finds_word_only_and_says_it_looked_the_domain_up(self):
        rows = uc.run_hunt(self.spark, "hunt_ioc_ip_pivot", {"domain": "www.mediafire.com"}).collect()
        self.assertEqual([(r.computer, r.image_name, r.dest_ip, r.dest_port, r.connections,
                           r.seconds_after_first_lookup, r.looked_up_domain, r.other_domains_on_ip) for r in rows],
                         [(HOST, "winword.exe", "104.16.54.48", 443, 3, 0.005, True, [])])

    def test_process_files_puts_the_web_cache_first_and_folds_random_temp_folders(self):
        rows = uc.run_hunt(self.spark, "hunt_process_files", {"computer": HOST, "process_guid": WORD_GUID}).collect()
        self.assertEqual(len(rows), 7)
        first = rows[0]
        self.assertTrue(first.folder.endswith("\\INetCache\\Content.MSO\\"))
        self.assertEqual((first.action, first.files, first.distinct_sha256), ("deleted", 3, 2))
        self.assertIn("1ED02ABF.wmf sha256=591890CBBED60EF32252835A3F13362E9204F1088E5EFA9E164A3526B612C4D7",
                      first.examples)
        folded = [r for r in rows if r.folder.endswith("\\Temp\\2\\*.tmp\\")]
        self.assertEqual([r.files for r in folded], [53])            # 53 TCD*.tmp folders -> one row

    def test_logon_session_links_7zip_to_word(self):
        rows = uc.run_hunt(self.spark, "hunt_logon_session", {**WINDOW, "logon_id": "0x24446e"}).collect()
        self.assertEqual(len(rows), 12)
        last = rows[-3:]                                              # the attack, in order
        self.assertEqual([r.image_name for r in last], ["7zg.exe", "7zg.exe", "winword.exe"])
        self.assertIn('-o"C:\\Temp\\asyncrat\\loader\\"', last[1].command_line)
        self.assertEqual(last[2].current_directory, "C:\\Temp\\asyncrat\\loader\\")

    def test_time_window_tags_agents_and_lists_them_last(self):
        rows = uc.run_hunt(self.spark, "hunt_time_window", WINDOW).collect()
        self.assertEqual(len(rows), 44)
        by_name = {r.actor_name: r for r in rows}
        self.assertEqual((by_name["winword.exe"].events, by_name["winword.exe"].is_agent), (219, False))
        self.assertTrue(by_name["aurora-agent.exe"].is_agent)       # Event 10 actor, from source_image
        agents = [r.is_agent for r in rows]
        self.assertEqual(agents, sorted(agents))                    # every non-agent before every agent

    def test_log_coverage_shows_the_gaps(self):
        rows = {r.event_code: r.events for r in uc.run_hunt(self.spark, "hunt_log_coverage", WINDOW).collect()}
        self.assertEqual(len(rows), 14)
        self.assertEqual((rows[7], rows[15], rows[22], rows[8]), (4, 0, 16, 0))

    def test_one_call_runs_every_step_from_the_alert_row(self):
        case = inv.investigate(self.spark, self.alerts, show=False)
        self.assertEqual(len(case), 1)                                # one alert
        steps = case[0]
        self.assertEqual([(s["step"], s["status"], s["rows"]) for s in steps],
                         [("1 process", "ran", 7), ("2 files", "ran", 7), ("3 spread", "ran", 1),
                          ("4 session", "ran", 12), ("5 host", "ran", 44), ("6 coverage", "ran", 14)])
        self.assertEqual(steps[4]["params"], WINDOW)                  # 10 min before, 30 after, UTC
        self.assertEqual(steps[3]["params"]["logon_id"], "0x24446e")

    def test_window_does_not_move_with_the_laptops_time_zone(self):
        # Python turns Spark timestamps into the machine's local time; the window must stay UTC
        alert = self.alerts.first()
        old = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "Asia/Kolkata"
            time.tzset()
            p = inv.plan(self.spark, alert)
        finally:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()
        self.assertEqual((p["alert_time"], p["steps"][4][3]), ("2023-01-27 11:30:14.523", WINDOW))


class EdgeCaseTests(SparkTestCase):
    """The scoping hunts on small fake logs."""

    def load(self, lines):
        uc.register_building_blocks(self.spark, self.silver(lines), LKP_DIR)

    def pivot(self, lines, hours=24):
        self.load(lines)
        return uc.run_hunt(self.spark, "hunt_ioc_ip_pivot",
                           {"domain": "Evil.Example", "hours_around_lookup": hours}).orderBy("first_seen").collect()

    def test_ip_pivot_edge_cases(self):
        lookup = ev22(2, "evil.example", "::ffff:1.2.3.4;", t="2023-01-27 11:30:14.000")
        other = on_host(proc(10, "{OTHER}", "C:\\Users\\Public\\x.exe"), "host2")
        other_conn = on_host(ev3(11, "1.2.3.4", guid="{OTHER}", t="2023-01-27 11:30:20.000"), "host2")
        cases = {
            # name: (lines, hours, expected [(computer, looked_up_domain, seconds_after_first_lookup)])
            "the process that looked it up":
                ([ev1(1), lookup, ev3(3, "1.2.3.4")], 24, [("host1", True, 1.0)]),
            "another host, no lookup of its own (DNS cache / straight to the IP)":
                ([ev1(1), lookup, other, other_conn], 24, [("host2", False, 6.0)]),
            "connected BEFORE the lookup: negative seconds":
                ([ev1(1), lookup, ev3(3, "1.2.3.4", t="2023-01-27 11:30:04.000")], 24, [("host1", True, -10.0)]),
            "30 hours later is outside a 24-hour link":
                ([ev1(1), lookup, ev3(3, "1.2.3.4", t="2023-01-28 17:30:14.000")], 24, []),
            "... and inside a 48-hour link":
                ([ev1(1), lookup, ev3(3, "1.2.3.4", t="2023-01-28 17:30:14.000")], 48, [("host1", True, 108000.0)]),
            "the same GUID on another host is another process: it did not look the domain up":
                ([ev1(1), lookup, on_host(ev3(11, "1.2.3.4", t="2023-01-27 11:30:20.000"), "host2")], 24,
                 [("host2", False, 6.0)]),
            "an IP the domain never resolved to":
                ([ev1(1), lookup, ev3(3, "5.6.7.8")], 24, []),
        }
        for name, (lines, hours, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual([(r.computer, r.looked_up_domain, r.seconds_after_first_lookup)
                                  for r in self.pivot(lines, hours)], expected)

    def test_ip_pivot_names_other_domains_on_a_shared_ip(self):
        rows = self.pivot([ev1(1), ev22(2, "evil.example"), ev22(3, "harmless.example"), ev3(4, "1.2.3.4")])
        self.assertEqual(rows[0].other_domains_on_ip, ["harmless.example"])

    def test_agent_tag_uses_the_full_path_and_event_10_names_the_actor(self):
        self.load([ev10(1, SPLUNKD, "C:\\Windows\\System32\\lsass.exe"),
                   ev10(2, "C:\\Temp\\splunkd.exe", "C:\\Windows\\System32\\lsass.exe")])   # a look-alike
        rows = self.spark.sql("SELECT actor_name, actor_guid, is_agent FROM event_actor ORDER BY event_record_id").collect()
        self.assertEqual([(r.actor_name, r.actor_guid, r.is_agent) for r in rows],
                         [("splunkd.exe", "{SRC}", True), ("splunkd.exe", "{SRC}", False)])

    def test_logon_session_edge_cases(self):
        early = proc(1, "{EARLY}", "C:\\Windows\\x.exe", t="2023-01-27 11:00:00.000")   # started before the window
        acts = ev3(2, "9.9.9.9", guid="{EARLY}", t="2023-01-27 11:30:00.000")          # ... acts inside it
        stranger = proc(3, "{STRANGER}", "C:\\Windows\\y.exe", logon="0x999")            # another session
        reused = on_host(proc(4, "{EARLY}", "C:\\Windows\\z.exe"), "host2")              # same GUID, other host
        self.load([early, acts, stranger, reused])
        rows = uc.run_hunt(self.spark, "hunt_logon_session",
                           {"computer": "host1", "logon_id": "0x24446e",
                            "start": "2023-01-27 11:20:00.000", "end": "2023-01-27 12:00:00.000"}).collect()
        self.assertEqual([(r.image_name, r.events_in_window) for r in rows], [("x.exe", 1)])

    def test_process_files_keeps_the_hash_of_deletes(self):
        self.load([ev1(1), file_event(2, 23, "C:\\Users\\A\\Cache\\a.wmf", sha="AAA"),
                   file_event(3, 26, "C:\\Users\\A\\Cache\\b.wmf", sha="BBB"),
                   file_event(4, 11, "C:\\Users\\A\\Recent\\x.lnk")])
        rows = uc.run_hunt(self.spark, "hunt_process_files", {"computer": "host1", "process_guid": GUID}).collect()
        self.assertEqual([(r.action, r.folder, r.files, r.examples) for r in rows],
                         [("deleted", "C:\\Users\\A\\Cache\\", 2, ["a.wmf sha256=AAA", "b.wmf sha256=BBB"]),
                          ("created", "C:\\Users\\A\\Recent\\", 1, ["x.lnk"])])


class PlaybookTests(SparkTestCase):
    """investigate(): skip what cannot run, keep going after a failure, never hide a step."""

    def alert(self, lines):
        uc.register_building_blocks(self.spark, self.silver(lines), LKP_DIR)
        return uc.run_detections(self.spark)[0].first()

    def test_missing_process_start_skips_the_session_step_with_the_reason(self):
        steps = inv.investigate(self.spark, self.alert([ev22(2, "evil.example")]), show=False)
        by = {s["step"]: s for s in steps}
        self.assertEqual((by["4 session"]["status"], by["4 session"]["reason"]),
                         ("skipped", "the process start (Event 1) with its logon id was not logged"))
        self.assertEqual([s["status"] for s in steps].count("ran"), 5)

    def test_a_failing_step_is_reported_and_the_next_steps_still_run(self):
        with tempfile.TemporaryDirectory() as d:
            for name in os.listdir(HUNT_DIR):
                shutil.copy(os.path.join(HUNT_DIR, name), d)
            path = os.path.join(d, "hunt_ioc_ip_pivot.toml")
            with open(path) as f:
                text = f.read()
            with open(path, "w") as f:
                f.write(text.replace("FROM net_out n", "FROM no_such_view n"))
            steps = inv.investigate(self.spark, self.alert([ev1(1), ev22(2, "evil.example"), ev3(3, "1.2.3.4")]),
                                    show=False, hunts_dir=d)
        self.assertEqual([s["status"] for s in steps], ["ran", "ran", "failed", "ran", "ran", "ran"])
        self.assertIn("no_such_view", steps[2]["reason"])

    def test_non_domain_evidence_skips_the_ip_pivot(self):
        with tempfile.TemporaryDirectory() as d:
            for name in os.listdir(os.path.join(ROOT, "detections")):
                with open(os.path.join(ROOT, "detections", name)) as f:
                    text = f.read()
                with open(os.path.join(d, name), "w") as f:
                    f.write(text.replace('evidence_type = "domain"', 'evidence_type = "text"'))
            alert = self.alert([ev1(1), ev22(2, "evil.example")])
            steps = inv.investigate(self.spark, alert, show=False, detections_dir=d)
        self.assertEqual((steps[2]["status"], steps[2]["reason"]), ("skipped", "evidence is 'text', not a domain"))


if __name__ == "__main__":
    unittest.main()
