"""Tests for usecases.py and the use-case files (detection rules and analytics queries).
Run from the repo folder:

    python -m unittest discover -s tests -v

Each rule is tested the way detection teams test rules: small example logs that MUST alert
(true positives) and logs that must NOT alert (true negatives), with the expected answer written
in the test. There is one copy of the detection logic: the rule file.
"""
import json
import os
import tempfile
import unittest

from helpers import GUID, REAL_DATA, ROOT, WORD, SparkTestCase, ev1, ev3, ev22, line, sp
import usecases as uc

tomllib = uc.tomllib          # the same TOML reader the library uses (tomli on Python 3.10)

DET_DIR = os.path.join(ROOT, "detections")
HUNT_DIR = os.path.join(ROOT, "hunts")
LKP_DIR = os.path.join(ROOT, "lookups")
DET_001 = "det_001_office_dns_non_ms"
DET_002 = "det_002_run_key_write"
DET_003 = "det_003_network_from_user_writable_dir"
DET_004 = "det_004_office_spawns_child"

GOOD_HUNT = """id = "{id}"
title = "t"
version = 1
description = "d"
{extra}
[query]
sql = '''
{sql}
'''
"""


def copy_rules(to_dir, change=None):
    """Copy the real rule files into a temp folder; change = {file: (old text, new text)}."""
    for name in os.listdir(DET_DIR):
        with open(os.path.join(DET_DIR, name)) as f:
            text = f.read()
        if change and name in change:
            old, new = change[name]
            assert old in text, (name, old)
            text = text.replace(old, new)
        with open(os.path.join(to_dir, name), "w") as f:
            f.write(text)


class UseCaseFileTests(unittest.TestCase):
    """Checks on the files themselves. No Spark needed."""

    def write(self, folder, name, text):
        with open(os.path.join(folder, name), "w") as f:
            f.write(text)

    def test_every_detection_and_hunt_file_loads(self):
        self.assertGreater(len(uc.load_folder(DET_DIR, "detection")), 0)
        self.assertGreater(len(uc.load_folder(HUNT_DIR, "hunt")), 0)

    def test_missing_field_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "hunt_x.toml", 'id = "hunt_x"\ntitle = "t"\n')
            with self.assertRaisesRegex(uc.UseCaseError, "missing"):
                uc.load_folder(d, "hunt")

    def test_id_must_match_file_name(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "hunt_x.toml", GOOD_HUNT.format(id="hunt_y", extra="", sql="SELECT 1"))
            with self.assertRaisesRegex(uc.UseCaseError, "must equal the file name"):
                uc.load_folder(d, "hunt")

    def test_id_prefix_must_match_the_kind(self):
        # the prefix says which folder an id lives in: a hunt named det_... would be looked for in detections/
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "det_x.toml", GOOD_HUNT.format(id="det_x", extra="", sql="SELECT 1"))
            with self.assertRaisesRegex(uc.UseCaseError, "must start with 'hunt_'"):
                uc.load_folder(d, "hunt")

    def test_rule_without_a_full_ads_write_up_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d, {DET_002 + ".toml": ('priority = "Low alone.', 'priority_x = "Low alone.')})
            with self.assertRaisesRegex(uc.UseCaseError, r"\[ads\] needs text for \['priority'\]"):
                uc.load_folder(d, "detection")

    def test_bad_attack_id_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d, {DET_002 + ".toml": ('attack = ["T1547.001"]', 'attack = ["T1547-001"]')})
            with self.assertRaisesRegex(uc.UseCaseError, "ATT&CK"):
                uc.load_folder(d, "detection")

    def test_bad_severity_if_confirmed_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d, {DET_001 + ".toml": ('severity_if_confirmed = "high"', 'severity_if_confirmed = "urgent"')})
            with self.assertRaisesRegex(uc.UseCaseError, "severity_if_confirmed"):
                uc.load_folder(d, "detection")

    def test_bad_evidence_type_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d, {DET_001 + ".toml": ('evidence_type = "domain"', 'evidence_type = "url"')})
            with self.assertRaisesRegex(uc.UseCaseError, "evidence_type"):
                uc.load_folder(d, "detection")

    def test_bad_confidence_table_is_refused(self):
        bad = {"base over 100": ("base = 30 ", "base = 130 "),
               "base not a number": ("base = 30 ", "base = true "),
               "zero points": ("points = 25", "points = 0"),
               "no reason": ('reason = "proof:', 'note = "proof:'),
               "empty test": ('when = "confirmed"', 'when = " "')}
        for name, change in bad.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as d:
                copy_rules(d, {DET_001 + ".toml": change})
                with self.assertRaisesRegex(uc.UseCaseError, "confidence"):
                    uc.load_folder(d, "detection")

    def test_parameter_used_but_not_declared_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "hunt_x.toml", GOOD_HUNT.format(id="hunt_x", extra="", sql="SELECT :domain"))
            with self.assertRaisesRegex(uc.UseCaseError, "domain"):
                uc.load_folder(d, "hunt")

    def test_colons_inside_text_are_not_parameters(self):
        # '::ffff:' and 'C:\\' inside quotes must not be read as :ffff or :\\ parameters
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "hunt_x.toml", GOOD_HUNT.format(
                id="hunt_x", extra="", sql="SELECT '::ffff:1.2.3.4' AS a, 'C:\\Temp\\' AS b"))
            self.assertEqual(len(uc.load_folder(d, "hunt")), 1)

    def test_backslashes_survive_in_literal_strings_only(self):
        lit = tomllib.loads("sql = '''contains(p, '\\temp\\')'''")["sql"]
        self.assertEqual(lit, "contains(p, '\\temp\\')")               # kept as typed
        basic = tomllib.loads('s = "Users\\\\Public"')["s"]
        self.assertEqual(basic, "Users\\Public")                       # "..." strings need \\ for one \

    def test_describe_prints_the_ads_write_up_and_get_sql_the_query(self):
        text = uc.describe(DET_001)
        for heading in ["Goal", "Strategy", "Technical context", "Blind spots", "False positives",
                        "Validation", "Priority", "Response"]:
            self.assertIn("\n" + heading + "\n", text)
        self.assertIn("Status: production | Severity: medium (high if confirmed)", text)
        self.assertIn("process_guid = '' (required)", uc.describe("hunt_process_activity"))
        self.assertIn("FROM dns_lookup", uc.get_sql(DET_001))
        self.assertTrue(uc.get_sql("dns_lookup").startswith("CREATE OR REPLACE TEMP VIEW dns_lookup AS"))

    def test_unknown_or_unprefixed_id_names_what_exists(self):
        with self.assertRaisesRegex(uc.UseCaseError, DET_001):     # the message lists the real ids
            uc.describe("det_999_typo")
        with self.assertRaisesRegex(uc.UseCaseError, "start with 'det_'"):
            uc.get_sql("office_dns")


class UseCaseRunTests(SparkTestCase):
    """Run the files with Spark on the sample data."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not os.path.exists(REAL_DATA):
            raise unittest.SkipTest("sample data file not present")
        cls.silver = sp.parse_sysmon(sp.load_bronze(cls.spark, REAL_DATA))
        uc.register_building_blocks(cls.spark, cls.silver, LKP_DIR)

    def ids(self, alerts):
        return sorted({r.rule_id for r in alerts.select("rule_id").collect()})

    # ---- one rule
    def test_each_detection_gives_its_expected_count_on_the_sample(self):
        for rule in uc.load_folder(DET_DIR, "detection"):
            with self.subTest(rule=rule["id"]):
                self.assertEqual(uc.run_detection(self.spark, rule["id"]).count(), rule["expected_on_sample"])

    def test_det_001_finds_the_attack_in_the_sample_with_its_triage_details(self):
        rows = uc.run_detection(self.spark, DET_001).collect()
        self.assertEqual(len(rows), 1)                                   # the attack, and nothing else
        r = rows[0]
        self.assertEqual((r.evidence, r.confirmed, r.severity, r.user),
                         ("www.mediafire.com", True, "high", "WIN-HOST-CTUS-A\\Administrator"))
        self.assertIn("C:\\Temp\\asyncrat\\loader\\asyncrat.doc", r.command_line)
        self.assertEqual((r.seconds_after_open, r.connections_after_lookup, r.dest_ip, r.dest_port, r.event_record_id),
                         (2.668, 3, "104.16.54.48", 443, "342184"))

    def test_rule_output_is_rule_info_then_core_columns_then_its_own_columns(self):
        cols = uc.run_detection(self.spark, DET_001).columns
        self.assertEqual(cols[:len(uc.RULE_INFO) + len(uc.ALERT_COLUMNS)], uc.RULE_INFO + uc.ALERT_COLUMNS)
        self.assertIn("seconds_after_open", cols)

    def test_a_shorter_window_parameter_changes_the_result_and_the_severity(self):
        # the first connection came 5 ms after the lookup, so a 0-second window finds no proof
        r = uc.run_detection(self.spark, DET_001, {"window_seconds": 0}).first()
        self.assertEqual((r.confirmed, r.severity), (False, "medium"))  # not confirmed: base severity

    def test_wrong_output_columns_are_refused(self):
        rule = {"id": "det_x", "version": 1, "title": "t", "severity": "low", "attack": ["T1000"],
                "status": "experimental", "query": {"sql": "SELECT event_time FROM sysmon_silver"}}
        with self.assertRaisesRegex(uc.UseCaseError, "missing alert column"):
            uc._run_rule(self.spark, rule)

    def test_reserved_extra_column_name_is_refused(self):
        # a rule must not emit 'confidence_points' (or 'details'): run_detections() adds them, so a
        # rule column of the same name would collide in the one alert table
        sql = ("SELECT event_time, computer, user, image, command_line, query_name AS evidence, "
               "true AS confirmed, process_guid, event_record_id, 1 AS confidence_points "
               "FROM sysmon_silver LIMIT 1")
        rule = {"id": "det_x", "version": 1, "title": "t", "severity": "low", "attack": ["T1000"],
                "status": "experimental", "query": {"sql": sql}}
        with self.assertRaisesRegex(uc.UseCaseError, "reserved"):
            uc._run_rule(self.spark, rule)

    # ---- choosing rules: by id + status
    def test_default_runs_production_rules_only(self):
        alerts, errors = uc.run_detections(self.spark)
        self.assertEqual((self.ids(alerts), alerts.count(), errors), ([DET_001], 1, []))

    def test_an_experimental_rule_runs_when_named(self):
        alerts, _ = uc.run_detections(self.spark, select=[DET_002])
        self.assertEqual((self.ids(alerts), alerts.count()), ([DET_002], 2))

    def test_statuses_choose_by_status(self):
        alerts, _ = uc.run_detections(self.spark, statuses=["production", "experimental"])
        self.assertEqual((self.ids(alerts), alerts.count()), ([DET_001, DET_002, DET_003], 1 + 2 + 6))

    def test_unknown_id_or_bad_choice_is_refused(self):
        with self.assertRaisesRegex(uc.UseCaseError, "unknown rule id.*" + DET_001):
            uc.run_detections(self.spark, select=["det_001_offcie_dns"])         # typo: fail, don't run nothing
        with self.assertRaisesRegex(uc.UseCaseError, "not both"):
            uc.run_detections(self.spark, select=[DET_001], statuses=["production"])
        with self.assertRaisesRegex(uc.UseCaseError, "statuses must be"):
            uc.run_detections(self.spark, statuses=["deprecated"])

    def test_a_deprecated_rule_never_runs(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d, {DET_002 + ".toml": ('status = "experimental"', 'status = "deprecated"')})
            alerts, _ = uc.run_detections(self.spark, statuses=["production", "experimental"], folder=d)
            self.assertNotIn(DET_002, self.ids(alerts))
            with self.assertRaisesRegex(uc.UseCaseError, "deprecated"):
                uc.run_detections(self.spark, select=[DET_002], folder=d)
            with self.assertRaisesRegex(uc.UseCaseError, "deprecated"):
                uc.run_detection(self.spark, DET_002, folder=d)

    def test_extra_columns_are_kept_as_json_in_details(self):
        alerts, _ = uc.run_detections(self.spark, statuses=["production", "experimental"])
        rows = {r.rule_id: r.details for r in alerts.select("rule_id", "details").collect()}
        self.assertEqual(json.loads(rows[DET_001])["dest_port"], 443)
        self.assertIsNone(rows[DET_002])                           # a rule with no extra columns
        self.assertEqual(alerts.columns, uc.RULE_INFO + uc.ALERT_COLUMNS + ["details", "confidence_points"])

    def test_det_001_earns_its_confidence_points_on_the_sample(self):
        r = uc.run_detections(self.spark)[0].first()
        self.assertEqual([(p.points, p.source) for p in r.confidence_points], [(25, "rule"), (10, "rule"), (10, "rule")])
        self.assertEqual([p.reason.split(":")[0] for p in r.confidence_points], ["proof", "timing", "domain"])
        other = uc.run_detections(self.spark, select=[DET_002])[0].first()
        self.assertEqual(other.confidence_points, [])                  # no [confidence] in the file: no points

    def test_a_confidence_test_that_fails_is_reported_as_a_rule_error(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d, {DET_001 + ".toml": ('when = "confirmed"', 'when = "no_such_column"')})
            alerts, errors = uc.run_detections(self.spark, statuses=["production", "experimental"], folder=d)
        self.assertEqual([e["rule_id"] for e in errors], [DET_001])
        self.assertEqual(self.ids(alerts), [DET_002, DET_003])         # the other rules still run

    def test_one_broken_detection_does_not_stop_the_others(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d)
            with open(os.path.join(DET_DIR, DET_002 + ".toml")) as f:
                text = f.read()
            self.assertIn("FROM event_context e", text)                    # the line we break
            broken = text.replace(DET_002, "det_009_broken").replace("FROM event_context e", "FROM no_such_table e")
            with open(os.path.join(d, "det_009_broken.toml"), "w") as f:
                f.write(broken)
            alerts, errors = uc.run_detections(self.spark, statuses=["production", "experimental"], folder=d)
            self.assertEqual([e["rule_id"] for e in errors], ["det_009_broken"])
            self.assertEqual(alerts.count(), 1 + 2 + 6)
            with self.assertRaises(Exception):
                uc.run_detections(self.spark, statuses=["production", "experimental"], folder=d, strict=True)

    def test_default_folders_work_from_any_working_folder(self):
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)                       # like a notebook started from another folder
            try:
                alerts, errors = uc.run_detections(self.spark)
            finally:
                os.chdir(here)
        self.assertEqual((alerts.count(), errors), (1, []))

    # ---- analytics (hunts)
    def test_hunts_give_the_expected_results_on_the_sample(self):
        a1 = uc.run_hunt(self.spark, "hunt_dns_by_process")
        self.assertEqual(a1.count(), 14)
        self.assertEqual(sorted((r.image_name, r.query_name) for r in a1.filter("NOT is_allowed_domain").collect()),
                         [("svchost.exe", "oneclient.sfx.ms"), ("winword.exe", "www.mediafire.com")])
        a2 = {r.query_name: r.seconds_after_open for r in uc.run_hunt(self.spark, "hunt_office_dns_timing").collect()}
        self.assertEqual((len(a2), a2["www.mediafire.com"]), (8, 2.668))

    def test_process_pivot_counts_child_processes_even_when_zero(self):
        hit = uc.run_detection(self.spark, DET_001).first()
        rows = {r.event_type: r for r in uc.run_hunt(
            self.spark, "hunt_process_activity",
            {"computer": hit.computer, "process_guid": hit.process_guid}).collect()}
        self.assertEqual((rows["network connection"].events, rows["network connection"].distinct_dest_ips), (46, 17))
        self.assertEqual(rows["child process started"].events, 0)

    def test_required_hunt_input_must_be_given(self):
        # an empty pivot would return 0 rows, and that looks like "no activity"
        with self.assertRaisesRegex(uc.UseCaseError, "give a value for"):
            uc.run_hunt(self.spark, "hunt_process_activity", {"computer": "x"})

    def test_unknown_hunt_parameter_is_refused(self):
        with self.assertRaisesRegex(uc.UseCaseError, "unknown parameter"):
            uc.run_hunt(self.spark, "hunt_domain_pivot", {"domian": "x"}, folder=HUNT_DIR)

    def test_parameter_is_a_value_not_sql(self):
        rows = uc.run_hunt(self.spark, "hunt_domain_pivot", {"domain": "x' OR '1'='1"}, folder=HUNT_DIR).count()
        self.assertEqual(rows, 0)

    def test_saved_hunt_can_be_read_back_with_its_parameters(self):
        with tempfile.TemporaryDirectory() as out:
            df = uc.run_hunt(self.spark, "hunt_domain_pivot", {"domain": "WWW.MEDIAFIRE.COM"},
                             folder=HUNT_DIR, save_dir=out)
            again, meta = uc.load_saved_hunt(self.spark, "hunt_domain_pivot", out)
            self.assertEqual((meta["params"], meta["rows"]), ({"domain": "WWW.MEDIAFIRE.COM"}, again.count()))
            self.assertEqual(again.count(), df.count())

    def test_catalog_lists_every_use_case_and_building_block(self):
        cat = uc.catalog(self.spark, DET_DIR, HUNT_DIR)
        toml_files = lambda d: len([f for f in os.listdir(d) if f.endswith(".toml")])  # noqa: E731
        self.assertEqual(cat.filter("kind = 'detection'").count(), toml_files(DET_DIR))
        self.assertEqual(cat.filter("kind = 'hunt'").count(), toml_files(HUNT_DIR))
        self.assertEqual(cat.filter("kind = 'building block'").count(), len(uc.BUILDING_BLOCKS))

    def test_new_query_can_be_stored_but_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            uc.save_hunt("hunt_office_children", "Programs started by an Office app",
                         "SELECT image FROM sysmon_silver WHERE event_code = 1 AND lower(parent_image) LIKE :p",
                         params={"p": "%winword.exe"}, folder=d)
            self.assertEqual(uc.run_hunt(self.spark, "hunt_office_children", folder=d).count(), 0)
            with self.assertRaisesRegex(uc.UseCaseError, "already exists"):
                uc.save_hunt("hunt_office_children", "again", "SELECT 1", folder=d)


def _port(ev3_line, port, t):
    """An Event 3 line with another destination port and time."""
    d = json.loads(ev3_line)
    raw = json.loads(d["_raw"])
    raw["DestinationPort"], raw["UtcTime"] = port, t
    d["_raw"] = json.dumps(raw)
    return json.dumps(d)


def _other_host(any_line):
    d = json.loads(any_line)
    d["Computer"] = "host2"
    return json.dumps(d)


CHROME = "C:\\Program Files\\Google\\Chrome\\chrome.exe"
LOOKUP = ev22(2, "evil.example", "::ffff:1.2.3.4;", t="2023-01-27 11:30:14.000")
LATE = ev3(3, "1.2.3.4", t="2023-01-27 11:40:00.000")                 # 10 minutes after the lookup
# name, fake log lines, rule inputs, expected `confirmed` of each alert ([] = must NOT alert)
EDGE_CASES = [
    ("lookup_and_connection", [ev1(1), LOOKUP, ev3(3, "1.2.3.4")], None, [True]),
    ("microsoft_domain_any_case", [ev1(1), ev22(2, "ECS.Office.com"), ev22(3, "office.com")], None, []),
    ("lookalike_domains", [ev1(1), ev22(2, "notoffice.com"), ev22(3, "office.com.evil.example")], None,
     [False, False]),
    ("not_an_office_program", [ev22(1, "evil.example", image=CHROME, guid="{B}")], None, []),
    ("renamed_word", [ev1(1, image="C:\\Temp\\notes.exe"), ev22(2, "evil.example", image="C:\\Temp\\notes.exe")],
     None, [False]),
    ("no_process_start", [ev22(1, "evil.example")], None, [False]),
    ("connection_10_min_later", [ev1(1), LOOKUP, LATE], None, [False]),
    ("connection_10_min_later_1h_window", [ev1(1), LOOKUP, LATE], {"window_seconds": 3600}, [True]),
    ("connection_at_window_end", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:31:14.000")], None, [True]),
    ("connection_just_after_window", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:31:14.001")], None,
     [False]),
    ("connection_before_lookup", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:30:13.999")], None, [False]),
    ("connection_to_another_ip", [ev1(1), LOOKUP, ev3(3, "8.8.8.8")], None, [False]),
    ("inbound_connection", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", initiated="false")], None, [False]),
    ("same_guid_other_host", [ev1(1), LOOKUP, _other_host(ev3(3, "1.2.3.4"))], None, [False]),
    ("ipv6_answer", [ev1(1), ev22(2, "evil.example", "2606:4700::6810:3630;"), ev3(3, "2606:4700::6810:3630")],
     None, [True]),
    ("cname_only_answer", [ev1(1), ev22(2, "evil.example", "type:  5 cdn.example.net;"), ev3(3, "1.2.3.4")],
     None, [False]),
    ("trailing_dot_microsoft_domain", [ev1(1), ev22(2, "ecs.office.com.")], None, [False]),   # flagged, not missed
    ("missing_domain", [ev1(1), line(22, {"EventRecordID": "2", "UtcTime": "2023-01-27 11:30:14.000",
                                          "ProcessGuid": GUID, "Image": WORD})], None, [False]),
]


class RuleEdgeCaseTests(SparkTestCase):
    """det_001 on small fake logs: one log per edge case the sample cannot show."""

    def alerts(self, lines, params=None):
        uc.register_building_blocks(self.spark, self.silver(lines), LKP_DIR)
        return uc.run_detection(self.spark, DET_001, params).orderBy("event_record_id").collect()

    def test_each_edge_case_alerts_or_not_as_expected(self):
        for name, lines, params, expected in EDGE_CASES:
            with self.subTest(case=name):
                self.assertEqual([r.confirmed for r in self.alerts(lines, params)], expected)

    def test_alert_has_who_and_what_from_the_process_start(self):
        r = self.alerts([ev1(1), LOOKUP, ev3(3, "1.2.3.4")])[0]
        self.assertEqual((r.evidence, r.user, r.parent_image, r.office_app_sha256, r.severity),
                         ("evil.example", "LAB\\Administrator", "C:\\Windows\\explorer.exe", "DDEEFF0011", "high"))

    def test_missing_process_start_still_alerts_with_blank_context(self):
        r = self.alerts([ev22(1, "evil.example")])[0]
        self.assertEqual((r.evidence, r.user, r.seconds_after_open), ("evil.example", None, None))

    def test_confidence_points_follow_the_evidence(self):
        def points(lines):
            uc.register_building_blocks(self.spark, self.silver(lines), LKP_DIR)
            return [p.points for p in uc.run_detections(self.spark, select=[DET_001])[0].first().confidence_points]
        start = ev1(1, t="2023-01-27 11:30:11.000")
        cases = {
            "proof + fast":                 ([start, LOOKUP, ev3(3, "1.2.3.4")], [25, 10]),
            "fast + file-sharing sub-domain": ([start, ev22(2, "dl.MediaFire.com")], [10, 10]),
            "look-alike is not file-sharing": ([start, ev22(2, "notmediafire.com")], [10]),
            "slow: 19 s after start":       ([start, ev22(2, "evil.example", t="2023-01-27 11:30:30.000")], []),
            "no process start: NULL timing counts as false": ([ev22(2, "evil.example")], []),
        }
        for name, (lines, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(points(lines), expected)

    def test_process_start_on_another_host_is_not_used(self):
        # a GUID is unique on one host only: another host's process start must not give this lookup its context
        r = self.alerts([_other_host(ev1(1)), ev22(2, "evil.example")])[0]
        self.assertEqual((r.computer, r.user, r.seconds_after_open), ("host1", None, None))

    def test_seconds_after_open_and_record_id(self):
        r = self.alerts([ev1(1, t="2023-01-27 11:30:11.000"), ev22(2, "evil.example", t="2023-01-27 11:30:14.500")])[0]
        self.assertEqual((r.seconds_after_open, r.event_record_id), (3.5, "2"))

    def test_ip_and_port_come_from_the_earliest_connection(self):
        r = self.alerts([ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:30:20.000"),     # port 443, later
                         _port(ev3(4, "1.2.3.4"), "8443", "2023-01-27 11:30:15.000")])[0]   # port 8443, earlier
        self.assertEqual((r.connections_after_lookup, r.dest_port), (2, 8443))

    def test_cname_only_answer_has_no_ip_to_prove_a_connection(self):
        r = self.alerts([ev1(1), ev22(2, "evil.example", "type:  5 cdn.example.net;"), ev3(3, "1.2.3.4")])[0]
        self.assertEqual((r.query_ips, r.confirmed), ([], False))


POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"


def child(rec, image, parent_image=WORD, parent_guid=GUID, cmdline="x",
          guid="{CHILD}", t="2023-01-27 11:30:20.000"):
    """An Event 1 for a process started by `parent_image` (default: Word)."""
    return line(1, {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": image,
                    "CommandLine": cmdline, "ParentImage": parent_image, "ParentProcessGuid": parent_guid,
                    "ProcessId": "5000", "ParentProcessId": "4200"}, user="LAB\\Administrator")


class Det004Tests(SparkTestCase):
    """det_004 (an Office app spawns a script interpreter / LOLBin) on small fake logs.
    The sample has no such event (expected_on_sample = 0), so the rule is validated here."""

    def alerts(self, lines):
        uc.register_building_blocks(self.spark, self.silver(lines), LKP_DIR)
        return uc.run_detection(self.spark, DET_004).orderBy("event_record_id").collect()

    def points(self, lines):
        uc.register_building_blocks(self.spark, self.silver(lines), LKP_DIR)
        return [p.points for p in uc.run_detections(self.spark, select=[DET_004])[0].first().confidence_points]

    def test_office_spawning_a_lolbin_alerts(self):
        rows = self.alerts([child(2, POWERSHELL)])
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r.evidence, r.severity), ("winword.exe -> powershell.exe", "high"))
        self.assertTrue(r.image.lower().endswith("powershell.exe"))
        self.assertEqual(r.parent_image, WORD)

    def test_non_office_parent_does_not_alert(self):
        self.assertEqual(self.alerts([child(2, POWERSHELL, parent_image="C:\\Windows\\explorer.exe")]), [])

    def test_office_spawning_a_normal_program_does_not_alert(self):
        self.assertEqual(self.alerts([child(2, "C:\\Windows\\splwow64.exe")]), [])

    def test_renamed_office_parent_is_caught_via_original_file_name(self):
        # parent is a renamed WINWORD.EXE on disk ('notes.exe'); only its ORIGINAL name identifies it
        parent = line(1, {"EventRecordID": "1", "UtcTime": "2023-01-27 11:30:11.000", "ProcessGuid": "{PARENT}",
                          "Image": "C:\\Temp\\notes.exe", "OriginalFileName": "WINWORD.EXE",
                          "ParentImage": "C:\\Windows\\explorer.exe", "ProcessId": "4200"})
        kid = child(2, CMD, parent_image="C:\\Temp\\notes.exe", parent_guid="{PARENT}")
        self.assertEqual([r.evidence for r in self.alerts([parent, kid])], ["notes.exe -> cmd.exe"])

    def test_obfuscated_child_command_line_raises_confidence(self):
        self.assertEqual(self.points([child(2, POWERSHELL, cmdline="powershell -nop -w hidden -enc ZQBjAGgA")]), [20])
        self.assertEqual(self.points([child(3, POWERSHELL, cmdline="powershell Get-Date")]), [])


if __name__ == "__main__":
    unittest.main()
