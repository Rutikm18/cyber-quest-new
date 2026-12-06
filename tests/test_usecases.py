"""Tests for usecases.py (detection rules and analytics queries stored as files). Run from the repo folder:

    python -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pyspark.sql import SparkSession  # noqa: E402
import sysmon_pipeline as sp  # noqa: E402
import usecases as uc  # noqa: E402
tomllib = uc.tomllib          # the same TOML reader the library uses (tomli on Python 3.10)
from test_sysmon_pipeline import GUID, REAL_DATA, WORD, ev1, ev3, ev22, line  # noqa: E402

DET_DIR = os.path.join(ROOT, "detections")
HUNT_DIR = os.path.join(ROOT, "hunts")
LKP_DIR = os.path.join(ROOT, "lookups")
DET_001 = "det_001_office_dns_non_ms"
DET_002 = "det_002_run_key_write"
DET_003 = "det_003_network_from_user_writable_dir"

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

    def test_lookup_files_match_the_module_lists(self):
        # two copies of a list drift apart over time; this test stops that
        def read(name):
            with open(os.path.join(LKP_DIR, name)) as f:
                return [x.strip() for x in f if x.strip() and not x.startswith("#")]
        self.assertEqual(read("office_apps.txt"), sp.OFFICE_APPS)
        self.assertEqual(read("allowed_domains.txt"), sp.ALLOW_SUFFIXES)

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
        self.assertIn("Status: production", text)
        self.assertIn("process_guid = '' (required)", uc.describe("hunt_process_activity"))
        self.assertIn("FROM sysmon_silver", uc.get_sql(DET_001))

    def test_unknown_or_unprefixed_id_names_what_exists(self):
        with self.assertRaisesRegex(uc.UseCaseError, DET_001):     # the message lists the real ids
            uc.describe("det_999_typo")
        with self.assertRaisesRegex(uc.UseCaseError, "start with 'det_'"):
            uc.get_sql("office_dns")


class UseCaseRunTests(unittest.TestCase):
    """Run the files with Spark on the sample data."""

    @classmethod
    def setUpClass(cls):
        cls.spark = (SparkSession.builder.master("local[2]").appName("usecase-tests")
                     .config("spark.ui.enabled", "false").config("spark.ui.showConsoleProgress", "false")
                     .config("spark.sql.shuffle.partitions", "2").getOrCreate())
        cls.spark.sparkContext.setLogLevel("ERROR")
        sp.configure_spark(cls.spark)
        if not os.path.exists(REAL_DATA):
            raise unittest.SkipTest("sample data file not present")
        cls.silver = sp.parse_sysmon(sp.load_bronze(cls.spark, REAL_DATA))
        uc.register_building_blocks(cls.spark, cls.silver, LKP_DIR)

    @classmethod
    def tearDownClass(cls):
        cls.spark.stop()

    def ids(self, alerts):
        return sorted({r.rule_id for r in alerts.select("rule_id").collect()})

    # ---- one rule
    def test_each_detection_gives_its_expected_count_on_the_sample(self):
        for rule in uc.load_folder(DET_DIR, "detection"):
            with self.subTest(rule=rule["id"]):
                self.assertEqual(uc.run_detection(self.spark, rule["id"]).count(), rule["expected_on_sample"])

    def test_det_001_file_agrees_with_the_tested_function(self):
        cols = ["event_time", "computer", "event_record_id", "user", "query_name", "seconds_after_open",
                "connections_after_lookup", "first_connection", "dest_port", "connected"]
        a = (uc.run_detection(self.spark, DET_001)
             .withColumnRenamed("evidence", "query_name").withColumnRenamed("confirmed", "connected").select(*cols))
        b = sp.detect_office_dns(self.silver).withColumnRenamed("proc_user", "user").select(*cols)
        self.assertEqual((a.exceptAll(b).count(), b.exceptAll(a).count()), (0, 0))

    def test_rule_output_is_rule_info_then_core_columns_then_its_own_columns(self):
        cols = uc.run_detection(self.spark, DET_001).columns
        self.assertEqual(cols[:len(uc.RULE_INFO) + len(uc.ALERT_COLUMNS)], uc.RULE_INFO + uc.ALERT_COLUMNS)
        self.assertIn("seconds_after_open", cols)

    def test_a_shorter_window_parameter_changes_the_result(self):
        # the first connection came 5 ms after the lookup, so a 0-second window finds no proof
        self.assertFalse(uc.run_detection(self.spark, DET_001, {"window_seconds": 0}).first().confirmed)

    def test_wrong_output_columns_are_refused(self):
        rule = {"id": "det_x", "version": 1, "title": "t", "severity": "low", "attack": ["T1000"],
                "status": "experimental", "query": {"sql": "SELECT event_time FROM sysmon_silver"}}
        with self.assertRaisesRegex(uc.UseCaseError, "missing alert column"):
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
        self.assertEqual(alerts.columns, uc.RULE_INFO + uc.ALERT_COLUMNS + ["details"])

    def test_one_broken_detection_does_not_stop_the_others(self):
        with tempfile.TemporaryDirectory() as d:
            copy_rules(d)
            with open(os.path.join(DET_DIR, DET_002 + ".toml")) as f:
                broken = f.read().replace(DET_002, "det_009_broken").replace(
                    "FROM sysmon_silver r", "FROM no_such_table r")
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
        self.assertEqual(sorted((r.image_name, r.query_name) for r in a1.filter("NOT is_microsoft").collect()),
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

    def test_catalog_lists_every_use_case(self):
        cat = uc.catalog(self.spark, DET_DIR, HUNT_DIR)
        toml_files = lambda d: len([f for f in os.listdir(d) if f.endswith(".toml")])  # noqa: E731
        self.assertEqual(cat.filter("kind = 'detection'").count(), toml_files(DET_DIR))
        self.assertEqual(cat.filter("kind = 'hunt'").count(), toml_files(HUNT_DIR))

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
# name, fake log lines, rule inputs, expected [confirmed per alert]  (the expected values come from
# the unit tests of detect_office_dns() in test_sysmon_pipeline.py)
EDGE_CASES = [
    ("lookup_and_connection", [ev1(1), LOOKUP, ev3(3, "1.2.3.4")], None, [True]),
    ("microsoft_domain_any_case", [ev1(1), ev22(2, "ECS.Office.com"), ev22(3, "office.com")], None, []),
    ("lookalike_domains", [ev1(1), ev22(2, "notoffice.com"), ev22(3, "office.com.evil.example")], None,
     [False, False]),
    ("not_an_office_program", [ev22(1, "evil.example", image=CHROME, guid="{B}")], None, []),
    ("renamed_word", [ev1(1, image="C:\\Temp\\notes.exe"), ev22(2, "evil.example", image="C:\\Temp\\notes.exe")],
     None, [False]),
    ("no_process_start", [ev22(1, "evil.example")], None, [False]),
    ("connection_10_min_later", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:40:00.000")], None, [False]),
    ("connection_10_min_later_1h_window", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:40:00.000")],
     {"window_seconds": 3600}, [True]),
    ("connection_at_window_end", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:31:14.000")], None, [True]),
    ("connection_just_after_window", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:31:14.001")], None,
     [False]),
    ("connection_before_lookup", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:30:13.999")], None, [False]),
    ("connection_to_another_ip", [ev1(1), LOOKUP, ev3(3, "8.8.8.8")], None, [False]),
    ("inbound_connection", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", initiated="false")], None, [False]),
    ("same_guid_other_host", [ev1(1), LOOKUP, _other_host(ev3(3, "1.2.3.4"))], None, [False]),
    ("earliest_connection_gives_the_port", [ev1(1), LOOKUP, ev3(3, "1.2.3.4", t="2023-01-27 11:30:20.000"),
                                            _port(ev3(4, "1.2.3.4"), "8443", "2023-01-27 11:30:15.000")],
     None, [True]),
    ("ipv6_answer", [ev1(1), ev22(2, "evil.example", "2606:4700::6810:3630;"), ev3(3, "2606:4700::6810:3630")],
     None, [True]),
    ("cname_only_answer", [ev1(1), ev22(2, "evil.example", "type:  5 cdn.example.net;"), ev3(3, "1.2.3.4")],
     None, [False]),
    ("trailing_dot_microsoft_domain", [ev1(1), ev22(2, "ecs.office.com.")], None, [False]),
    ("missing_domain", [ev1(1), line(22, {"EventRecordID": "2", "UtcTime": "2023-01-27 11:30:14.000",
                                          "ProcessGuid": GUID, "Image": WORD})], None, [False]),
]


class RuleFileEdgeCaseTests(unittest.TestCase):
    """The rule FILE det_001 must give the same rows as the unit-tested detect_office_dns() on every
    edge case, not only on the sample: the notebook runs the file, and the sample has no edge cases."""

    COLS = ["event_time", "computer", "event_record_id", "user", "query_name", "seconds_after_open",
            "connections_after_lookup", "first_connection", "dest_port", "connected"]

    @classmethod
    def setUpClass(cls):
        cls.spark = (SparkSession.builder.master("local[2]").appName("rule-edge-tests")
                     .config("spark.ui.enabled", "false").config("spark.ui.showConsoleProgress", "false")
                     .config("spark.sql.shuffle.partitions", "2").getOrCreate())
        cls.spark.sparkContext.setLogLevel("ERROR")
        sp.configure_spark(cls.spark)
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.spark.stop()
        cls.tmp.cleanup()

    def test_rule_file_agrees_with_the_tested_function_on_every_edge_case(self):
        for name, lines, params, expected in EDGE_CASES:
            with self.subTest(case=name):
                path = os.path.join(self.tmp.name, name + ".json")     # a new file per case (Spark reads lazily)
                with open(path, "w") as f:
                    f.write("\n".join(lines))
                silver = sp.parse_sysmon(sp.load_bronze(self.spark, path))
                uc.register_building_blocks(self.spark, silver, LKP_DIR)
                rule = (uc.run_detection(self.spark, DET_001, params)
                        .withColumnRenamed("evidence", "query_name").withColumnRenamed("confirmed", "connected")
                        .select(*self.COLS))
                func = (sp.detect_office_dns(silver, **(params or {}))
                        .withColumnRenamed("proc_user", "user").select(*self.COLS))
                self.assertEqual((rule.exceptAll(func).count(), func.exceptAll(rule).count()), (0, 0))
                self.assertEqual([r.connected for r in rule.orderBy("event_record_id").collect()], expected)


if __name__ == "__main__":
    unittest.main()
