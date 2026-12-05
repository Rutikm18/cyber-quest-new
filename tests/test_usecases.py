"""Tests for usecases.py (detections / hunts stored as files). Run from the repo folder:

    python -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import tomllib
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pyspark.sql import SparkSession  # noqa: E402
import pyspark.sql.functions as F  # noqa: E402
import sysmon_pipeline as sp  # noqa: E402
import usecases as uc  # noqa: E402
from test_sysmon_pipeline import REAL_DATA  # noqa: E402

DET_DIR = os.path.join(ROOT, "detections")
HUNT_DIR = os.path.join(ROOT, "hunts")
LKP_DIR = os.path.join(ROOT, "lookups")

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


class UseCaseFileTests(unittest.TestCase):
    """Checks on the files themselves. No real data needed."""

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


class UseCaseRunTests(unittest.TestCase):
    """Run the files with Spark."""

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

    def test_each_detection_gives_its_expected_count_on_the_sample(self):
        for rule in uc.load_folder(DET_DIR, "detection"):
            with self.subTest(rule=rule["id"]):
                self.assertEqual(uc.run_detection(self.spark, rule).count(), rule["expected_on_sample"])

    def test_det_001_file_agrees_with_the_tested_function(self):
        rule = next(r for r in uc.load_folder(DET_DIR, "detection") if r["id"] == "det_001_office_dns_non_ms")
        a = uc.run_detection(self.spark, rule).select(
            "event_time", "computer", "event_record_id", "user",
            F.col("evidence").alias("query_name"), F.col("confirmed").alias("connected"))
        b = sp.detect_office_dns(self.silver).select(
            "event_time", "computer", "event_record_id", F.col("proc_user").alias("user"), "query_name", "connected")
        self.assertEqual((a.exceptAll(b).count(), b.exceptAll(a).count()), (0, 0))

    def test_a_shorter_window_parameter_changes_the_result(self):
        rule = next(r for r in uc.load_folder(DET_DIR, "detection") if r["id"] == "det_001_office_dns_non_ms")
        # the first connection came 5 ms after the lookup, so a 0-second window finds no proof
        self.assertFalse(uc.run_detection(self.spark, rule, {"window_seconds": 0}).first().confirmed)

    def test_one_broken_detection_does_not_stop_the_others(self):
        with tempfile.TemporaryDirectory() as d:
            for r in uc.load_folder(DET_DIR, "detection"):
                with open(r["_file"]) as src, open(os.path.join(d, os.path.basename(r["_file"])), "w") as dst:
                    dst.write(src.read())
            with open(os.path.join(DET_DIR, "det_002_run_key_write.toml")) as f:
                broken = f.read().replace("det_002_run_key_write", "det_009_broken").replace(
                    "FROM sysmon_silver r", "FROM no_such_table r")
            with open(os.path.join(d, "det_009_broken.toml"), "w") as f:
                f.write(broken)
            alerts, errors = uc.run_detections(self.spark, d)
            self.assertEqual([e["rule_id"] for e in errors], ["det_009_broken"])
            self.assertEqual(alerts.count(), 1 + 2 + 6)
            with self.assertRaises(Exception):
                uc.run_detections(self.spark, d, strict=True)

    def test_wrong_output_columns_are_refused(self):
        rule = {"id": "det_x", "version": 1, "title": "t", "severity": "low", "attack": [], "status": "experimental",
                "query": {"sql": "SELECT event_time FROM sysmon_silver"}}
        with self.assertRaisesRegex(uc.UseCaseError, "must return"):
            uc.run_detection(self.spark, rule)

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

    def test_default_folders_work_from_any_working_folder(self):
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)                       # like a notebook started from another folder
            try:
                alerts, errors = uc.run_detections(self.spark)
            finally:
                os.chdir(here)
        self.assertEqual((alerts.count(), errors), (1 + 2 + 6, []))

    def test_new_query_can_be_stored_but_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            uc.save_hunt("hunt_office_children", "Programs started by an Office app",
                         "SELECT image FROM sysmon_silver WHERE event_code = 1 AND lower(parent_image) LIKE :p",
                         params={"p": "%winword.exe"}, folder=d)
            self.assertEqual(uc.run_hunt(self.spark, "hunt_office_children", folder=d).count(), 0)
            with self.assertRaisesRegex(uc.UseCaseError, "already exists"):
                uc.save_hunt("hunt_office_children", "again", "SELECT 1", folder=d)


if __name__ == "__main__":
    unittest.main()
