"""Tests for sysmon_pipeline.py (load, parse, validate). Run from the cyber-quest folder:

    python -m unittest discover -s tests -v

Uses only the standard library (no pytest). Each test builds a few fake log
lines, so a failure points at exactly one rule. The detection rule's own tests
are in test_usecases.py.
"""
import json
import os
import unittest

from helpers import (GUID, REAL_DATA, WORD, SparkTestCase, ev1, ev3, ev7, ev10, ev13, ev17,  # noqa: F401
                     ev22, line, sp)
import pyspark.sql.functions as F


class PipelineTests(SparkTestCase):
    # ---------------------------------------------------------- parsing
    def test_dns_answers_are_cleaned_to_plain_ips(self):
        df = self.silver([ev22(1, "x.com", "::ffff:1.2.3.4;::ffff:5.6.7.8;")])
        self.assertEqual(df.first().query_ips, ["1.2.3.4", "5.6.7.8"])

    def test_cname_text_in_answers_is_dropped(self):
        df = self.silver([ev22(1, "x.com", "type:  5 cdn.example.com;::ffff:9.9.9.9;")])
        self.assertEqual(df.first().query_ips, ["9.9.9.9"])

    def test_all_hex_host_names_are_not_mistaken_for_ips(self):
        # all-hex dotted names ('ace.fed.cab') and bare hex words ('deadbeef') must NOT be kept as
        # IPs (regression for the old ^[0-9a-fA-F:.]+$ filter). Real IPv4/IPv6 still pass.
        df = self.silver([ev22(1, "x.com", "ace.fed.cab;deadbeef;::ffff:9.9.9.9;2606:4700::1;")])
        self.assertEqual(df.first().query_ips, ["9.9.9.9", "2606:4700::1"])

    def test_hash_blob_is_split_and_missing_hash_is_null(self):
        df = self.silver([ev1(1), ev22(2, "x.com")])
        r1 = df.filter("event_code = 1").first()
        self.assertEqual((r1.md5, r1.sha256, r1.imphash), ("AABBCC", "DDEEFF0011", "00"))
        self.assertIsNone(df.filter("event_code = 22").first().sha256)

    def test_xml_entities_are_unescaped_and_unknown_process_flagged(self):
        df = self.silver([ev22(1, "x.com", image="&lt;unknown process&gt;")])
        r = df.first()
        self.assertEqual(r.image, "<unknown process>")
        self.assertTrue(r.is_unknown_process)

    def test_process_name_is_lowercased_for_comparison(self):
        self.assertEqual(self.silver([ev22(1, "x.com")]).first().image_name, "winword.exe")

    def test_timestamps_do_not_shift_with_session_timezone(self):
        self.spark.conf.set("spark.sql.session.timeZone", "America/Los_Angeles")
        sp.configure_spark(self.spark)  # must restore UTC
        epoch = self.silver([ev22(1, "x.com", t="2023-01-27 11:30:14.000")]) \
                    .select(F.unix_timestamp("event_time")).first()[0]
        self.assertEqual(epoch, 1674819014)  # 2023-01-27 11:30:14 UTC

    def test_python_side_times_are_utc_too(self):
        # .first()/.collect()/.toPandas() convert to the PYTHON timezone, not Spark's
        os.environ["TZ"] = "Asia/Kolkata"
        import time
        time.tzset()
        sp.configure_spark(self.spark)  # must put the process back to UTC
        got = self.silver([ev22(1, "x.com", t="2023-01-27 11:30:14.000")]).first().event_time
        self.assertEqual((got.hour, got.minute), (11, 30))

    def test_dedupe_removes_repeats_but_keeps_corrupt_lines(self):
        lines = [ev22(7, "x.com"), ev22(7, "x.com"), "{bad json", "{bad json too"]
        self.assertEqual(self.silver(lines, dedupe=False).count(), 4)
        self.assertEqual(self.silver(lines, dedupe=True).count(), 3)

    def test_logged_time_is_parsed_from_time(self):
        d = json.loads(ev22(1, "x.com"))
        d["_time"] = 1674818387.009                     # a real value from the sample file
        got = self.silver([json.dumps(d)]).select(
            F.date_format("logged_time", "yyyy-MM-dd HH:mm:ss.SSS")).first()[0]
        self.assertEqual(got, "2023-01-27 11:19:47.009")

    # ---------------------------------------------------------- validation
    def test_logged_before_event_is_caught(self):
        d = json.loads(ev22(1, "x.com", t="2023-01-27 11:30:14.000"))
        d["_time"] = 1674819013.0                       # 11:30:13, one second BEFORE it happened
        rep = sp.validate_silver(self.silver([json.dumps(d)]))
        self.assertEqual(rep["logged_before_event"], 1)

    def test_corrupt_lines_are_counted(self):
        df = self.silver([ev22(1, "x.com"), "{this is not json",
                          json.dumps({"EventCode": "1", "Computer": "x", "_raw": "not-json"})])
        self.assertEqual(sp.validate_silver(df)["parse_failed"], 2)

    def test_renamed_field_is_caught(self):
        raw = {"EventRecordID": "1", "UtcTime": "2023-01-27 11:30:14.000", "ProcessGuid": GUID,
               "Image": WORD, "QueryName_v2": "x.com"}
        rep = sp.validate_silver(self.silver([line(22, raw)]))
        self.assertEqual(rep["event_22_missing_fields"], 1)

    def test_missing_outer_column_does_not_crash(self):
        # no line has User or Description, so Spark infers no such column
        rep = sp.validate_silver(self.silver([ev22(1, "x.com")]))
        self.assertEqual(rep["rows"], 1)

    def test_strict_mode_stops_the_run(self):
        df = self.silver(["{bad json"])
        with self.assertRaises(sp.DataQualityError):
            sp.validate_silver(df, strict=True)

    def test_healthy_data_has_no_problems(self):
        df = self.silver([ev1(1), ev22(2, "x.com"), ev3(3, "1.2.3.4")])
        self.assertEqual(sp.validate_silver(df, strict=True)["problems"], [])

    # ---------------------------------------------------------- tier A / tier B fields
    def test_logging_service_pid_is_not_mistaken_for_process_pid(self):
        # 'ProcessID' (capital D) is the logging service; 'ProcessId' is the real program
        raw = {"EventRecordID": "1", "UtcTime": "2023-01-27 11:30:14.000", "ProcessGuid": GUID,
               "Image": WORD, "ProcessID": "'1912'", "ProcessId": "3764", "QueryName": "x.com"}
        self.assertEqual(self.silver([line(22, raw)]).first().process_id, 3764)

    def test_network_fields_have_proper_types(self):
        r = self.silver([ev3(1, "1.2.3.4")]).first()
        self.assertIs(r.initiated, True)
        self.assertEqual((r.protocol, r.src_ip, r.src_port, r.dest_port), ("tcp", "10.0.0.5", 50000, 443))

    def test_process_access_fields_are_parsed(self):
        r = self.silver([ev10(1, "C:\\x\\tool.exe", "C:\\Windows\\System32\\lsass.exe", "0x1fffff")]).first()
        self.assertEqual((r.source_image, r.target_image, r.granted_access, r.source_process_guid,
                          r.target_process_guid),
                         ("C:\\x\\tool.exe", "C:\\Windows\\System32\\lsass.exe", "0x1fffff", "{SRC}", "{TGT}"))

    def test_registry_image_load_and_pipe_fields_are_parsed(self):
        df = self.silver([ev13(1, "HKLM\\Software\\Run\\x", "C:\\a.exe"), ev7(2), ev17(3)])
        reg = df.filter("event_code = 13").first()
        self.assertEqual((reg.target_object, reg.details, reg.rule_name), ("HKLM\\Software\\Run\\x", "C:\\a.exe", "T1137"))
        dll = df.filter("event_code = 7").first()
        self.assertEqual((dll.signed, dll.signature_status), (True, "Valid"))
        self.assertTrue(df.filter("event_code = 17").first().pipe_name.endswith("powershell"))

    def test_missing_pipe_name_is_caught_by_validation(self):
        rep = sp.validate_silver(self.silver([ev17(1, pipe=None)]))
        self.assertEqual(rep["event_17_missing_fields"], 1)

    # ---------------------------------------------------------- real data
    @unittest.skipUnless(os.path.exists(REAL_DATA), "sample data file not present")
    def test_real_sample_file_end_to_end(self):
        df = sp.parse_sysmon(sp.load_bronze(self.spark, REAL_DATA))
        rep = sp.validate_silver(df, strict=True)
        self.assertEqual(rep["rows"], 28017)

    @unittest.skipUnless(os.path.exists(REAL_DATA), "sample data file not present")

    def test_real_sample_tier_b_findings(self):
        df = sp.parse_sysmon(sp.load_bronze(self.spark, REAL_DATA))
        # credential-access check: who touches LSASS? (no suspicious source found in this sample)
        lsass = df.filter((F.col("event_code") == 10) & F.lower("target_image").endswith("lsass.exe"))
        self.assertEqual(lsass.count(), 146)
        sources = {r[0] for r in lsass.select(
            F.element_at(F.split(F.lower("source_image"), r"\\"), -1)).distinct().collect()}
        self.assertEqual(sources, {"aurora-agent.exe", "svchost.exe"})
        # ProcessId is the real program id (152 distinct on the workstation), not the logging service id
        n = df.filter("computer = 'win-host-ctus-attack-range-212'").agg(F.countDistinct("process_id")).first()[0]
        self.assertEqual(n, 152)
        self.assertEqual(df.filter("event_code = 13 AND target_object IS NOT NULL").count(), 4125)


if __name__ == "__main__":
    unittest.main()
