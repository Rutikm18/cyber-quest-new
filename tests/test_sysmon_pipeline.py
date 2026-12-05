"""Tests for sysmon_pipeline.py. Run from the cyber-quest folder:

    python -m unittest discover -s tests -v

Uses only the standard library (no pytest). Each test builds a few fake log
lines, so a failure points at exactly one rule.
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
_BREW_JAVA = "/opt/homebrew/opt/openjdk@21"
if "JAVA_HOME" not in os.environ and os.path.isdir(_BREW_JAVA):
    os.environ["JAVA_HOME"] = _BREW_JAVA

from pyspark.sql import SparkSession  # noqa: E402
import pyspark.sql.functions as F  # noqa: E402
import sysmon_pipeline as sp  # noqa: E402

WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
GUID = "{AAAAAAAA-0000-0000-0000-000000000001}"
REAL_DATA = os.path.join(ROOT, "data", "sysmon_spearphish_cribl.json")


def line(code, raw, computer="host1", user=None, description=None, delay=0.5):
    """One fake Cribl line: a few outer fields plus _raw as a JSON string.
    _time (log-write time) = the event's UtcTime + a small delay, like real Sysmon."""
    d = {"Computer": computer, "EventCode": str(code), "_raw": json.dumps(raw)}
    if raw.get("UtcTime"):
        happened = datetime.strptime(raw["UtcTime"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        d["_time"] = round(happened.timestamp() + delay, 3)
    if user is not None:
        d["User"] = user
    if description is not None:
        d["Description"] = description
    return json.dumps(d)


def ev1(rec, guid=GUID, image=WORD, orig="WINWORD.EXE", t="2023-01-27 11:30:11.000"):
    return line(1, {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": image,
                    "OriginalFileName": orig, "CommandLine": f'"{image}" /n "C:\\Temp\\a.doc"',
                    "ParentImage": "C:\\Windows\\explorer.exe", "ParentCommandLine": "explorer.exe",
                    "CurrentDirectory": "C:\\Temp\\", "IntegrityLevel": "High",
                    "LogonId": "0x24446e", "ProcessId": "4242", "ParentProcessId": "1000",
                    "Hashes": "MD5=AABBCC,SHA256=DDEEFF0011,IMPHASH=00"},
                user="LAB\\Administrator", description="Microsoft Word")


def ev22(rec, domain, answers="::ffff:1.2.3.4;", guid=GUID, image=WORD, t="2023-01-27 11:30:14.000"):
    return line(22, {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": image,
                     "QueryName": domain, "QueryResults": answers, "QueryStatus": "0"})


def ev3(rec, ip, guid=GUID, t="2023-01-27 11:30:15.000", initiated="true"):
    return line(3, {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": WORD,
                    "Initiated": initiated, "Protocol": "tcp", "SourceIp": "10.0.0.5", "SourcePort": "50000",
                    "DestinationIp": ip, "DestinationPort": "443"}, user="LAB\\Administrator")


def ev10(rec, src, tgt, access="0x1010"):
    return line(10, {"EventRecordID": str(rec), "UtcTime": "2023-01-27 11:31:00.000",
                     "SourceImage": src, "TargetImage": tgt, "GrantedAccess": access,
                     "SourceProcessGUID": "{SRC}", "TargetProcessGUID": "{TGT}", "CallTrace": "ntdll+1"})


def ev13(rec, obj, details):
    return line(13, {"EventRecordID": str(rec), "UtcTime": "2023-01-27 11:31:01.000", "ProcessGuid": GUID,
                     "Image": WORD, "EventType": "SetValue", "TargetObject": obj, "Details": details,
                     "RuleName": "T1137"})


def ev7(rec):
    return line(7, {"EventRecordID": str(rec), "UtcTime": "2023-01-27 11:31:02.000", "ProcessGuid": GUID,
                    "Image": WORD, "ImageLoaded": "C:\\Windows\\System32\\cryptdll.dll",
                    "Signed": "true", "SignatureStatus": "Valid"})


def ev17(rec, pipe="\\PSHost.1.2.DefaultAppDomain.powershell"):
    raw = {"EventRecordID": str(rec), "UtcTime": "2023-01-27 11:31:03.000", "ProcessGuid": GUID,
           "Image": WORD, "EventType": "CreatePipe"}
    if pipe:
        raw["PipeName"] = pipe
    return line(17, raw)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spark = (SparkSession.builder.master("local[2]").appName("sysmon-tests")
                     .config("spark.ui.enabled", "false")
                     .config("spark.ui.showConsoleProgress", "false")
                     .config("spark.sql.shuffle.partitions", "2").getOrCreate())
        cls.spark.sparkContext.setLogLevel("ERROR")
        sp.configure_spark(cls.spark)
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.spark.stop()
        cls.tmp.cleanup()

    def silver(self, lines, **kw):
        # a NEW file every call: Spark reads lazily, so reusing one name lets a later write
        # change what an earlier DataFrame sees
        self.__class__.n_files = getattr(self.__class__, "n_files", 0) + 1
        path = os.path.join(self.tmp.name, f"{self.id()}_{self.n_files}.json")
        with open(path, "w") as f:
            f.write("\n".join(lines))
        return sp.parse_sysmon(sp.load_bronze(self.spark, path), **kw)

    # ---------------------------------------------------------- parsing
    def test_dns_answers_are_cleaned_to_plain_ips(self):
        df = self.silver([ev22(1, "x.com", "::ffff:1.2.3.4;::ffff:5.6.7.8;")])
        self.assertEqual(df.first().query_ips, ["1.2.3.4", "5.6.7.8"])

    def test_cname_text_in_answers_is_dropped(self):
        df = self.silver([ev22(1, "x.com", "type:  5 cdn.example.com;::ffff:9.9.9.9;")])
        self.assertEqual(df.first().query_ips, ["9.9.9.9"])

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

    # ---------------------------------------------------------- detection
    def test_detects_word_lookup_with_context_and_connection(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;"), ev3(3, "1.2.3.4")])
        rows = sp.detect_office_dns(df).collect()
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r.query_name, r.proc_user, r.parent_image, r.matched_by),
                         ("evil.example", "LAB\\Administrator", "C:\\Windows\\explorer.exe", "image"))
        self.assertTrue(r.connected)
        self.assertEqual(r.sha256, "DDEEFF0011")

    def test_allowlisted_microsoft_domain_is_ignored(self):
        df = self.silver([ev1(1), ev22(2, "ECS.Office.com"), ev22(3, "office.com")])
        self.assertEqual(sp.detect_office_dns(df).count(), 0)

    def test_lookalike_domain_is_not_allowlisted(self):
        # ends with 'office.com' but is not a sub-domain of it
        df = self.silver([ev1(1), ev22(2, "notoffice.com"), ev22(3, "office.com.evil.example")])
        self.assertEqual(sp.detect_office_dns(df).count(), 2)

    def test_non_office_program_is_ignored(self):
        chrome = "C:\\Program Files\\Google\\Chrome\\chrome.exe"
        df = self.silver([ev22(1, "evil.example", image=chrome, guid="{B}")])
        self.assertEqual(sp.detect_office_dns(df).count(), 0)

    def test_renamed_office_binary_is_caught_by_original_filename(self):
        odd = "C:\\Temp\\notes.exe"
        df = self.silver([ev1(1, image=odd, orig="WINWORD.EXE"), ev22(2, "evil.example", image=odd)])
        rows = sp.detect_office_dns(df).collect()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].matched_by, "original_file_name")

    def test_late_connection_is_not_counted(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", t="2023-01-27 11:30:14.000"),
                          ev3(3, "1.2.3.4", t="2023-01-27 11:40:00.000")])  # 10 minutes later
        self.assertFalse(sp.detect_office_dns(df).first().connected)
        self.assertTrue(sp.detect_office_dns(df, window_seconds=3600).first().connected)

    def test_connection_to_a_different_ip_is_not_counted(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;"), ev3(3, "8.8.8.8")])
        self.assertFalse(sp.detect_office_dns(df).first().connected)

    def test_missing_process_start_event_still_alerts_with_blank_context(self):
        df = self.silver([ev22(1, "evil.example")])
        r = sp.detect_office_dns(df).first()
        self.assertIsNone(r.proc_user)
        self.assertEqual(r.query_name, "evil.example")

    # ---------------------------------------------------------- Part 2 edge cases
    def test_dest_port_comes_from_the_earliest_connection(self):
        late = json.loads(ev3(3, "1.2.3.4", t="2023-01-27 11:30:20.000"))     # port 443, later
        early = json.loads(ev3(4, "1.2.3.4", t="2023-01-27 11:30:15.000"))
        raw = json.loads(early["_raw"]); raw["DestinationPort"] = "8443"; early["_raw"] = json.dumps(raw)
        df = self.silver([ev1(1), ev22(2, "evil.example"), json.dumps(late), json.dumps(early)])
        r = sp.detect_office_dns(df).first()
        self.assertEqual((r.connections_after_lookup, r.dest_port), (2, 8443))

    def test_seconds_after_open_and_record_id(self):
        df = self.silver([ev1(1, t="2023-01-27 11:30:11.000"), ev22(2, "evil.example", t="2023-01-27 11:30:14.500")])
        r = sp.detect_office_dns(df).first()
        self.assertEqual((r.seconds_after_open, r.event_record_id), (3.5, "2"))

    def test_seconds_after_open_is_null_without_process_start(self):
        self.assertIsNone(sp.detect_office_dns(self.silver([ev22(1, "evil.example")])).first().seconds_after_open)

    def test_connection_exactly_at_window_end_counts_but_not_after(self):
        lookup = ev22(2, "evil.example", "::ffff:1.2.3.4;", t="2023-01-27 11:30:14.000")
        at_end = self.silver([ev1(1), lookup, ev3(3, "1.2.3.4", t="2023-01-27 11:31:14.000")])   # +60.000 s
        too_late = self.silver([ev1(1), lookup, ev3(3, "1.2.3.4", t="2023-01-27 11:31:14.001")])  # +60.001 s
        self.assertTrue(sp.detect_office_dns(at_end).first().connected)
        self.assertFalse(sp.detect_office_dns(too_late).first().connected)

    def test_connection_before_the_lookup_is_not_counted(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;", t="2023-01-27 11:30:14.000"),
                          ev3(3, "1.2.3.4", t="2023-01-27 11:30:13.999")])
        self.assertFalse(sp.detect_office_dns(df).first().connected)

    def test_ipv6_answer_is_matched(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", "2606:4700::6810:3630;"), ev3(3, "2606:4700::6810:3630")])
        self.assertTrue(sp.detect_office_dns(df).first().connected)

    def test_cname_only_answer_cannot_prove_a_connection(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", "type:  5 cdn.example.net;"), ev3(3, "1.2.3.4")])
        r = sp.detect_office_dns(df).first()
        self.assertEqual((r.query_ips, r.connected), ([], False))

    def test_same_guid_on_another_host_is_not_joined(self):
        other = json.loads(ev3(3, "1.2.3.4")); other["Computer"] = "host2"
        df = self.silver([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;"), json.dumps(other)])
        self.assertFalse(sp.detect_office_dns(df).first().connected)

    def test_trailing_dot_microsoft_domain_is_flagged_not_missed(self):
        # 'ecs.office.com.' is not matched by the allowlist: a false positive, never a missed attack
        df = self.silver([ev1(1), ev22(2, "ecs.office.com.")])
        self.assertEqual(sp.detect_office_dns(df).count(), 1)

    def test_missing_domain_is_flagged_not_silently_dropped(self):
        # NOT(NULL) is NULL and a filter drops NULL rows, so a lookup with no QueryName would vanish
        raw = {"EventRecordID": "2", "UtcTime": "2023-01-27 11:30:14.000", "ProcessGuid": GUID, "Image": WORD}
        self.assertEqual(sp.detect_office_dns(self.silver([ev1(1), line(22, raw)])).count(), 1)

    def test_real_sample_seconds_after_open(self):
        if not os.path.exists(REAL_DATA):
            self.skipTest("sample data file not present")
        r = sp.detect_office_dns(sp.parse_sysmon(sp.load_bronze(self.spark, REAL_DATA))).first()
        self.assertEqual((r.seconds_after_open, r.dest_port, r.event_record_id), (2.668, 443, "342184"))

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

    def test_inbound_connection_does_not_count_as_proof(self):
        df = self.silver([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;"),
                          ev3(3, "1.2.3.4", initiated="false")])
        self.assertFalse(sp.detect_office_dns(df).first().connected)

    def test_alert_carries_process_id_and_logon_id(self):
        df = self.silver([ev1(1), ev22(2, "evil.example")])
        self.assertIsNotNone(sp.detect_office_dns(df).first().logon_id)

    # ---------------------------------------------------------- real data
    @unittest.skipUnless(os.path.exists(REAL_DATA), "sample data file not present")
    def test_real_sample_file_end_to_end(self):
        df = sp.parse_sysmon(sp.load_bronze(self.spark, REAL_DATA))
        rep = sp.validate_silver(df, strict=True)
        self.assertEqual(rep["rows"], 28017)
        rows = sp.detect_office_dns(df).collect()
        self.assertEqual([r.query_name for r in rows], ["www.mediafire.com"])
        self.assertTrue(rows[0].connected)
        self.assertEqual(rows[0].proc_user, "WIN-HOST-CTUS-A\\Administrator")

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
