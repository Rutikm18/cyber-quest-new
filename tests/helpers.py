"""Shared test helpers: one Spark setup and fake Sysmon log lines, used by every test file."""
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


def ev22(rec, domain, answers="::ffff:1.2.3.4;", guid=GUID, image=WORD, t="2023-01-27 11:30:14.000", status="0"):
    return line(22, {"EventRecordID": str(rec), "UtcTime": t, "ProcessGuid": guid, "Image": image,
                     "QueryName": domain, "QueryResults": answers, "QueryStatus": status})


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



class SparkTestCase(unittest.TestCase):
    """One local Spark session per test class, plus silver(lines): fake lines -> parsed silver."""

    @classmethod
    def setUpClass(cls):
        cls.spark = (SparkSession.builder.master("local[2]").appName(cls.__name__)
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
