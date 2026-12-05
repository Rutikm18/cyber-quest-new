"""Reusable Sysmon-via-Cribl pipeline: bronze -> silver -> validate -> detect.

Layers
  bronze  load_bronze()        raw lines, untouched, plus lineage columns
  silver  parse_sysmon()       parsed + cleaned columns (config-driven)
  check   validate_silver()    data-quality report (optionally stops the run)
  detect  detect_office_dns()  Office app -> DNS lookup to a non-allowlisted domain

To support a new field, add ONE line to RAW_FIELD_MAP. Nothing else changes.
Scope: Sysmon only. A different log type needs its own field maps.
"""
import os
import time

from pyspark.sql import functions as F
from pyspark.sql.types import StructType, StructField, StringType

# ------------------------------------------------------------------ 1. CONFIG
OUTER_FIELD_MAP = {            # top-level Cribl field -> silver column
    "Computer": "computer", "User": "user",
    "EventCode": "event_code", "Description": "description",
}
RAW_FIELD_MAP = {              # field inside _raw     -> silver column
    "EventRecordID": "event_record_id", "UtcTime": "utc_time_str",
    "ProcessGuid": "process_guid", "ParentProcessGuid": "parent_process_guid",
    "Image": "image", "ParentImage": "parent_image",
    "CommandLine": "command_line", "ParentCommandLine": "parent_command_line",
    "OriginalFileName": "original_file_name", "Hashes": "hashes",
    "CurrentDirectory": "current_directory", "IntegrityLevel": "integrity_level",
    "QueryName": "query_name", "QueryResults": "query_results", "QueryStatus": "query_status",
    "DestinationIp": "dest_ip", "DestinationHostname": "dest_hostname", "DestinationPort": "dest_port",
    "TargetFilename": "target_filename",
    # Tier A: connection direction, sessions, process ids, sensor rule tag
    "RuleName": "rule_name", "LogonId": "logon_id",
    "ProcessId": "process_id", "ParentProcessId": "parent_process_id",  # NOT ProcessID (= the logging service)
    "Initiated": "initiated", "Protocol": "protocol", "SourceIp": "src_ip", "SourcePort": "src_port",
    # Tier B: process access (10), registry (13), image load (7), pipes (17/18)
    "SourceImage": "source_image", "TargetImage": "target_image", "GrantedAccess": "granted_access",
    "SourceProcessGUID": "source_process_guid", "TargetProcessGUID": "target_process_guid",
    "TargetObject": "target_object", "Details": "details",
    "ImageLoaded": "image_loaded", "Signed": "signed", "SignatureStatus": "signature_status",
    "PipeName": "pipe_name",
}
KNOWN_EVENT_CODES = {1, 2, 3, 7, 10, 11, 12, 13, 17, 18, 22, 23}
# Fields that must exist for each event type; otherwise the feed has changed.
EXPECTED_FIELDS = {
    1: ["process_guid", "image", "command_line", "logon_id", "process_id", "parent_process_id"],
    3: ["process_guid", "dest_ip", "initiated", "protocol", "src_ip"],
    7: ["image_loaded", "signed", "signature_status"],
    10: ["source_image", "target_image", "granted_access", "source_process_guid", "target_process_guid"],
    11: ["target_filename"],
    13: ["target_object", "details"],
    17: ["pipe_name"],
    18: ["pipe_name"],
    22: ["process_guid", "image", "query_name"],
}
OFFICE_APPS = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
               "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe"]
# Suffix allowlist. Review it: user-content services (sharepoint, onedrive,
# blob storage) are NOT here on purpose, because attackers host files there.
ALLOW_SUFFIXES = ["office.com", "office.net", "microsoft.com", "microsoftonline.com"]


class DataQualityError(Exception):
    """Raised by validate_silver(strict=True) when the data looks wrong."""


# ------------------------------------------------------------------ 2. SETUP + BRONZE
def configure_spark(spark):
    """Make every timestamp UTC, everywhere, and column names case-sensitive.

    Two places convert times, and both must be UTC:
      1. Spark's session timezone  -> what .show() and SQL print
      2. The Python process timezone -> what .collect(), .first(), .toPandas() return
    Without (2), a laptop in IST shows 17:00 for an event logged at 11:30 UTC.
    Side effect: this sets the whole Python process to UTC (os.environ["TZ"]).
    """
    spark.conf.set("spark.sql.session.timeZone", "UTC")
    spark.conf.set("spark.sql.caseSensitive", True)
    os.environ["TZ"] = "UTC"
    if hasattr(time, "tzset"):  # not available on Windows
        time.tzset()
    return spark


def ensure_columns(df, names):
    """Add any missing column as null so a changed feed does not crash the job.
    This HIDES drift, so always read validate_silver() output too."""
    for n in names:
        if n not in df.columns:
            df = df.withColumn(n, F.lit(None).cast("string"))
    return df


def load_bronze(spark, path):
    """Read raw JSON lines. Keep them raw; only add lineage columns."""
    df = (spark.read.option("mode", "PERMISSIVE")
                    .option("columnNameOfCorruptRecord", "_corrupt_record")
                    .json(path))
    df = ensure_columns(df, ["_raw", "_corrupt_record"])
    return (df.withColumn("_source_file", F.lit(path))
              .withColumn("_ingest_ts", F.current_timestamp()))


# ------------------------------------------------------------------ 3. SILVER
def _xml_unescape(c):
    for a, b in [("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&")]:
        c = F.regexp_replace(c, a, b)
    return c


def parse_sysmon(bronze, raw_map=RAW_FIELD_MAP, outer_map=OUTER_FIELD_MAP, dedupe=False):
    df = ensure_columns(bronze, list(outer_map) + ["_raw", "_time", "_source_file", "_ingest_ts"])
    # "_malformed" receives the original text whenever _raw is not valid JSON
    schema = StructType([StructField(k, StringType()) for k in raw_map]
                        + [StructField("_malformed", StringType())])
    df = df.withColumn("_r", F.from_json("_raw", schema, {"mode": "PERMISSIVE",
                                                          "columnNameOfCorruptRecord": "_malformed"}))
    df = df.select(
        *[F.col(k).alias(v) for k, v in outer_map.items()],
        *[F.col("_r." + k).alias(v) for k, v in raw_map.items()],
        "_raw", "_source_file", "_ingest_ts",
        # _time = when Windows WROTE the event (same as SystemTime, without the stray quotes).
        # Epoch seconds like 1674818387.009 -> round to whole milliseconds -> timestamp.
        F.timestamp_millis(F.round(F.col("_time").cast("double") * 1000).cast("long")).alias("logged_time"),
        (F.col("_raw").isNull() | F.col("_r._malformed").isNotNull()).alias("parse_failed"),
    )
    df = (df.withColumn("event_code", F.col("event_code").cast("int"))
            .withColumn("event_time", F.to_timestamp("utc_time_str")))
    # real types instead of text, so comparisons and joins are safe
    for c in ["initiated", "signed"]:
        df = df.withColumn(c, F.col(c).cast("boolean"))
    for c in ["src_port", "dest_port", "process_id", "parent_process_id"]:
        df = df.withColumn(c, F.col(c).cast("int"))
    # XML entities such as &lt;unknown process&gt; in path-like fields
    for c in ["image", "parent_image", "command_line", "parent_command_line", "target_filename",
              "source_image", "target_image", "image_loaded"]:
        df = df.withColumn(c, _xml_unescape(F.col(c)))
    df = df.withColumn("is_unknown_process", F.col("image") == "<unknown process>")
    # split the Hashes blob; "" -> null
    for name, rx in [("md5", r"MD5=([0-9A-Fa-f]+)"), ("sha256", r"SHA256=([0-9A-Fa-f]+)"),
                     ("imphash", r"IMPHASH=([0-9A-Fa-f]+)")]:
        v = F.regexp_extract("hashes", rx, 1)
        df = df.withColumn(name, F.when(v == "", None).otherwise(v))
    # DNS answers '::ffff:1.2.3.4;::ffff:5.6.7.8;' -> ['1.2.3.4','5.6.7.8'].
    # Keep only IP-looking tokens, so CNAME text like 'type:  5 a.b.com' is dropped.
    ips = F.transform(F.split("query_results", ";"), lambda x: F.regexp_replace(x, r"^::ffff:", ""))
    df = df.withColumn("query_ips", F.filter(ips, lambda x: x.rlike(r"^[0-9a-fA-F:.]+$")))
    # lower-case helpers: Windows names are not case-consistent
    df = (df.withColumn("image_lc", F.lower("image"))
            .withColumn("image_name", F.element_at(F.split(F.lower("image"), r"\\"), -1))
            .withColumn("query_name_lc", F.lower("query_name")))
    df = df.drop("hashes")
    if dedupe:  # rows with no record id (corrupt lines) are kept, never merged
        keyed = df.filter("event_record_id IS NOT NULL").dropDuplicates(
            ["computer", "event_record_id", "event_code"])
        df = df.filter("event_record_id IS NULL").unionByName(keyed)
    return df


# ------------------------------------------------------------------ 4. VALIDATE
def validate_silver(df, expected_fields=EXPECTED_FIELDS, known=KNOWN_EVENT_CODES, strict=False):
    """Return a report dict. With strict=True, raise DataQualityError on any problem."""
    rep = {"rows": df.count(), "problems": []}

    def check(label, n):
        rep[label] = n
        if n:
            rep["problems"].append(f"{label}: {n}")

    check("parse_failed", df.filter("parse_failed").count())
    check("null_event_time", df.filter("event_time IS NULL").count())
    check("null_logged_time", df.filter("logged_time IS NULL").count())
    check("logged_before_event", df.filter("logged_time < event_time").count())  # clock sanity
    check("null_event_code", df.filter("event_code IS NULL").count())
    check("unknown_event_codes", df.filter(~F.col("event_code").isin(*known)).count())
    keyed = df.filter("event_record_id IS NOT NULL")
    check("duplicate_records", keyed.count() - keyed.dropDuplicates(
        ["computer", "event_record_id", "event_code"]).count())
    for code, cols in expected_fields.items():
        missing = F.lit(False)
        for c in cols:
            missing = missing | F.col(c).isNull()
        check(f"event_{code}_missing_fields", df.filter((F.col("event_code") == code) & missing).count())
    if strict and rep["problems"]:
        raise DataQualityError("; ".join(rep["problems"]))
    return rep


# ------------------------------------------------------------------ 5. DETECT
def detect_office_dns(silver, office_apps=OFFICE_APPS, allow_suffixes=ALLOW_SUFFIXES,
                      window_seconds=60):
    """Office app resolves a domain that is not allowlisted.

    - Office app is matched by program path OR by the OriginalFileName recorded
      at process start (Event 1), so a renamed binary is still caught.
    - Allowlist matches the domain itself or a true sub-domain ('.office.com'),
      so 'notoffice.com' is NOT treated as allowed.
    - 'connected' = the process opened an OUTBOUND connection (Event 3, Initiated=true)
      to one of the resolved IPs within `window_seconds` after the lookup.
    """
    apps = [a.lower() for a in office_apps]
    name = F.coalesce(F.col("query_name_lc"), F.lit(""))
    allowed = F.lit(False)
    for s in allow_suffixes:
        allowed = allowed | (name == s) | name.endswith("." + s)

    dns = (silver.filter((F.col("event_code") == 22) & ~allowed)
                 .select("computer", "event_record_id", "process_guid", "process_id", "event_time",
                         "image", "image_name", "query_name", "query_ips")
                 .withColumn("dns_id", F.monotonically_increasing_id()))
    proc = (silver.filter(F.col("event_code") == 1).dropDuplicates(["computer", "process_guid"])
                  .select("computer", "process_guid", F.col("event_time").alias("proc_start_time"),
                          F.col("user").alias("proc_user"),
                          F.lower("original_file_name").alias("orig_name"), "logon_id",
                          "command_line", "parent_image", "parent_command_line",
                          "sha256", "current_directory", "integrity_level"))
    net = (silver.filter((F.col("event_code") == 3) & (F.col("initiated") == True))  # noqa: E712
                 .select(F.col("computer").alias("n_computer"), F.col("process_guid").alias("n_guid"),
                         F.col("dest_ip").alias("n_ip"), F.col("dest_port").alias("n_port"),
                         F.col("event_time").alias("net_time")))

    j = dns.join(proc, ["computer", "process_guid"], "left")
    by_path = F.col("image_name").isin(apps)
    by_orig = F.col("orig_name").isin(apps)
    j = (j.filter(by_path | by_orig)
          .withColumn("matched_by", F.when(by_path, "image").otherwise("original_file_name"))
          # how long after the Office program started did it make this lookup? (null if no Event 1)
          .withColumn("seconds_after_open", F.round(
              F.expr("(unix_millis(event_time) - unix_millis(proc_start_time)) / 1000.0"), 3)
              .cast("double")))   # plain number (the division gives a DECIMAL)
    j = j.join(net, (j.computer == net.n_computer) & (j.process_guid == net.n_guid)
                    & F.expr("array_contains(query_ips, n_ip)")
                    & (net.net_time >= j.event_time)
                    & F.expr(f"net_time <= event_time + INTERVAL {int(window_seconds)} SECONDS"),
               "left")
    keep = ["event_time", "computer", "event_record_id", "proc_user", "logon_id", "process_id", "image",
            "matched_by", "proc_start_time", "seconds_after_open",
            "query_name", "query_ips",
            "command_line", "parent_image", "parent_command_line", "sha256",
            "current_directory", "integrity_level"]
    return (j.groupBy("dns_id")
             .agg(*[F.first(c).alias(c) for c in keep],
                  F.count("n_ip").alias("connections_after_lookup"),
                  F.min("net_time").alias("first_connection"),
                  F.min_by("n_port", "net_time").alias("dest_port"))  # port of the EARLIEST connection
             .withColumn("connected", F.col("connections_after_lookup") > 0)
             .drop("dns_id").orderBy("event_time"))
