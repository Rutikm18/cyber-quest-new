"""Use-case library: detections and hunts stored as files, run by one loader.

    detections/*.toml   rules that create ALERTS (same output columns, tested, reviewed)
    hunts/*.toml        analytics queries for exploring (any output shape, optional params)
    lookups/*.txt       shared lists (one value per line, '#' = comment) -> view lkp_<name>

The files hold DATA (SQL + metadata). This module is the only CODE, and it's tested once.
Needs Python 3.11+ (tomllib is in the standard library from 3.11).
"""
import datetime
import json
import os
import re
import tomllib
from functools import reduce

import pyspark.sql.functions as F

# Folders next to THIS file, so the notebook works from any working folder
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DETECTIONS_DIR = os.path.join(BASE_DIR, "detections")
HUNTS_DIR = os.path.join(BASE_DIR, "hunts")
LOOKUPS_DIR = os.path.join(BASE_DIR, "lookups")

ALERT_COLUMNS = ["event_time", "computer", "event_record_id", "process_guid", "user", "image",
                 "command_line", "evidence", "confirmed"]
SEVERITIES = {"low", "medium", "high"}
STATUSES = {"experimental", "production", "deprecated"}
REQUIRED = {
    "detection": {"id", "title", "version", "status", "severity", "attack", "description",
                  "expected_on_sample", "query"},
    "hunt": {"id", "title", "version", "description", "query"},
}
PARAM = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)")   # :name, but not '::ffff' or 'a:b'


class UseCaseError(Exception):
    """A use-case file is wrong (missing field, bad value, unknown parameter...)."""


# ------------------------------------------------------------------ loading + checks
def _sql_without_strings(sql):
    return re.sub(r"'[^']*'", "''", sql)           # ignore ':' inside string literals


def load_folder(folder, kind):
    """Read every *.toml in `folder`, check it, return a list of dicts (sorted by file name)."""
    items, seen = [], set()
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".toml"):
            continue
        path = os.path.join(folder, name)
        with open(path, "rb") as f:
            try:
                uc = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                raise UseCaseError(f"{name}: not valid TOML: {e}") from e
        missing = REQUIRED[kind] - uc.keys()
        if missing:
            raise UseCaseError(f"{name}: missing {sorted(missing)}")
        if uc["id"] != name[:-5]:
            raise UseCaseError(f"{name}: id '{uc['id']}' must equal the file name")
        if uc["id"] in seen:
            raise UseCaseError(f"{name}: duplicate id")
        seen.add(uc["id"])
        if kind == "detection":
            if uc["severity"] not in SEVERITIES:
                raise UseCaseError(f"{name}: severity must be one of {sorted(SEVERITIES)}")
            if uc["status"] not in STATUSES:
                raise UseCaseError(f"{name}: status must be one of {sorted(STATUSES)}")
        used = set(PARAM.findall(_sql_without_strings(uc["query"]["sql"])))
        declared = set(uc.get("params", {}))
        if used - declared:
            raise UseCaseError(f"{name}: parameter(s) {sorted(used - declared)} used but not in [params]")
        uc["_file"] = path
        items.append(uc)
    return items


def _merge_params(uc, overrides):
    params = dict(uc.get("params", {}))
    unknown = set(overrides or {}) - params.keys()
    if unknown:
        raise UseCaseError(f"{uc['id']}: unknown parameter(s) {sorted(unknown)}; allowed {sorted(params)}")
    params.update(overrides or {})
    return params


def catalog(spark, detections_dir=DETECTIONS_DIR, hunts_dir=HUNTS_DIR):
    """One table of every use case: what exists, its status, and the inputs it takes."""
    rows = []
    for kind, folder in (("detection", detections_dir), ("hunt", hunts_dir)):
        for uc in load_folder(folder, kind):
            rows.append((kind, uc["id"], uc["title"], uc.get("status", "-"), uc.get("severity", "-"),
                         ", ".join(uc.get("attack", [])), json.dumps(uc.get("params", {})), uc["version"]))
    return spark.createDataFrame(rows, "kind STRING, id STRING, title STRING, status STRING, severity STRING, "
                                       "attack STRING, params STRING, version INT")


# ------------------------------------------------------------------ shared building blocks
def register_building_blocks(spark, silver, lookups_dir=LOOKUPS_DIR):
    """Views every use case can use, so each query stays short:
    sysmon_silver, lkp_<file name> (one column: value), proc_start (one row per process),
    net_out (outbound Event 3). Every lookup view has the SAME column name, `value`: replacing a
    view with different columns breaks the views built on it."""
    silver.createOrReplaceTempView("sysmon_silver")
    for name in sorted(os.listdir(lookups_dir)):
        if name.endswith(".txt"):
            with open(os.path.join(lookups_dir, name)) as f:   # Python, not Spark CSV: no escape surprises
                values = [ln.strip().lower() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
            spark.createDataFrame([(v,) for v in values], "value STRING") \
                 .createOrReplaceTempView("lkp_" + name[:-4])
    spark.sql("""
        CREATE OR REPLACE TEMP VIEW proc_start AS
        SELECT computer, process_guid, event_time AS proc_start_time, user, command_line,
               parent_image, sha256, lower(original_file_name) AS original_file_name_lc
        FROM (SELECT *, row_number() OVER (PARTITION BY computer, process_guid
                                           ORDER BY event_time, event_record_id) AS rn
              FROM sysmon_silver WHERE event_code = 1)
        WHERE rn = 1""")
    spark.sql("""
        CREATE OR REPLACE TEMP VIEW net_out AS
        SELECT computer, process_guid, event_time, dest_ip, dest_port
        FROM sysmon_silver WHERE event_code = 3 AND initiated = true""")


# ------------------------------------------------------------------ detections
def run_detection(spark, uc, params=None):
    df = spark.sql(uc["query"]["sql"], args=_merge_params(uc, params))
    if df.columns != ALERT_COLUMNS:
        raise UseCaseError(f"{uc['id']}: returns {df.columns}, must return {ALERT_COLUMNS}")
    return df.select(F.lit(uc["id"]).alias("rule_id"), F.lit(uc["version"]).alias("rule_version"),
                     F.lit(uc["title"]).alias("title"), F.lit(uc["severity"]).alias("severity"),
                     F.array(*[F.lit(a) for a in uc["attack"]]).alias("attack"),
                     F.lit(uc["status"]).alias("status"), *ALERT_COLUMNS)


def run_detections(spark, folder=DETECTIONS_DIR, include_experimental=True, strict=False):
    """Run every active detection. One broken rule does not stop the others (strict=False):
    it is reported in `errors`. Tests use strict=True so a broken rule fails loudly."""
    alerts, errors = [], []
    for uc in load_folder(folder, "detection"):
        if uc["status"] == "deprecated" or (uc["status"] == "experimental" and not include_experimental):
            continue
        try:
            alerts.append(run_detection(spark, uc))
        except Exception as e:          # noqa: BLE001  (report and continue)
            if strict:
                raise
            errors.append({"rule_id": uc["id"], "error": str(e).splitlines()[0][:300]})
    if not alerts:
        return None, errors
    return reduce(lambda a, b: a.unionByName(b), alerts), errors


# ------------------------------------------------------------------ hunts
def run_hunt(spark, hunt_id, params=None, folder=HUNTS_DIR, save_dir=None):
    """Run one hunt. Params go to Spark as real parameters (never pasted into the SQL text).
    save_dir: also store the result (Parquet) + what produced it (meta.json), to reuse later."""
    by_id = {uc["id"]: uc for uc in load_folder(folder, "hunt")}
    if hunt_id not in by_id:
        raise UseCaseError(f"no hunt '{hunt_id}'; have {sorted(by_id)}")
    uc = by_id[hunt_id]
    args = _merge_params(uc, params)
    df = spark.sql(uc["query"]["sql"], args=args)
    if save_dir:
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        out = os.path.join(save_dir, hunt_id, stamp)
        df.write.mode("errorifexists").parquet(os.path.join(out, "data.parquet"))
        meta = {"hunt_id": hunt_id, "version": uc["version"], "params": args, "rows": df.count(),
                "run_at_utc": stamp, "sql": uc["query"]["sql"]}
        with open(os.path.join(out, "meta.json"), "w") as f:
            json.dump(meta, f, indent=2, default=str)
    return df


def load_saved_hunt(spark, hunt_id, save_dir, run=None):
    """Read a stored hunt result back (the latest run unless `run` is given). Returns (df, meta)."""
    runs = sorted(os.listdir(os.path.join(save_dir, hunt_id)))
    if not runs:
        raise UseCaseError(f"no saved runs for '{hunt_id}'")
    out = os.path.join(save_dir, hunt_id, run or runs[-1])
    with open(os.path.join(out, "meta.json")) as f:
        meta = json.load(f)
    return spark.read.parquet(os.path.join(out, "data.parquet")), meta


def save_hunt(hunt_id, title, sql, description="", params=None, folder=HUNTS_DIR):
    """Store a NEW ad-hoc query as a hunt file, so it can be reused (and reviewed in git).
    Never overwrites: to change a hunt, edit its file and raise its version."""
    if not re.fullmatch(r"hunt_[a-z0-9_]+", hunt_id):
        raise UseCaseError("hunt id must look like hunt_some_name (lower-case, digits, _)")
    path = os.path.join(folder, hunt_id + ".toml")
    if os.path.exists(path):
        raise UseCaseError(f"{path} already exists")
    if "'''" in sql:
        raise UseCaseError("the SQL may not contain three single quotes in a row")
    lines = [f"id = {json.dumps(hunt_id)}", f"title = {json.dumps(title)}", "version = 1",
             f"description = {json.dumps(description)}", ""]
    if params:
        lines.append("[params]")
        for k, v in params.items():
            if not isinstance(v, (str, int, float, bool)):
                raise UseCaseError(f"param {k}: only text, numbers or true/false")
            lines.append(f"{k} = {json.dumps(v)}")
        lines.append("")
    lines += ["[query]", "sql = '''", sql.strip("\n"), "'''", ""]
    with open(path, "w") as f:
        f.write("\n".join(lines))
    try:
        load_folder(folder, "hunt")      # re-read: refuse to leave a broken file behind
    except UseCaseError:
        os.remove(path)
        raise
    return path
