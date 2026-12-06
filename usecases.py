"""Use-case library: detection rules and analytics queries stored as files, chosen and run from code.

    detections/*.toml   DETECTION RULES (detection engineering): they create alerts. Every rule returns
                        the same core columns, carries a short ADS write-up, and has a status.
    hunts/*.toml        ANALYTICS queries (hunting, baselines, response pivots): any output shape,
                        optional inputs in [params].
    lookups/*.txt       shared lists (one value per line, '#' = comment) -> view lkp_<file name>
    BUILDING_BLOCKS     shared views (below), written once and used by many files, like Splunk macros

The Office/DNS hypothesis is ONE use case (det_001 plus the hunts it uses). A new use case = a new file.
The files hold DATA (SQL, metadata, docs). This module is the only CODE, and it is tested once.
Reads TOML with tomllib (standard library from Python 3.11); on Python 3.10 it uses the tomli package.

Choose from code:
    catalog(spark)                           what exists
    describe(id) / get_sql(id)               read a use case: its documentation / its SQL
                                             (get_sql also shows a building block, e.g. "dns_lookup")
    run_detection(spark, "det_...")          one rule, with all its columns
    run_detections(spark)                    every 'production' rule -> one alert table
    run_detections(spark, select=[ids])      only these rules (an experimental rule runs when named)
    run_hunt(spark, "hunt_...", {inputs})    one analytics query
    rule_table(spark)                        one row per rule: what its evidence is, its next steps,
                                             its confidence base (Part 3)
"""
import datetime
import json
import os
import re
import textwrap
from functools import reduce

try:
    import tomllib                  # Python 3.11+
except ModuleNotFoundError:         # Python 3.10 (e.g. the devcontainer image): same parser, separate package
    import tomli as tomllib

import pyspark.sql.functions as F

# Folders next to THIS file, so the notebook works from any working folder
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DETECTIONS_DIR = os.path.join(BASE_DIR, "detections")
HUNTS_DIR = os.path.join(BASE_DIR, "hunts")
LOOKUPS_DIR = os.path.join(BASE_DIR, "lookups")

# Every rule returns these columns, so the alerts of all rules fit in ONE table (Part 3).
# A rule may return more columns after them (its own triage details).
ALERT_COLUMNS = ["event_time", "computer", "user", "image", "command_line",
                 "evidence", "confirmed", "process_guid", "event_record_id"]
RULE_INFO = ["rule_id", "rule_version", "title", "severity", "attack", "status"]   # added from the file
SEVERITIES = {"low", "medium", "high"}
STATUSES = {"experimental", "production", "deprecated"}
DEFAULT_STATUSES = ("production",)                  # what runs when nothing is chosen
PREFIX = {"detection": "det_", "hunt": "hunt_"}      # the id says which kind it is
# Optional in a rule file: severity_if_confirmed = "high" raises the severity of an alert whose
# confirmed = true (the same idea as Elastic's severity override from an event field).
# Optional in a rule file: evidence_type = what the `evidence` column holds. Part 3 sends only
# "domain" evidence to threat intel, and files it as the OCSF DNS query of the alert.
EVIDENCE_TYPES = {"domain", "ip_port", "registry", "text"}
DEFAULT_EVIDENCE_TYPE = "text"
# Optional in a rule file: [confidence], how sure an alert of this rule is (Part 3), as points + reasons:
#   base = points for "the rule matched";  [[confidence.points]] when = SQL test on the rule's own
#   columns, points = what it adds, reason = the line the analyst reads. Score = base + points, max 100.
CONFIDENCE_POINTS = "array<struct<points:int, reason:string, source:string>>"
REQUIRED = {
    "detection": {"id", "title", "version", "status", "severity", "attack", "expected_on_sample",
                  "ads", "query"},
    "hunt": {"id", "title", "version", "description", "query"},
}
# Palantir ADS (Alerting and Detection Strategy) headings, short form, in every rule file.
# The ADS heading "Categorization" is the `attack` field.
ADS_FIELDS = ["goal", "strategy", "technical_context", "blind_spots", "false_positives",
              "validation", "priority", "response"]
ATTACK_ID = re.compile(r"T\d{4}(\.\d{3})?")           # T1566 or T1566.001
PARAM = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)")     # :name, but not '::ffff' or 'a:b'


class UseCaseError(Exception):
    """A use-case file or a request is wrong (missing field, unknown id, missing input...)."""


# ------------------------------------------------------------------ loading + checks
def _sql_without_strings(sql):
    return re.sub(r"'[^']*'", "''", sql)           # ignore ':' inside string literals


def _is_text(v):
    """Non-empty text, or a non-empty list of non-empty texts."""
    if isinstance(v, str):
        return bool(v.strip())
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x.strip() for x in v)


def _check_detection(name, uc):
    if uc["severity"] not in SEVERITIES:
        raise UseCaseError(f"{name}: severity must be one of {sorted(SEVERITIES)}")
    if uc["status"] not in STATUSES:
        raise UseCaseError(f"{name}: status must be one of {sorted(STATUSES)}")
    if uc.get("severity_if_confirmed", uc["severity"]) not in SEVERITIES:
        raise UseCaseError(f"{name}: severity_if_confirmed must be one of {sorted(SEVERITIES)}")
    if uc.get("evidence_type", DEFAULT_EVIDENCE_TYPE) not in EVIDENCE_TYPES:
        raise UseCaseError(f"{name}: evidence_type must be one of {sorted(EVIDENCE_TYPES)}")
    attack = uc["attack"]
    if not isinstance(attack, list) or not attack or not all(
            isinstance(a, str) and ATTACK_ID.fullmatch(a) for a in attack):
        raise UseCaseError(f"{name}: attack must be a list of ATT&CK ids like 'T1566.001', got {attack!r}")
    if not isinstance(uc["ads"], dict):
        raise UseCaseError(f"{name}: [ads] must be a table")
    empty = [k for k in ADS_FIELDS if not _is_text(uc["ads"].get(k))]
    if empty:
        raise UseCaseError(f"{name}: [ads] needs text for {empty}")
    if "confidence" in uc:
        _check_confidence(name, uc["confidence"])


def _is_int(v, low, high):
    return isinstance(v, int) and not isinstance(v, bool) and low <= v <= high


def _check_confidence(name, conf):
    """[confidence]: base 0-100; each [[confidence.points]] has a SQL test, 1-100 points and a reason."""
    if not isinstance(conf, dict) or not _is_int(conf.get("base"), 0, 100):
        raise UseCaseError(f"{name}: [confidence] needs base = a whole number 0-100")
    points = conf.get("points", [])
    if not isinstance(points, list):
        raise UseCaseError(f"{name}: confidence.points must be a list of [[confidence.points]] tables")
    for i, p in enumerate(points):
        if not (isinstance(p, dict) and _is_text(p.get("when")) and _is_text(p.get("reason"))
                and _is_int(p.get("points"), 1, 100)):
            raise UseCaseError(f"{name}: confidence.points[{i}] needs when (SQL), points (1-100) and reason")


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
        if not uc["id"].startswith(PREFIX[kind]):
            raise UseCaseError(f"{name}: a {kind} id must start with '{PREFIX[kind]}'")
        if uc["id"] in seen:
            raise UseCaseError(f"{name}: duplicate id")
        seen.add(uc["id"])
        if not isinstance(uc["query"], dict) or not isinstance(uc["query"].get("sql"), str):
            raise UseCaseError(f"{name}: [query] needs sql = '''...'''")
        if kind == "detection":
            _check_detection(name, uc)
        used = set(PARAM.findall(_sql_without_strings(uc["query"]["sql"])))
        declared = set(uc.get("params", {}))
        if used - declared:
            raise UseCaseError(f"{name}: parameter(s) {sorted(used - declared)} used but not in [params]")
        uc["_file"] = path
        items.append(uc)
    return items


def _get(kind, uc_id, folder):
    by_id = {uc["id"]: uc for uc in load_folder(folder, kind)}
    if uc_id not in by_id:
        raise UseCaseError(f"no {kind} '{uc_id}'; have {sorted(by_id)}")
    return by_id[uc_id]


def _find(uc_id, detections_dir=DETECTIONS_DIR, hunts_dir=HUNTS_DIR):
    """(kind, use case) for an id; the prefix says where to look."""
    for kind, folder in (("detection", detections_dir), ("hunt", hunts_dir)):
        if uc_id.startswith(PREFIX[kind]):
            return kind, _get(kind, uc_id, folder)
    raise UseCaseError(f"'{uc_id}': ids start with 'det_' (detection rule) or 'hunt_' (analytics query)")


def _merge_params(uc, overrides):
    """File defaults + the caller's values. An input left empty ("") in the file must be given:
    a pivot run with no value would return nothing, and that looks like "no activity"."""
    params = dict(uc.get("params", {}))
    unknown = set(overrides or {}) - params.keys()
    if unknown:
        raise UseCaseError(f"{uc['id']}: unknown parameter(s) {sorted(unknown)}; allowed {sorted(params)}")
    params.update(overrides or {})
    empty = sorted(k for k, v in params.items() if v == "")
    if empty:
        raise UseCaseError(f"{uc['id']}: give a value for {empty} (empty in the file = required)")
    return params


# ------------------------------------------------------------------ what exists, and what it is
def catalog(spark, detections_dir=DETECTIONS_DIR, hunts_dir=HUNTS_DIR):
    """One table of every use case: what exists, its status, and the inputs it takes."""
    rows = []
    for kind, folder in (("detection", detections_dir), ("hunt", hunts_dir)):
        for uc in load_folder(folder, kind):
            rows.append((kind, uc["id"], uc["title"], uc.get("status", "-"), _severity_text(uc),
                         ", ".join(uc.get("attack", [])), json.dumps(uc.get("params", {})), uc["version"]))
    for name, (title, _sql) in BUILDING_BLOCKS.items():
        rows.append(("building block", name, title, "-", "-", "", "{}", 1))
    return spark.createDataFrame(rows, "kind STRING, id STRING, title STRING, status STRING, severity STRING, "
                                       "attack STRING, params STRING, version INT")


def _block(heading, value):
    if isinstance(value, str):
        return [heading, textwrap.fill(" ".join(value.split()), 100, initial_indent="  ", subsequent_indent="  ")]
    return [heading] + [textwrap.fill(" ".join(v.split()), 100, initial_indent="  - ", subsequent_indent="    ")
                        for v in value]


def _severity_text(uc):
    if "severity" not in uc:
        return "-"
    if "severity_if_confirmed" in uc:
        return f"{uc['severity']} ({uc['severity_if_confirmed']} if confirmed)"
    return uc["severity"]


def describe(uc_id, detections_dir=DETECTIONS_DIR, hunts_dir=HUNTS_DIR):
    """A use case's documentation as text (for a rule: its ADS write-up). Use print(describe(id))."""
    kind, uc = _find(uc_id, detections_dir, hunts_dir)
    inputs = ", ".join(f"{k} = {v!r}" + (" (required)" if v == "" else "")
                       for k, v in uc.get("params", {}).items()) or "none"
    lines = [f"{uc['id']} (version {uc['version']}): {uc['title']}"]
    if kind == "detection":
        lines += [f"Status: {uc['status']} | Severity: {_severity_text(uc)} | ATT&CK: {', '.join(uc['attack'])}",
                  f"Inputs: {inputs} | Alerts expected on the sample: {uc['expected_on_sample']}"]
        for k in ADS_FIELDS:
            lines += _block(k.replace("_", " ").capitalize(), uc["ads"][k])
    else:
        lines += [f"Inputs: {inputs}"] + _block("Description", uc["description"])
    return "\n".join(lines)


def get_sql(uc_id, detections_dir=DETECTIONS_DIR, hunts_dir=HUNTS_DIR):
    """The SQL of a use-case file, or of a building block (e.g. "dns_lookup")."""
    if uc_id in BUILDING_BLOCKS:
        return f"CREATE OR REPLACE TEMP VIEW {uc_id} AS{BUILDING_BLOCKS[uc_id][1].rstrip()}"
    return _find(uc_id, detections_dir, hunts_dir)[1]["query"]["sql"].strip()


# ------------------------------------------------------------------ shared building blocks
# "the domain is on this list": the domain itself or a true sub-domain. Written once, used for each list.
_IN_LIST = ("coalesce(exists({list}.domains, w -> e.query_name_lc = w "
            "OR endswith(e.query_name_lc, concat('.', w))), false)")

# Each piece of logic that several files need is written ONCE here, as a view (the same idea as
# Splunk's macros, e.g. its Office-process macro). Order matters: a view can use the ones above it.
# name: (what it is, SQL)
BUILDING_BLOCKS = {
    "proc_start": ("Process start (Event 1), one row per process", """
SELECT computer, process_guid, event_time AS proc_start_time, user, command_line,
       parent_image, sha256, lower(original_file_name) AS original_file_name_lc,
       image_name, parent_image_name, logon_id, current_directory, integrity_level
FROM (SELECT *, row_number() OVER (PARTITION BY computer, process_guid      -- one row per process,
                                   ORDER BY event_time, event_record_id) AS rn  -- even if Event 1 repeats
      FROM sysmon_silver WHERE event_code = 1)
WHERE rn = 1
"""),
    "net_out": ("Outbound network connection (Event 3, initiated = true)", """
SELECT computer, process_guid, image_name, event_time, dest_ip, dest_port
FROM sysmon_silver
WHERE event_code = 3 AND initiated = true
"""),
    "event_actor": ("Every event + the process that DID it (Event 10 names it in source_*) + is it a "
                    "monitoring agent (full path on lookups/agent_processes.txt)?", """
SELECT e.*,
       coalesce(e.process_guid, e.source_process_guid)                              AS actor_guid,
       coalesce(e.image_name, lower(substring_index(e.source_image, char(92), -1)))  AS actor_name,
       -- the FULL path, not the file name: a program named splunkd.exe in a Temp folder is not an agent.
       -- Tagged, never removed: the analyst decides what to ignore.
       coalesce(lower(coalesce(e.image, e.source_image)) IN (SELECT value FROM lkp_agent_processes), false)
                                                                                     AS is_agent
FROM sysmon_silver e
"""),
    "event_context": ("Every event + who started its process and how (from Event 1)", """
SELECT e.*,
       p.proc_start_time,
       p.user         AS proc_user,
       p.command_line AS proc_command_line,
       p.parent_image AS proc_parent_image,
       p.sha256       AS proc_sha256,
       CAST(round((unix_millis(e.event_time) - unix_millis(p.proc_start_time)) / 1000.0, 3) AS DOUBLE)
                      AS seconds_after_start,
       -- Office app by file name, or by the name compiled into the file (a renamed WINWORD.EXE).
       -- coalesce: a missing value gives false, never NULL (a NULL would be dropped by a filter)
       coalesce(e.image_name IN (SELECT value FROM lkp_office_apps)
                OR p.original_file_name_lc IN (SELECT value FROM lkp_office_apps), false)
                      AS is_office_app
FROM sysmon_silver e
LEFT JOIN proc_start p                    -- LEFT: keep the event when its process start is missing
       ON p.computer = e.computer AND p.process_guid = e.process_guid    -- PIDs are reused; GUIDs are not
"""),
    "dns_lookup": ("DNS lookup (Event 22) + process context + is the domain on the allowlist? "
                   "On the file-sharing list?", """
SELECT e.*,
       -- the domain itself or a TRUE sub-domain ('notoffice.com' is not 'office.com');
       -- coalesce: a missing domain gives false, so it is reported, not silently dropped
       {in_allowed} AS is_allowed_domain,
       {in_file_sharing} AS is_file_sharing_domain
FROM event_context e
CROSS JOIN (SELECT collect_list(value) AS domains FROM lkp_allowed_domains) a        -- each list,
CROSS JOIN (SELECT collect_list(value) AS domains FROM lkp_file_sharing_domains) f   -- as one row
WHERE e.event_code = 22
""".format(in_allowed=_IN_LIST.format(list="a"), in_file_sharing=_IN_LIST.format(list="f"))),
}


def register_building_blocks(spark, silver, lookups_dir=LOOKUPS_DIR):
    """Create the views every use case can use, so each query stays short:
    sysmon_silver, lkp_<file name> (one column: value), then every view in BUILDING_BLOCKS.
    Every lookup view has the SAME column name, `value`: replacing a view with different
    columns breaks the views built on it."""
    silver.createOrReplaceTempView("sysmon_silver")
    for name in sorted(os.listdir(lookups_dir)):
        if name.endswith(".txt"):
            with open(os.path.join(lookups_dir, name)) as f:   # Python, not Spark CSV: no escape surprises
                values = [ln.strip().lower() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
            spark.createDataFrame([(v,) for v in values], "value STRING") \
                 .createOrReplaceTempView("lkp_" + name[:-4])
    for name in BUILDING_BLOCKS:
        spark.sql(get_sql(name))


# ------------------------------------------------------------------ detection rules
def _run_rule(spark, rule, params=None):
    """Run one rule: rule info + the core alert columns + the rule's own extra columns.
    Returns (dataframe, names of the extra columns)."""
    df = spark.sql(rule["query"]["sql"], args=_merge_params(rule, params))
    missing = [c for c in ALERT_COLUMNS if c not in df.columns]
    if missing:
        raise UseCaseError(f"{rule['id']}: missing alert column(s) {missing}; every rule must return {ALERT_COLUMNS}")
    extras = [c for c in df.columns if c not in ALERT_COLUMNS]
    # 'details' and 'confidence_points' are added by run_detections() after the rule runs; a rule
    # must not emit either as an extra column, or it would collide in the one alert table.
    clash = [c for c in extras if c in RULE_INFO + ["details", "confidence_points"]]
    if clash:
        raise UseCaseError(f"{rule['id']}: column name(s) {clash} are reserved")
    severity = F.lit(rule["severity"])
    if "severity_if_confirmed" in rule:      # NULL or false confirmed keeps the base severity
        severity = F.when(F.col("confirmed"), F.lit(rule["severity_if_confirmed"])).otherwise(severity)
    info = [F.lit(rule["id"]).alias("rule_id"), F.lit(rule["version"]).alias("rule_version"),
            F.lit(rule["title"]).alias("title"), severity.alias("severity"),
            F.array(*[F.lit(a) for a in rule["attack"]]).alias("attack"),
            F.lit(rule["status"]).alias("status")]
    return df.select(*info, *ALERT_COLUMNS, *extras), extras


def _confidence_points(rule):
    """The [[confidence.points]] whose SQL test is true for this alert. NULL counts as false."""
    earned = [F.when(F.coalesce(F.expr(p["when"]), F.lit(False)),
                     F.struct(F.lit(p["points"]).alias("points"), F.lit(p["reason"]).alias("reason"),
                              F.lit("rule").alias("source")))
              for p in rule.get("confidence", {}).get("points", [])]
    return F.filter(F.array(*earned), lambda p: p.isNotNull()).cast(CONFIDENCE_POINTS)


def run_detection(spark, rule_id, params=None, folder=DETECTIONS_DIR):
    """Run ONE rule by id, with all its columns. Runs whatever its status (you named it),
    except 'deprecated'. params: change an input of the rule, e.g. {"window_seconds": 30}."""
    rule = _get("detection", rule_id, folder)
    if rule["status"] == "deprecated":
        raise UseCaseError(f"{rule_id} is deprecated and cannot run")
    return _run_rule(spark, rule, params)[0]


def run_detections(spark, select=None, statuses=None, folder=DETECTIONS_DIR, strict=False):
    """Run many rules and return ONE alert table: (alerts, errors).

    Choose the rules in one of two ways (not both):
      select=["det_...", ...]   exactly these rules; an experimental rule runs because you named it
      statuses=(...)            every rule with one of these statuses; default ("production",)
    A deprecated rule never runs.
    Columns: rule info + the core alert columns + `details` (the rule's own extra columns as JSON
    text, so rules with different extra columns still fit one table) + `confidence_points` (the
    [confidence] points this alert earned, with their reasons: tested here, where the rule's own
    columns still exist).
    A rule that fails is listed in `errors` and the others still run (strict=True: stop instead)."""
    if select is not None and statuses is not None:
        raise UseCaseError("choose rules with select= or statuses=, not both")
    rules = load_folder(folder, "detection")
    if select is not None:
        select = [select] if isinstance(select, str) else list(select)
        by_id = {r["id"]: r for r in rules}
        unknown = [s for s in select if s not in by_id]
        if unknown:
            raise UseCaseError(f"unknown rule id(s) {unknown}; have {sorted(by_id)}")
        chosen = [by_id[s] for s in dict.fromkeys(select)]          # keep the order, drop repeats
        deprecated = [r["id"] for r in chosen if r["status"] == "deprecated"]
        if deprecated:
            raise UseCaseError(f"deprecated rule(s) {deprecated} cannot run")
    else:
        statuses = set(DEFAULT_STATUSES if statuses is None else statuses)
        runnable = STATUSES - {"deprecated"}
        if not statuses or statuses - runnable:
            raise UseCaseError(f"statuses must be some of {sorted(runnable)}, got {sorted(statuses)}")
        chosen = [r for r in rules if r["status"] in statuses]
    alerts, errors = [], []
    for rule in chosen:
        try:
            df, extras = _run_rule(spark, rule)
            details = F.to_json(F.struct(*extras)) if extras else F.lit(None).cast("string")
            alerts.append(df.select(*RULE_INFO, *ALERT_COLUMNS, details.alias("details"),
                                    _confidence_points(rule).alias("confidence_points")))
        except Exception as e:          # noqa: BLE001  (report and continue)
            if strict:
                raise
            first_line = (str(e).strip().splitlines() or [type(e).__name__])[0]
            errors.append({"rule_id": rule["id"], "error": first_line[:300]})
    if not alerts:
        return None, errors
    return reduce(lambda a, b: a.unionByName(b), alerts), errors


def rule_table(spark, folder=DETECTIONS_DIR):
    """One row per rule file, for packaging alerts (Part 3): rule_id, evidence_type,
    goal (what the rule looks for), response (the analyst's next steps) and confidence_base
    (NULL when the rule has no [confidence]: its alerts get confidence Unknown), read from the file."""
    rows = [(r["id"], r.get("evidence_type", DEFAULT_EVIDENCE_TYPE), r["ads"]["goal"],
             r["ads"]["response"] if isinstance(r["ads"]["response"], list) else [r["ads"]["response"]],
             r.get("confidence", {}).get("base"))
            for r in load_folder(folder, "detection")]
    return spark.createDataFrame(rows, "rule_id string, evidence_type string, goal string, "
                                       "response array<string>, confidence_base int")


# ------------------------------------------------------------------ analytics (hunts)
def run_hunt(spark, hunt_id, params=None, folder=HUNTS_DIR, save_dir=None):
    """Run one analytics query. Inputs go to Spark as real parameters (never pasted into the SQL text).
    save_dir: also store the result (Parquet) + what produced it (meta.json), to reuse later."""
    uc = _get("hunt", hunt_id, folder)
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
