"""Part 3: normalize to OCSF, package alerts, enrich them with threat intel.

    register_ocsf_dns_activity(spark)       view ocsf_dns_activity: every DNS lookup (Sysmon Event 22)
                                            as an OCSF DNS Activity event (class 4003)
    package_alerts(spark, alerts)           the rows of run_detections() as OCSF Detection Findings
                                            (class 2004): one alert row per detection, with a
                                            confidence score (points + reasons, see below)
    domains_to_check(findings)              the domains in the alerts (only "domain" evidence)
    lookup_domains(domains)                 what URLhaus knows about each domain (key: URLHAUS_AUTH_KEY)
    add_threat_intel(spark, findings, ti)   put those answers on the alerts (OCSF enrichments) and
                                            add their points to the confidence score
    register_alert_table(spark, findings)   views: alert (OCSF) and alert_flat (one flat row per alert)

Why OCSF: an open, vendor-neutral schema (Linux Foundation; used by AWS Security Lake and Splunk).
One framework for the events (DNS Activity) and the alerts (Detection Finding). Class ids, field names
and enum values are checked against the schema files of OCSF 1.10.0.
Why Python here, when the rules are SQL files: this mapping is code, written once for every rule.

Confidence score (0-100): how sure we are that the alert is real. Severity (from the rule) says how
bad; confidence says how sure. Score = the rule's base + the points the alert earned, max 100. Each
point comes with a reason, so the analyst sees why. The same idea as Splunk's risk-based alerting:
a base score plus additions. Two kinds of points:
    rule points     [confidence] in the rule file, tested on the rule's own columns (usecases.py)
    threat intel    a listing on a threat-intel source, x how reliable that source is (Admiralty
                    code, A-F), x 0.5 when the domain is a big shared service: a listing there means
                    someone once hosted malware on the service, not that THIS download is malware.
                    Not listed / not checked = 0 points, never minus: a clean answer is not proof.
Bands -> OCSF confidence_id: under 40 Low (1), 40-69 Medium (2), 70+ High (3); no [confidence] in the
rule -> Unknown (0). The score never changes severity.
"""
import datetime
import json
import os
import urllib.parse
import urllib.request

import pyspark.sql.functions as F

from usecases import CONFIDENCE_POINTS, DETECTIONS_DIR, rule_table

OCSF_VERSION = "1.10.0"
SEVERITY_ID = {"low": 2, "medium": 3, "high": 4}             # OCSF: 1 Informational ... 5 Critical
ANALYTIC_STATE = {"production": (1, "Active"), "experimental": (3, "Experimental")}   # OCSF analytic.state_id
ALERT_ID_FORMAT = "ALERT-%06d"                               # ALERT-000001: short, for analysts and tickets
URLHAUS_HOST_API = "https://urlhaus-api.abuse.ch/v1/host/"
URLHAUS_KEY_ENV = "URLHAUS_AUTH_KEY"
RDAP_API = "https://rdap.org/domain/"               # domain registration lookup; free, no key
NEW_DOMAIN_DAYS = 30                                 # registered more recently than this = a phishing signal
# Confidence score: bands (lowest score of each), and the threat-intel points.
CONFIDENCE_BANDS = [(70, 3, "High"), (40, 2, "Medium"), (0, 1, "Low")]   # OCSF confidence_id 3/2/1
TI_POINTS = {"listed": 25, "blocklisted": 10, "new_domain": 20}  # before the factors below
# Admiralty code (NATO): source reliability A (completely reliable) ... F (cannot be judged).
# URLhaus = B, usually reliable: entries are submitted by researchers and reviewed by abuse.ch.
# RDAP = A: it is the authoritative registry's own record of when a domain was created.
# The letter is the standard; the number for it is our own choice (the code has no numbers).
TI_SOURCE_RELIABILITY = {"URLhaus": ("B", 0.8), "RDAP": ("A", 1.0)}
SHARED_SERVICE_FACTOR = 0.5                         # TI hit on a file-sharing service counts half
ENRICHMENTS = ("array<struct<name:string, value:string, provider:string, type:string, "
               "short_desc:string, src_url:string, created_time:bigint, data:string>>")


# ------------------------------------------------------------------ shared pieces of both mappings
def _ms(col):
    """OCSF time: milliseconds since 1970-01-01 UTC."""
    return F.unix_millis(col)


def _lookup(col, mapping):
    """col -> mapping[col] (NULL when the value is not in the mapping)."""
    return F.try_element_at(F.create_map(*[F.lit(x) for pair in mapping.items() for x in pair]), col)


def _last_part(col):
    """The text after the last backslash: 'C:\\Office16\\WINWORD.EXE' -> 'WINWORD.EXE', 'LAB\\bob' -> 'bob'."""
    return F.substring_index(col, "\\", -1)


def _user(col):
    """'DOMAIN\\name' -> OCSF user {name, domain}. NULL stays NULL."""
    return F.when(col.isNotNull(), F.struct(
        _last_part(col).alias("name"),
        F.when(F.instr(col, "\\") > 0, F.substring_index(col, "\\", 1)).alias("domain")))


def _process(image, guid, cmd_line, pid=None):
    """OCSF process: name = the file name of the program path, uid = Sysmon's ProcessGuid."""
    name = _last_part(image)
    pid = F.lit(None).cast("int") if pid is None else pid
    return F.struct(name.alias("name"), pid.alias("pid"), guid.alias("uid"), cmd_line.alias("cmd_line"),
                    F.struct(image.alias("path"), name.alias("name")).alias("file"))


def _device(computer):
    return F.struct(computer.alias("hostname"), F.lit(0).alias("type_id"))   # type_id 0 = Unknown


def _observables(*items):
    """OCSF observables: (name, type_id, value) for each entity, so an analyst can pivot on it.
    type_id from the schema: 1 Hostname, 2 IP Address, 4 User Name, 9 Process Name. NULL values are left out."""
    return F.filter(F.array(*[F.struct(F.lit(n).alias("name"), F.lit(t).alias("type_id"),
                                       v.cast("string").alias("value")) for n, t, v in items]),
                    lambda o: o["value"].isNotNull())


def _same_event_key():
    """OCSF finding_info.uid_alt: SHA-256 of rule + host + event record id. The same on every run for
    the same event, so a scheduled job can skip an alert it already raised (see append_new_alerts)."""
    return F.sha2(F.concat_ws("|", "rule_id", "computer", F.col("event_record_id").cast("string")), 256)


# ------------------------------------------------------------------ 3.1 normalized events
def register_ocsf_dns_activity(spark):
    """Every DNS lookup (Event 22) as an OCSF DNS Activity event, as the view ocsf_dns_activity.
    Built on the shared view dns_lookup, which already holds the process start (user, command line)."""
    status = F.col("query_status")
    code = status.try_cast("int")
    user = F.coalesce("proc_user", "user")
    ips = F.coalesce("query_ips", F.array().cast("array<string>"))
    df = spark.table("dns_lookup").select(
        F.lit(4003).alias("class_uid"), F.lit("DNS Activity").alias("class_name"),
        F.lit(4).alias("category_uid"), F.lit("Network Activity").alias("category_name"),
        F.lit(1).alias("activity_id"), F.lit("Query").alias("activity_name"),
        F.lit(400301).alias("type_uid"),                               # class_uid * 100 + activity_id
        _ms(F.col("event_time")).alias("time"), F.col("event_time").alias("time_dt"),
        F.lit(1).alias("severity_id"), F.lit("Informational").alias("severity"),
        F.when(status == "0", 1).when(status.isNotNull(), 2).otherwise(0).alias("status_id"),
        F.when(status == "0", "Success").when(status.isNotNull(), "Failure").otherwise("Unknown").alias("status"),
        status.alias("status_code"),                                   # Sysmon QueryStatus as written
        # Sysmon writes a DNS error as rcode + 9000 (9003 = NXDomain); keep only rcodes OCSF lists
        F.when(status == "0", 0)
         .when(code.between(9001, 9011) | code.between(9016, 9023), code - 9000)
         .when(status.isNotNull(), 99).alias("rcode_id"),
        F.struct(F.col("query_name").alias("hostname")).alias("query"),
        F.transform(ips, lambda ip: F.struct(ip.alias("rdata"))).alias("answers"),
        _device(F.col("computer")).alias("device"),
        F.struct(_process(F.col("image"), F.col("process_guid"), F.col("proc_command_line"),
                          F.col("process_id").try_cast("int")).alias("process"),
                 _user(user).alias("user")).alias("actor"),
        F.struct(F.lit(OCSF_VERSION).alias("version"),
                 F.struct(F.lit("Sysmon").alias("name"), F.lit("Microsoft").alias("vendor_name")).alias("product"),
                 F.lit("Microsoft-Windows-Sysmon/Operational").alias("log_name"),
                 F.col("event_record_id").alias("uid"),
                 F.col("utc_time_str").alias("original_time"),
                 _ms(F.col("logged_time")).alias("logged_time")).alias("metadata"),
        F.concat(_observables(("query.hostname", 1, F.col("query_name")),
                              ("device.hostname", 1, F.col("computer")),
                              ("actor.user.name", 4, _last_part(user)),
                              ("actor.process.name", 9, _last_part(F.col("image")))),
                 F.transform(ips, lambda ip: F.struct(F.lit("answers.rdata").alias("name"),
                                                      F.lit(2).alias("type_id"), ip.alias("value")))
                 ).alias("observables"),
        F.col("_raw").alias("raw_data"))                               # the original line, nothing lost
    df.createOrReplaceTempView("ocsf_dns_activity")
    return df


# ------------------------------------------------------------------ 3.2 alerts
def package_alerts(spark, alerts, created_time=None, folder=DETECTIONS_DIR, first_number=1):
    """The rows of run_detections() as OCSF Detection Findings: one alert row per detection.
    created_time: when the alerts are made (default: now, UTC). enrichments start empty (add_threat_intel).
    Two ids:
      finding_info.uid      the alert id an analyst uses: ALERT-000001, ALERT-000002, ... numbered in
                            event order from first_number. A real alert table would pass its last number + 1.
      finding_info.uid_alt  the same-event key: SHA-256 of rule + host + event record id. The same on every
                            run for the same event, so a scheduled job can skip an alert it already raised."""
    if not isinstance(first_number, int) or isinstance(first_number, bool) or first_number < 1:
        raise ValueError(f"first_number must be a whole number from 1, got {first_number!r}")
    created = created_time or datetime.datetime.now(datetime.timezone.utc)
    created_ms = int(created.timestamp() * 1000)
    same_event_key = _same_event_key()
    a = (alerts.withColumn("_key", same_event_key)
               .join(F.broadcast(rule_table(spark, folder)), "rule_id", "left"))
    a = a.join(F.broadcast(_alert_numbers(spark, a, first_number)), "_key", "left")
    is_domain = F.col("evidence_type") == "domain"
    alert_id = F.format_string(ALERT_ID_FORMAT, F.col("_number"))
    return a.select(
        F.lit(2004).alias("class_uid"), F.lit("Detection Finding").alias("class_name"),
        F.lit(2).alias("category_uid"), F.lit("Findings").alias("category_name"),
        F.lit(1).alias("activity_id"), F.lit("Create").alias("activity_name"),
        F.lit(200401).alias("type_uid"),
        F.lit(created_ms).alias("time"), F.timestamp_millis(F.lit(created_ms)).alias("time_dt"),
        _lookup(F.col("severity"), SEVERITY_ID).alias("severity_id"), F.initcap("severity").alias("severity"),
        F.lit(1).alias("status_id"), F.lit("New").alias("status"),       # the triage queue starts here
        *[c.alias(name) for name, c in
          _confidence_columns(F.col("confidence_base"), F.col("confidence_points")).items()],
        F.lit(True).alias("is_alert"),
        F.format_string("%s: %s on %s, user %s", "title", "evidence", "computer",
                        F.coalesce("user", F.lit("unknown"))).alias("message"),
        F.struct(
            alert_id.alias("uid"), F.col("_key").alias("uid_alt"), F.col("title").alias("title"), F.col("goal").alias("desc"),
            F.struct(F.col("rule_id").alias("uid"), F.col("title").alias("name"),
                     F.lit(1).alias("type_id"), F.lit("Rule").alias("type"),
                     F.col("rule_version").cast("string").alias("version"),
                     _lookup(F.col("status"), {k: v[0] for k, v in ANALYTIC_STATE.items()}).alias("state_id"),
                     _lookup(F.col("status"), {k: v[1] for k, v in ANALYTIC_STATE.items()}).alias("state"),
                     ).alias("analytic"),
            F.transform("attack", lambda t: F.struct(                    # T1566.001 -> T1566 + T1566.001
                F.struct(F.substring_index(t, ".", 1).alias("uid")).alias("technique"),
                F.when(F.instr(t, ".") > 0, F.struct(t.alias("uid"))).alias("sub_technique"))).alias("attacks"),
            _ms(F.col("event_time")).alias("first_seen_time"), _ms(F.col("event_time")).alias("last_seen_time"),
            F.lit(created_ms).alias("created_time"),
            F.array(F.lit("Sysmon via Cribl")).alias("data_sources")).alias("finding_info"),
        F.array(F.struct(
            _device(F.col("computer")).alias("device"),
            _process(F.col("image"), F.col("process_guid"), F.col("command_line")).alias("process"),
            _user(F.col("user")).alias("user"),
            F.when(is_domain, F.struct(F.col("evidence").alias("hostname"))).alias("query"),
            F.to_json(F.struct("evidence", "evidence_type", "confirmed", "event_record_id")).alias("data"),
        )).alias("evidences"),
        _observables(("device.hostname", 1, F.col("computer")),
                     ("user.name", 4, _last_part(F.col("user"))),
                     ("process.name", 9, _last_part(F.col("image"))),
                     ("query.hostname", 1, F.when(is_domain, F.col("evidence")))).alias("observables"),
        F.array().cast(ENRICHMENTS).alias("enrichments"),
        F.struct(F.concat_ws("\n", "response").alias("desc")).alias("remediation"),   # the rule's response steps
        F.struct(F.lit(OCSF_VERSION).alias("version"),
                 F.struct(F.lit("cyber-quest detections").alias("name")).alias("product")).alias("metadata"),
        F.struct(F.col("details").alias("rule_columns"),                # the rule's own triage columns (JSON)
                 F.struct(F.col("confidence_base").alias("base"),       # how the score was made
                          F.col("confidence_points").alias("points")).alias("confidence")).alias("unmapped"))


def _alert_numbers(spark, alerts, first_number):
    """One number per alert (by its same-event key), counted from first_number in event order, then
    rule + host + record id: the same input always gets the same numbers.
    Numbered here, in Python, not with a Spark window: a window over ALL rows moves them into one
    partition (Spark warns). Alerts are few by design, so only their keys are read, once, like a
    database sequence giving ids on insert."""
    rows = alerts.select("_key").orderBy("event_time", "rule_id", "computer", "event_record_id").collect()
    keys = list(dict.fromkeys(r["_key"] for r in rows))          # each key once, first position kept
    return spark.createDataFrame([(k, n) for n, k in enumerate(keys, first_number)], "_key string, _number int")


def _confidence_columns(base, points):
    """{name: column} for OCSF confidence_id, confidence, confidence_score, from the base and the points.
    No base (the rule has no [confidence]): score NULL, confidence Unknown (0)."""
    total = base + F.aggregate(points, F.lit(0), lambda acc, p: acc + p["points"])
    score = F.when(base.isNotNull(), F.least(F.lit(100), total))   # when: least() skips NULL, so least(100, NULL) = 100
    band_id, band_name = F.lit(0), F.lit("Unknown")
    for low, cid, name in reversed(CONFIDENCE_BANDS):          # Low first, so the highest band wins
        band_id = F.when(score >= low, cid).otherwise(band_id)
        band_name = F.when(score >= low, name).otherwise(band_name)
    return {"confidence_id": band_id, "confidence": band_name, "confidence_score": score}


ALERT_FLAT_SQL = """
CREATE OR REPLACE TEMP VIEW alert_flat AS
SELECT finding_info.uid                               AS alert_id,
       time_dt                                        AS created_time,
       status, severity, confidence, confidence_score,
       -- why: the base, then every point with its reason
       CASE WHEN unmapped.confidence.base IS NOT NULL THEN
            concat(array(concat(unmapped.confidence.base, ' base: the rule matched')),
                   transform(unmapped.confidence.points, p -> concat('+', p.points, ' ', p.reason)))
       END                                            AS confidence_reasons,
       finding_info.analytic.uid                      AS rule_id,
       finding_info.title                             AS title,
       transform(finding_info.attacks, a -> coalesce(a.sub_technique.uid, a.technique.uid)) AS attack,
       timestamp_millis(finding_info.first_seen_time) AS event_time,
       evidences[0].device.hostname                   AS host,
       evidences[0].user.name                         AS user,
       evidences[0].process.name                      AS process,
       evidences[0].process.cmd_line                  AS command_line,
       get_json_object(evidences[0].data, '$.evidence') AS evidence,
       -- get(): NULL when there is no threat-intel answer (enrichments is empty), instead of an error
       get_json_object(get(enrichments, 0).data, '$.verdict') AS ti_verdict,
       get(enrichments, 0).short_desc                 AS ti_summary,
       get(enrichments, 0).src_url                    AS ti_link,
       message,
       transform(split(remediation.desc, '\n'), (step, i) -> concat(i + 1, '. ', step))
                                                      AS next_steps      -- the rule's response steps, numbered
FROM alert
"""


def register_alert_table(spark, findings):
    """The fictitious alert table: view `alert` (OCSF, as stored and shared) and view `alert_flat`
    (the same rows, one flat row per alert, for the analyst and the dashboard)."""
    findings.createOrReplaceTempView("alert")
    spark.sql(ALERT_FLAT_SQL)
    return spark.table("alert_flat")


def append_new_alerts(spark, alerts, store_dir, created_time=None, folder=DETECTIONS_DIR):
    """Idempotent alert sink: what a scheduled job uses instead of calling package_alerts directly.
    Package and append to the parquet store at `store_dir` ONLY the alerts whose same-event key
    (uid_alt) is not already stored, numbering the new ones after the store's current highest ALERT id.
    Re-running with the same input appends nothing (see docs/PRODUCTION_NOTES.md #3).
    Returns (appended_findings | None, n_skipped, n_new). `alerts` is the raw run_detections() output
    (what package_alerts takes), or None."""
    if alerts is None:
        return None, 0, 0
    existing_keys, next_num = set(), 1
    if os.path.isdir(store_dir) and any(f.endswith(".parquet") for f in os.listdir(store_dir)):
        stored = spark.read.parquet(store_dir)
        existing_keys = {r[0] for r in stored.select("finding_info.uid_alt").distinct().collect()}
        nums = [int(r[0].rsplit("-", 1)[1]) for r in stored.select("finding_info.uid").collect() if r[0]]
        next_num = max(nums) + 1 if nums else 1
    fresh = alerts.where(~_same_event_key().isin(*existing_keys)) if existing_keys else alerts
    n_total, n_new = alerts.count(), fresh.count()
    if n_new == 0:
        return None, n_total, 0
    findings = package_alerts(spark, fresh, created_time=created_time, folder=folder, first_number=next_num)
    findings.write.mode("append").parquet(store_dir)
    return findings, n_total - n_new, n_new


# ------------------------------------------------------------------ 3.3 threat intel
def domains_to_check(findings):
    """The domains in the alerts: only evidence of type "domain" (never host names or user names)."""
    rows = (findings.select(F.lower(F.col("evidences")[0]["query"]["hostname"]).alias("d"))
                    .where("d IS NOT NULL").distinct().collect())
    return sorted(r.d for r in rows)


def urlhaus_host(host, auth_key, timeout=10):
    """Ask URLhaus (abuse.ch) what it knows about one host. Returns its JSON answer as a dict.
    POST form field `host`; the key goes in the Auth-Key header (free key from auth.abuse.ch)."""
    request = urllib.request.Request(URLHAUS_HOST_API, data=urllib.parse.urlencode({"host": host}).encode(),
                                     headers={"Auth-Key": auth_key}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _result(domain, verdict, summary, checked, src_url=None, answer=None, blocklists=(),
            provider="URLhaus", age_days=None):
    return {"domain": domain, "provider": provider, "verdict": verdict, "summary": summary,
            "src_url": src_url, "checked_ms": int(checked.timestamp() * 1000), "blocklists": list(blocklists),
            "age_days": age_days,
            "data": json.dumps({"verdict": verdict, "answer": answer})}


def _from_urlhaus(domain, answer, checked):
    """Turn a URLhaus answer into a verdict and a one-line summary. Every field is read with .get():
    a missing field gives a shorter summary, not a crash."""
    status = answer.get("query_status")
    link = answer.get("urlhaus_reference") or f"https://urlhaus.abuse.ch/host/{domain}/"
    if status == "no_results":
        return _result(domain, "not_listed", "URLhaus: no malware URLs recorded for this host", checked, link, answer)
    if status != "ok":
        return _result(domain, "error", f"URLhaus answered query_status={status!r}", checked, None, answer)
    urls = answer.get("urls") or []
    try:
        count = int(answer.get("url_count"))
    except (TypeError, ValueError):
        count = len(urls)
    online = sum(1 for u in urls if u.get("url_status") == "online")
    tags = sorted({t for u in urls for t in (u.get("tags") or [])})
    blocklists = sorted(f"{k}={v}" for k, v in (answer.get("blacklists") or {}).items()
                        if v and v != "not listed")
    parts = [f"URLhaus: {count} malware URL(s) on this host, {online} online now"]
    if answer.get("firstseen"):
        parts.append(f"first seen {answer['firstseen']}")
    if tags:
        parts.append("tags: " + ", ".join(tags[:10]))
    if blocklists:
        parts.append("blocklists: " + ", ".join(blocklists))
    return _result(domain, "listed", "; ".join(parts), checked, link, answer, blocklists)


def lookup_domains(domains, auth_key=None, lookup=urlhaus_host, now=None):
    """Ask URLhaus about each domain, once. Returns {domain: result}.
    The key comes from the environment variable URLHAUS_AUTH_KEY, never from code or the notebook.
    No key, or URLhaus fails: the result says so ("not_checked" / "error") and the alerts are kept.
    A clean answer is NOT proof of safety: attackers host files on popular services."""
    key = auth_key if auth_key is not None else os.environ.get(URLHAUS_KEY_ENV, "")
    results = {}
    for domain in sorted({d.strip().lower().rstrip(".") for d in domains if d and d.strip()}):
        checked = now or datetime.datetime.now(datetime.timezone.utc)
        if not key:
            results[domain] = _result(domain, "not_checked", f"not checked: {URLHAUS_KEY_ENV} is not set", checked)
            continue
        try:
            results[domain] = _from_urlhaus(domain, lookup(domain, key), checked)
        except Exception as e:          # noqa: BLE001  network, HTTP or JSON error: report it, keep the alert
            message = f"{type(e).__name__}: {e}".replace(key, "***")[:300]
            results[domain] = _result(domain, "error", f"URLhaus lookup failed: {message}", checked)
    return results


def ti_points(result, shared_service=False):
    """The confidence points of one threat-intel result: [(points, reason)].
    Only a listing adds points: x the source's reliability, x SHARED_SERVICE_FACTOR on a shared service.
    Any other verdict gives one 0-point line, so the analyst still sees that threat intel was asked."""
    provider, verdict = result["provider"], result["verdict"]
    if verdict != "listed":
        return [(0, f"threat intel: {provider} {verdict}, 0 points (a clean or missing answer is not proof of safety)")]
    grade, weight = TI_SOURCE_RELIABILITY[provider]
    factor = weight * (SHARED_SERVICE_FACTOR if shared_service else 1)
    how = f"x {weight} source reliability {grade}" + (
        f" x {SHARED_SERVICE_FACTOR} shared service" if shared_service else "")
    points = [(round(TI_POINTS["listed"] * factor),
               f"threat intel: {provider} lists malware URLs on this host ({TI_POINTS['listed']} {how})")]
    if result.get("blocklists"):
        points.append((round(TI_POINTS["blocklisted"] * factor),
                       f"threat intel: on blocklist(s) {', '.join(result['blocklists'])}, reported by {provider} "
                       f"({TI_POINTS['blocklisted']} {how})"))
    return points


def shared_service_domains(spark):
    """Domains the shared view dns_lookup marks as file-sharing services (lookups/file_sharing_domains.txt):
    the same list and the same matching as the rule, so it is not written twice."""
    rows = spark.table("dns_lookup").where("is_file_sharing_domain").select("query_name_lc").distinct().collect()
    return {r.query_name_lc for r in rows}


def add_threat_intel(spark, findings, ti, shared_services=None):
    """Put each domain's threat-intel result on the alerts that carry that domain (OCSF enrichments),
    and replace the alert's threat-intel points in the confidence score with the points of this result.
    shared_services: domains that count as shared services (default: shared_service_domains(spark))."""
    shared = shared_service_domains(spark) if shared_services is None else set(shared_services)
    rows = [(d, r["provider"], r["summary"], r["src_url"], r["checked_ms"], r["data"],
             [(p, reason, "threat_intel") for p, reason in ti_points(r, d in shared)]) for d, r in ti.items()]
    answers = (spark.createDataFrame(rows, "ti_domain string, provider string, short_desc string, "
                                           f"src_url string, created_time bigint, data string, ti_points {CONFIDENCE_POINTS}")
                    .select("ti_domain", "ti_points", F.array(F.struct(
                        F.lit("query.hostname").alias("name"), F.col("ti_domain").alias("value"),
                        "provider", F.lit("threat_intel").alias("type"), "short_desc", "src_url",
                        "created_time", "data")).cast(ENRICHMENTS).alias("ti")))
    domain = F.lower(F.col("evidences")[0]["query"]["hostname"])
    old = F.col("unmapped.confidence.points")
    points = F.when(F.col("ti_points").isNull(), old).otherwise(       # no answer for this alert: keep its points
        F.concat(F.filter(old, lambda p: p["source"] != "threat_intel"), F.col("ti_points")))
    scored = (findings.join(F.broadcast(answers), domain == F.col("ti_domain"), "left")
                      .withColumn("enrichments", F.coalesce("ti", "enrichments"))
                      .withColumn("unmapped", F.col("unmapped").withField("confidence.points", points)))
    return (scored.withColumns(_confidence_columns(F.col("unmapped.confidence.base"),
                                                   F.col("unmapped.confidence.points")))
                  .drop("ti_domain", "ti", "ti_points"))


# ------------------------------------------------------------------ 3.3b domain age (a second source)
# Threat intel should not be a single source. RDAP gives the domain's registration date: a newly
# registered domain is a strong phishing signal, independent of whether anyone has reported malware on
# it yet. Additive to URLhaus, same confidence machinery, never changes severity (see docs/PRODUCTION_NOTES.md #5).
def rdap_domain(host, timeout=10):
    """Ask RDAP (rdap.org routes to the authoritative registry) about one domain. Returns its JSON
    answer as a dict. Plain GET, no key."""
    request = urllib.request.Request(RDAP_API + urllib.parse.quote(host), method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _from_rdap(domain, answer, checked):
    """Turn an RDAP answer into an age verdict ('new' / 'established' / 'unknown') and a one-line
    summary. 'new' = registered more recently than NEW_DOMAIN_DAYS."""
    link = RDAP_API + domain
    reg = next((e.get("eventDate") for e in (answer.get("events") or [])
                if e.get("eventAction") == "registration"), None)
    if not reg:
        return _result(domain, "unknown", "RDAP: no registration date in the record",
                       checked, link, answer, provider="RDAP")
    try:
        reg_dt = datetime.datetime.fromisoformat(reg.replace("Z", "+00:00"))
        if reg_dt.tzinfo is None:
            reg_dt = reg_dt.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return _result(domain, "unknown", f"RDAP: unparseable registration date {reg!r}",
                       checked, link, answer, provider="RDAP")
    age_days = (checked - reg_dt).days
    verdict = "new" if age_days < NEW_DOMAIN_DAYS else "established"
    return _result(domain, verdict, f"RDAP: registered {reg_dt.date()} ({age_days} days ago)",
                   checked, link, answer, provider="RDAP", age_days=age_days)


def lookup_domain_ages(domains, lookup=rdap_domain, now=None):
    """Ask RDAP for each domain's registration date, once. Returns {domain: result}. No key needed.
    RDAP down / unparseable: the result says so ('error' / 'unknown') and the alert is kept."""
    results = {}
    for domain in sorted({d.strip().lower().rstrip(".") for d in domains if d and d.strip()}):
        checked = now or datetime.datetime.now(datetime.timezone.utc)
        try:
            results[domain] = _from_rdap(domain, lookup(domain), checked)
        except Exception as e:          # noqa: BLE001  network, HTTP or JSON error: report it, keep the alert
            results[domain] = _result(domain, "error", f"RDAP lookup failed: {type(e).__name__}: {e}"[:300],
                                      checked, provider="RDAP")
    return results


def age_points(result):
    """Confidence points for a domain-age (RDAP) result: [(points, reason)]. Only a newly-registered
    domain adds points (x the source's reliability). Any other verdict gives one 0-point line, so the
    analyst sees that domain age was checked. Age alone is never proof."""
    provider, verdict = result["provider"], result["verdict"]
    if verdict != "new":
        return [(0, f"domain age: {provider} {verdict}, 0 points (age alone is not proof)")]
    grade, weight = TI_SOURCE_RELIABILITY[provider]
    age = result.get("age_days")
    return [(round(TI_POINTS["new_domain"] * weight),
             f"domain age: {provider} says registered {age} days ago (< {NEW_DOMAIN_DAYS}); newly-registered "
             f"domains are common in phishing ({TI_POINTS['new_domain']} x {weight} source reliability {grade})")]


def add_domain_age(spark, findings, ages):
    """Add each domain's RDAP age result to its alerts as a SECOND OCSF enrichment (alongside any
    threat-intel enrichment) and add its points to the confidence score. Run after add_threat_intel."""
    rows = [(d, r["provider"], r["summary"], r["src_url"], r["checked_ms"], r["data"],
             [(p, reason, "domain_age") for p, reason in age_points(r)]) for d, r in ages.items()]
    answers = (spark.createDataFrame(rows, "ti_domain string, provider string, short_desc string, "
                                           f"src_url string, created_time bigint, data string, age_pts {CONFIDENCE_POINTS}")
                    .select("ti_domain", "age_pts", F.array(F.struct(
                        F.lit("query.hostname").alias("name"), F.col("ti_domain").alias("value"),
                        "provider", F.lit("domain_age").alias("type"), "short_desc", "src_url",
                        "created_time", "data")).cast(ENRICHMENTS).alias("age_enr")))
    domain = F.lower(F.col("evidences")[0]["query"]["hostname"])
    old = F.col("unmapped.confidence.points")
    points = F.when(F.col("age_pts").isNull(), old).otherwise(       # no RDAP answer for this alert: keep its points
        F.concat(F.filter(old, lambda p: p["source"] != "domain_age"), F.col("age_pts")))
    enrichments = F.when(F.col("age_enr").isNull(), F.col("enrichments")).otherwise(   # append, don't overwrite
        F.concat(F.col("enrichments"), F.col("age_enr")))
    scored = (findings.join(F.broadcast(answers), domain == F.col("ti_domain"), "left")
                      .withColumn("enrichments", enrichments)
                      .withColumn("unmapped", F.col("unmapped").withField("confidence.points", points)))
    return (scored.withColumns(_confidence_columns(F.col("unmapped.confidence.base"),
                                                   F.col("unmapped.confidence.points")))
                  .drop("ti_domain", "age_enr", "age_pts"))
