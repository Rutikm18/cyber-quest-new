# Reusable detection rules: options, a tested prototype, and a review of the current approach

**Question:** can the queries work for *other* attack patterns too, not just "Office → DNS"? And where can the current approach fail, and where can it improve?

**Short answer:** yes. Write each detection as a **small rule (data)** run by **one shared engine (code)**, with **one alert format for all rules**. I built and tested a prototype on your data: 8 rules across 6 Sysmon event types, 8 new tests, and **41 of 41 tests pass** (your 33 plus 8). Its Rule 1 returns exactly the same result as your `detect_office_dns()`.

Nothing here is in your repo yet. Section 8 has the decisions for you.

---

## 1. Three options

| | A. Query templates | **B. Rule engine (recommended)** | C. Sigma rules + converter |
|---|---|---|---|
| **How** | SQL strings with blanks you fill in from Python | Each rule is a small Python dict; one engine runs them all, with the same output columns | Rules in the industry YAML format (Sigma), converted to Spark SQL by a tool (pySigma Databricks backend) |
| **Reuse** | Low: every pattern is its own query | High: a new pattern is ~6 lines of config | Highest: shared with any SIEM |
| **Follow-up events** ("then it connected") | write by hand each time | built in (`followup`, with a time window) | Sigma *correlation* rules (vendor support varies) |
| **One alert format** | no | **yes** | depends on the converter |
| **Testing** | hard | easy: one engine, many rules | the converter is marked *experimental* |
| **Effort here** | small | medium (prototype done and tested) | high (new tool, plus field mapping) |
| **Best for** | one-off hunting | **this project and the interview** | a large team sharing rules |

**Why B:** it's how detection-as-code teams work (Splunk ESCU, Elastic detection-rules, Sigma). The *logic* is data, the *engine* is tested once, and every alert has the same columns, so Part 3 (alert table, normalization) is written once for all rules. C is the long-term path; name it in your README's "next steps".

---

## 2. How the engine works

```
silver ──► add_features()  helper columns (parent_image_name, target_file_ext, ...)
       └─► build_context()  one row per process: start user, command line, parent, hash,
                            + a FALLBACK user from Event 3/23 when Event 1 is missing
                     │
   RULES (data) ─────┤ for each rule:
                     │   1. WHAT  event_code + SQL condition (lists come from LOOKUPS)
                     │   2. WHO   actor columns for that event type (Event 10 → source process)
                     │   3. NEXT  optional follow-up event within N seconds (sequence)
                     ▼
           ONE alert format (ALERT_COLUMNS) for every rule
                     ▼
           group_alerts()  suppression: rule + host + actor + evidence → hits, first/last seen
```

**A rule is just data.** Here is Rule 1, the current hypothesis:
```python
{"id": "R1_OFFICE_DNS_NON_MS", "name": "Office app resolved a non-Microsoft domain",
 "attack": "T1566.001, T1204.002", "severity": "medium", "event_code": 22,
 "where": """(array_contains($office_apps, b.image_name)
              OR array_contains($office_apps, lower(c.proc_original_name)))
             AND NOT exists($allowed_domains, s -> coalesce(b.query_name_lc, '') = s
                            OR endswith(coalesce(b.query_name_lc, ''), concat('.', s)))""",
 "evidence": "b.query_name",
 "followup": {"event_code": 3, "within_seconds": 60,
              "where": "f.initiated = true AND array_contains(b.query_ips, f.dest_ip)",
              "evidence": "concat(f.dest_ip, ':', f.dest_port)"}}
```
- `$office_apps` is replaced with a Spark SQL array from `LOOKUPS`. To tune, change the list, not the SQL.
- Prefixes: `b.` = the matched event, `c.` = its process context, `f.` = the follow-up event.
- An unknown `$placeholder` **stops with an error** instead of silently matching nothing (tested).

**Adding a new pattern** (for example, "Office wrote a script or executable") is just this:
```python
{"id": "R3_OFFICE_WRITES_EXECUTABLE", "name": "Office app wrote a script or executable",
 "attack": "T1204.002, T1105", "severity": "high", "event_code": 11,
 "where": "array_contains($office_apps, b.image_name) AND array_contains($exec_extensions, b.target_file_ext)",
 "evidence": "b.target_filename"}
```

---

## 3. The 8 rules, run on your data

| Rule | Pattern (ATT&CK) | Event | Alerts | Confirmed | Verdict |
|---|---|---|---|---|---|
| R1 Office → non-Microsoft domain | T1566.001, T1204.002 | 22 (+3) | **1** | **1** | **True positive**: Word → mediafire, connected, 3 connections |
| R2 Office started a program | T1204.002 | 1 | 0 | – | none: Word started nothing |
| R3 Office wrote script/exe | T1204.002, T1105 | 11 | 0 | – | none: Word only wrote a `.LNK` |
| R4 LSASS memory read | T1003.001 | 10 | 0 | – | none: 146 LSASS opens, all without memory-read access (aurora 0x40, svchost 0x1400) |
| R5 Run/RunOnce key set | T1547.001 | 13 | 2 | – | **false positives**: msiexec (Teams), OneDriveSetup, both installers |
| R6 Program in user folder connected out | T1105, T1071 | 3 | 6 | – | **false positives**: `C:\Temp\OfficeSetup.exe` (the Office installer) |
| R7 File-sharing/paste service lookup | T1105, T1102 | 22 | 1 | – | **true positive**: same event as R1 (denylist confirms) |
| R8 Archive extracted → Office opened from that folder | T1566.001, T1204.002 | 1 (+1) | 3 | **1** | **true positive** (confirmed): 7-Zip → `C:\Temp\asyncrat\loader\` → Word 14 s later |

**What this shows (good interview material):**
1. **One attack, three rules.** R8 (11:29:57, archive extracted), R1 (11:30:14, Word → mediafire, connected) and R7 (mediafire is a file-sharing site) all point to the **same chain within 17 seconds**. Linking them is the next step (section 5, I-3).
2. **Every rule needs tuning.** R5 and R6 fire only on the Office *installer*. That's why Splunk ships rules like these as "Hunting" with a filter macro, and why the lists live in `LOOKUPS`.
3. **The join key is a design choice.** R8 links two **different** processes by folder. "Same folder" gives 1 (correct). "Command line contains the folder" gives **2**, because the earlier extraction to `C:\Temp\` also matches. That's a false positive caused only by the join key.
4. **The denylist (R7) found mediafire only because it's on the list.** The allowlist (R1) would find **any** unknown domain. Behavior beats indicators (Pyramid of Pain).

---

## 4. Failure areas in the current approach (each tested or seen in the data)

| # | Failure area | What goes wrong | Evidence | Fix |
|---|---|---|---|---|
| F1 | One function per detection (`detect_office_dns`) | each new pattern is new code; copy-paste bugs; different output columns | – | rule engine (option B) |
| F2 | No shared alert format | Part 3 must special-case every detection | – | `ALERT_COLUMNS` for all rules |
| F3 | `F.first()` after a join | the value can change between runs (Spark docs) | old code passed the test by luck | `min_by(value, time)` |
| F4 | `monotonically_increasing_id()` as the row key | not stable across runs; can't trace an alert back to its log line | – | key = `computer + event_code + event_record_id` |
| F5 | User only from Event 1 | blank user if the process started before logging | Event 3/23 carry `User`; svchost's DNS rows would get `NT AUTHORITY\SYSTEM` | fallback user + `user_source` column (tested) |
| F6 | Generic join on `process_guid` | **Event 10 has no `process_guid`** (0 of 9,673): the actor is silently lost | profiled | per-event `ACTOR` map (tested) |
| F7 | `LIKE` with Windows paths | `\` is LIKE's escape character → **error** (`INVALID_FORMAT.ESC_IN_THE_MIDDLE`) or wrong match | tested | `contains()` / `instr()` |
| F8 | `.cache()` and a file rewritten at the same path | Spark matches the cache by **query plan** → **old rows returned silently** | an engine test failed exactly this way | don't cache inside the library; `unpersist()` after runs |
| F9 | One event, many rules | duplicate alerts (R1 and R7 on the same event) | seen | group by actor/host into one incident (I-3) |
| F10 | No suppression | repeated hits flood the queue (R6: 6 alerts from one installer) | seen | `group_alerts()`; suppression key per rule (I-4) |
| F11 | "Connected" via the resolved IP | a CDN IP (mediafire is on Cloudflare `104.16.x`) is shared by many sites, so it's strong evidence, not certainty | – | say so in the alert; proxy/TLS logs would confirm |
| F12 | Allowlist is in code | tuning needs a code change; no record of who added what, or why | – | lookup file with owner, reason and review date |
| F13 | Hard-coded expected counts | right for *this* file only | – | fine for the submission; in production check rules, not counts |
| F14 | The alert's `sha256` is Word's own hash | a threat-intel lookup says "clean Microsoft Word" | `D2E821…` = WinWord.exe | name it `actor_sha256` / ECS `process.hash.sha256` |

---

## 5. Improvement areas (now / next / later)

| When | # | Improvement | Why |
|---|---|---|---|
| **Now** | I-1 | `min_by` fix, record-id key, fallback user | correctness (F3–F5) |
| **Now** | I-2 | One alert format for every detection | Part 3 becomes simple |
| Next | I-3 | **Risk-based grouping**: add up severity per host + actor in a time window → one incident | R8 + R1 + R7 = one high-priority incident instead of 3 alerts (Splunk calls this risk-based alerting) |
| Next | I-4 | Suppression key **per rule** (R6: host + program, not per IP) | R6's 6 rows would become 1 |
| Next | I-5 | Rule metadata in every alert: `rule_version`, `run_id`, data window | trace which logic made an alert |
| Next | I-6 | A positive and a negative test **per rule** | how Splunk (attack_data) and Elastic test their rules |
| Next | I-7 | Multi-step sequences (A → B → C), like EQL `sequence by ... with maxspan` | the full chain: extract → open → lookup → connect |
| Later | I-8 | Export rules as **Sigma** (option C) | share with any SIEM |
| Later | I-9 | Baseline / first-seen / rarity across hosts | needs more than 15 minutes and 2 hosts |
| Later | I-10 | Incremental runs using `logged_time` as the watermark; alerts written to a table | process only new data; late events handled |
| Later | I-11 | Rule health: hit counts over time; flag a rule that suddenly finds nothing | a silent rule may be broken |

---

## 6. How this fits the quest (scope)

The README asks Part 2 for **one** hypothesis. Recommended order:
1. **Part 2 core** (must have): the staged SQL plus the function plus the cross-check, from `PART2_PLAN.md`.
2. **Part 2b "Beyond the hypothesis"** (optional, high value): a **short** section that runs the engine and shows the table in section 3 and the three lessons. It shows SWE skill (reuse, testing) and security skill (attack chain, tuning).
3. **README "What I'd do next"**: section 5.

**Risk:** the engine adds ~200 lines you must be able to explain line by line. If time is short, do step 1 well and put the rest in the README.

---

## 7. Files (prototype, not in your repo)

- Engine: `detection_rules.py` (appendix A)
- Tests: `tests/test_detection_rules.py` (appendix B). It reuses the fixtures in your `test_sysmon_pipeline.py`. Expected: `Ran 41 tests ... OK`, with the Part 1 edits and the `min_by` fix in place.

---

## 8. Decisions for you

1. **Scope:** (a) core only, (b) core plus a short Part 2b with the engine [recommended if you have time], or (c) core plus README only.
2. **If (b):** all 8 rules, or just R1, R7 and R8 (the attack chain) plus R5 and R6 (to show tuning)?
3. **Fix now (I-1):** `min_by`, record-id key, fallback user in `detect_office_dns`?
4. **Alert format:** use `ALERT_COLUMNS` as the Part 3 alert schema?

---

## 9. Sources

- Splunk detections: [Spearphishing Attachment Connect To None MS Office Domain](https://research.splunk.com/endpoint/1cb40e15-cffa-45cc-abbd-e35884a49766), [Known Abuse Web Services](https://research.splunk.com/endpoint/3cf0dc36-484d-11ec-a6bc-acde48001122), [LSASS access (0x1010 / 0x1410)](https://research.splunk.com/endpoint/2c365e57-4414-4540-8dc0-73ab10729996/), [You Bet Your Lsass](https://www.splunk.com/en_us/blog/security/you-bet-your-lsass-hunting-lsass-access)
- MITRE CAR: [CAR-2019-04-004 Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- Elastic: [EQL threat detection example (`sequence by process.entity_id`)](https://www.elastic.co/docs/reference/query-languages/eql/eql-ex-threat-detection), [EQL rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/eql), [Suspicious Lsass Process Access](https://www.elastic.co/guide/en/security/current/suspicious-lsass-process-access.html)
- Sigma correlation rules (vendor docs; the official spec page didn't come up in search): [Sekoia](https://docs.sekoia.io/xdr/features/detect/sigma), [Bitdefender](https://www.bitdefender.com/business/support/en/77209-1424444-sigma-rules.html)
- pySigma → Spark SQL: [pySigma-backend-databricks](https://pypi.org/project/pySigma-backend-databricks/) (marked experimental)
- Spark: [`first` is non-deterministic](https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.functions.first.html)

**What I tested:** all 8 rules on the real data, 41/41 tests, R1 vs `detect_office_dns()` (0 / 0), the LIKE error, the cache trap, and both R8 join keys. **Not verified:** the Sigma correlation spec itself (only vendor pages), whether pySigma's Databricks backend handles these rules, and that Splunk's lists match mine exactly.

---

## Appendix A: `detection_rules.py`
```python
"""Config-driven detection rules on the silver Sysmon table.

A rule says three things:
  WHAT   one event type + a SQL condition             ("Event 22 where an Office app ...")
  WHO    the actor columns for that event type        (Event 10's actor is the SOURCE process)
  NEXT   optional follow-up event within a time window ("... then connected to that IP")

Every rule returns the SAME alert columns, so one alert table, one dashboard and one
triage process cover all rules. Lists (Office apps, allowed domains, ...) live in LOOKUPS,
so tuning a rule never means editing its SQL.

Placeholders like $office_apps in a rule become Spark SQL array literals.
Column prefixes inside rules: b. = the matched event, c. = its process context,
f. = the follow-up event.
"""
from string import Template

from pyspark.sql import functions as F

# ------------------------------------------------------------------ lookups (tune here)
LOOKUPS = {
    "office_apps": ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
                    "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe"],
    "allowed_domains": ["office.com", "office.net", "microsoft.com", "microsoftonline.com"],
    # file-sharing / paste / chat services often abused to host payloads (a denylist: booster, not proof)
    "file_sharing_domains": ["mediafire.com", "dropbox.com", "dropboxusercontent.com", "mega.nz",
                             "pastebin.com", "discord.com", "discordapp.com", "api.telegram.org",
                             "transfer.sh", "anonfiles.com"],
    "exec_extensions": ["exe", "dll", "js", "jse", "vbs", "vbe", "hta", "ps1", "bat", "cmd", "scr", "wsf"],
    # LSASS access masks that include PROCESS_VM_READ (memory read), as used by Splunk / MITRE CAR
    "lsass_read_masks": ["0x1010", "0x1410", "0x1418", "0x1438", "0x143a", "0x1fffff"],
    "run_keys": ["\\currentversion\\run\\", "\\currentversion\\runonce\\"],
    "user_writable_dirs": ["\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\"],
    "archivers": ["7zg.exe", "7z.exe", "winrar.exe", "rar.exe", "unzip.exe"],
}

# WHO did it, per event type: (guid column, image column). Event 10 has no ProcessGuid.
ACTOR = {"default": ("process_guid", "image"),
         10: ("source_process_guid", "source_image")}

# ------------------------------------------------------------------ the rules
RULES = [
    {"id": "R1_OFFICE_DNS_NON_MS", "name": "Office app resolved a non-Microsoft domain",
     "attack": "T1566.001, T1204.002", "severity": "medium", "event_code": 22,
     "where": """(array_contains($office_apps, b.image_name)
                  OR array_contains($office_apps, lower(c.proc_original_name)))
                 AND NOT exists($allowed_domains, s -> coalesce(b.query_name_lc, '') = s
                                OR endswith(coalesce(b.query_name_lc, ''), concat('.', s)))""",
     "evidence": "b.query_name",
     "followup": {"event_code": 3, "within_seconds": 60,
                  "where": "f.initiated = true AND array_contains(b.query_ips, f.dest_ip)",
                  "evidence": "concat(f.dest_ip, ':', f.dest_port)"}},

    {"id": "R2_OFFICE_CHILD_PROCESS", "name": "Office app started another program",
     "attack": "T1204.002", "severity": "high", "event_code": 1,
     "where": "array_contains($office_apps, b.parent_image_name)",
     "evidence": "b.command_line"},

    {"id": "R3_OFFICE_WRITES_EXECUTABLE", "name": "Office app wrote a script or executable",
     "attack": "T1204.002, T1105", "severity": "high", "event_code": 11,
     "where": "array_contains($office_apps, b.image_name) AND array_contains($exec_extensions, b.target_file_ext)",
     "evidence": "b.target_filename"},

    {"id": "R4_LSASS_MEMORY_READ", "name": "Process opened LSASS with memory-read access",
     "attack": "T1003.001", "severity": "high", "event_code": 10,
     "where": "b.target_image_name = 'lsass.exe' AND array_contains($lsass_read_masks, lower(b.granted_access))",
     "evidence": "concat(b.source_image, ' -> ', b.granted_access)"},

    {"id": "R5_RUN_KEY_WRITE", "name": "Autostart (Run/RunOnce) registry value set",
     "attack": "T1547.001", "severity": "low", "event_code": 13,
     "where": "exists($run_keys, k -> contains(b.target_object_lc, k))",
     "evidence": "concat(b.target_object, ' = ', coalesce(b.details, ''))"},

    {"id": "R6_NETWORK_FROM_USER_WRITABLE_DIR", "name": "Program in a user-writable folder connected out",
     "attack": "T1105, T1071", "severity": "low", "event_code": 3,
     "where": "b.initiated = true AND exists($user_writable_dirs, d -> contains(lower(b.image), d))",
     "evidence": "concat(b.dest_ip, ':', b.dest_port)"},

    {"id": "R7_DNS_FILE_SHARING_SERVICE", "name": "Lookup of a file-sharing / paste service",
     "attack": "T1105, T1102", "severity": "low", "event_code": 22,
     "where": """exists($file_sharing_domains, s -> coalesce(b.query_name_lc, '') = s
                 OR endswith(coalesce(b.query_name_lc, ''), concat('.', s)))""",
     "evidence": "b.query_name"},

    {"id": "R8_ARCHIVE_THEN_OFFICE_OPEN", "name": "Archive extracted, then an Office app opened a file from that folder",
     "attack": "T1566.001, T1204.002", "severity": "low", "event_code": 1,
     "where": "array_contains($archivers, b.image_name)",
     "evidence": "regexp_extract(b.command_line, '-o\"([^\"]+)\"', 1)",   # 7-Zip's output folder
     "followup": {"event_code": 1, "within_seconds": 300,
                  "join": "f.computer = b.computer",                   # a DIFFERENT process: link by folder
                  "where": """array_contains($office_apps, f.image_name) AND b.evidence <> ''
                              AND lower(f.current_directory) = lower(b.evidence)""",
                  "evidence": "f.command_line"}},
]

ALERT_COLUMNS = ["rule_id", "rule_name", "attack", "severity", "event_time", "computer",
                 "event_code", "event_record_id", "actor_guid", "actor_image", "actor_user",
                 "user_source", "actor_command_line", "parent_image", "actor_sha256", "evidence",
                 "followup_count", "followup_first_time", "followup_evidence", "confirmed"]


# ------------------------------------------------------------------ engine
def sql_array(values):
    """Python list -> Spark SQL array literal. Quotes and backslashes are escaped."""
    esc = [str(v).replace("\\", "\\\\").replace("'", "\\'") for v in values]
    return "array(" + ", ".join(f"'{v}'" for v in esc) + ")"


def render(sql, lookups):
    """Fill $placeholders. An unknown placeholder raises KeyError (fail fast, never silent)."""
    return Template(sql).substitute({k: sql_array(v) for k, v in lookups.items()})


def add_features(silver):
    """Helper columns several rules need. Computed once, shared by all rules."""
    def name(c):  # 'C:\\X\\WINWORD.EXE' -> 'winword.exe'
        return F.element_at(F.split(F.lower(F.col(c)), r"\\"), -1)
    return (silver
            .withColumn("parent_image_name", name("parent_image"))
            .withColumn("source_image_name", name("source_image"))
            .withColumn("target_image_name", name("target_image"))
            .withColumn("target_file_ext",
                        F.lower(F.regexp_extract("target_filename", r"\.([A-Za-z0-9]+)$", 1)))
            .withColumn("target_object_lc", F.lower("target_object")))


def build_context(features):
    """One row per process: start details (Event 1) + any user seen on its other events."""
    is_start = F.col("event_code") == 1
    return (features.filter(F.col("process_guid").isNotNull())
            .groupBy(F.col("computer").alias("ctx_computer"), F.col("process_guid").alias("ctx_guid"))
            .agg(F.max(F.when(is_start, F.col("user"))).alias("proc_start_user"),
                 F.max("user").alias("proc_any_user"),       # Event 3 / 23 also carry User
                 F.max(F.when(is_start, F.col("command_line"))).alias("proc_command_line"),
                 F.max(F.when(is_start, F.col("parent_image"))).alias("proc_parent_image"),
                 F.max(F.when(is_start, F.col("sha256"))).alias("proc_sha256"),
                 F.max(F.when(is_start, F.col("original_file_name"))).alias("proc_original_name")))


def run_rule(spark, rule, lookups=LOOKUPS, features_view="rule_features", context_view="rule_context"):
    code = int(rule["event_code"])
    guid, image = ACTOR.get(code, ACTOR["default"])
    rid = rule["id"]
    base = spark.sql(f"""
        SELECT b.*, b.{guid} AS actor_guid, b.{image} AS actor_image,
               c.proc_start_user, c.proc_any_user, c.proc_command_line, c.proc_parent_image,
               c.proc_sha256, c.proc_original_name,
               {render(rule.get("evidence", "CAST(NULL AS STRING)"), lookups)} AS evidence
        FROM {features_view} b
        LEFT JOIN {context_view} c ON c.ctx_computer = b.computer AND c.ctx_guid = b.{guid}
        WHERE b.event_code = {code} AND ({render(rule["where"], lookups)})""")
    keys = ["computer", "event_code", "event_record_id"]
    fu = rule.get("followup")
    if fu:
        base.createOrReplaceTempView(f"_base_{rid}")
        join = render(fu.get("join", "f.computer = b.computer AND f.process_guid = b.actor_guid"), lookups)
        hits = spark.sql(f"""
            SELECT b.computer, b.event_code, b.event_record_id,
                   COUNT(f.event_time) AS followup_count,
                   MIN(f.event_time)   AS followup_first_time,
                   min_by({render(fu.get("evidence", "CAST(NULL AS STRING)"), lookups)}, f.event_time)
                                       AS followup_evidence
            FROM _base_{rid} b
            LEFT JOIN {features_view} f
                   ON f.event_code = {int(fu["event_code"])} AND {join}
                  AND ({render(fu.get("where", "true"), lookups)})
                  AND f.event_time >= b.event_time
                  AND f.event_time <= b.event_time + INTERVAL {int(fu["within_seconds"])} SECONDS
            GROUP BY b.computer, b.event_code, b.event_record_id""")
        base = base.join(hits, keys, "left").withColumn("confirmed", F.col("followup_count") > 0)
        if fu.get("required"):
            base = base.filter("confirmed")
    else:
        base = (base.withColumn("followup_count", F.lit(None).cast("long"))
                    .withColumn("followup_first_time", F.lit(None).cast("timestamp"))
                    .withColumn("followup_evidence", F.lit(None).cast("string"))
                    .withColumn("confirmed", F.lit(None).cast("boolean")))
    return base.select(
        F.lit(rid).alias("rule_id"), F.lit(rule["name"]).alias("rule_name"),
        F.lit(rule["attack"]).alias("attack"), F.lit(rule["severity"]).alias("severity"),
        "event_time", "computer", "event_code", "event_record_id", "actor_guid", "actor_image",
        F.coalesce("proc_start_user", "proc_any_user").alias("actor_user"),
        F.when(F.col("proc_start_user").isNotNull(), "process_start")
         .when(F.col("proc_any_user").isNotNull(), "other_event").alias("user_source"),
        F.col("proc_command_line").alias("actor_command_line"),
        F.col("proc_parent_image").alias("parent_image"), F.col("proc_sha256").alias("actor_sha256"),
        "evidence", "followup_count", "followup_first_time", "followup_evidence", "confirmed")


def run_rules(spark, silver, rules=RULES, lookups=LOOKUPS):
    """Run every rule; one DataFrame, same columns for all rules."""
    # No .cache() here: Spark matches cached data by query PLAN, so re-reading a file that
    # changed at the same path would silently return the old rows. Cache the input yourself.
    feats = add_features(silver)
    feats.createOrReplaceTempView("rule_features")
    build_context(feats).createOrReplaceTempView("rule_context")
    out = None
    for r in rules:
        df = run_rule(spark, r, lookups)
        out = df if out is None else out.unionByName(df)
    return out


def group_alerts(alerts):
    """Suppression: one row per rule + host + actor + evidence, with first/last seen and hit count."""
    return (alerts.groupBy("rule_id", "rule_name", "attack", "severity", "computer",
                           "actor_guid", "actor_image", "actor_user", "evidence")
                  .agg(F.count("*").alias("hits"), F.min("event_time").alias("first_seen"),
                       F.max("event_time").alias("last_seen"), F.max("confirmed").alias("confirmed"))
                  .orderBy("first_seen"))
```

## Appendix B: `tests/test_detection_rules.py`
```python
"""Tests for detection_rules.py (the config-driven rule engine). Run from the repo folder:

    python -m unittest discover -s tests -v
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pyspark.sql import SparkSession  # noqa: E402
import pyspark.sql.functions as F  # noqa: E402
import sysmon_pipeline as sp  # noqa: E402
import detection_rules as dr  # noqa: E402
from test_sysmon_pipeline import line, ev1, ev3, ev10, ev22, REAL_DATA  # noqa: E402  (fixtures only)

import tempfile  # noqa: E402


def rule(rule_id):
    return next(r for r in dr.RULES if r["id"] == rule_id)


class RuleEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spark = (SparkSession.builder.master("local[2]").appName("rule-tests")
                     .config("spark.ui.enabled", "false").config("spark.ui.showConsoleProgress", "false")
                     .config("spark.sql.shuffle.partitions", "2").getOrCreate())
        cls.spark.sparkContext.setLogLevel("ERROR")
        sp.configure_spark(cls.spark)
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.spark.stop()
        cls.tmp.cleanup()

    def alerts(self, lines, rules=None):
        self.__class__.n = getattr(self.__class__, "n", 0) + 1   # a new file every call
        path = os.path.join(self.tmp.name, f"{self.id()}_{self.n}.json")
        with open(path, "w") as f:
            f.write("\n".join(lines))
        silver = sp.parse_sysmon(sp.load_bronze(self.spark, path))
        return dr.run_rules(self.spark, silver, rules or dr.RULES)

    # ---------------------------------------------------------- engine mechanics
    def test_lookup_values_are_escaped(self):
        values = ["it's", "\\currentversion\\run\\", "plain"]
        got = self.spark.sql(f"SELECT {dr.sql_array(values)} AS a").first().a
        self.assertEqual(got, values)

    def test_unknown_placeholder_fails_fast(self):
        with self.assertRaises(KeyError):
            dr.render("array_contains($no_such_list, x)", dr.LOOKUPS)

    def test_every_rule_returns_the_same_columns(self):
        df = self.alerts([ev1(1), ev22(2, "evil.example")])
        self.assertEqual(df.columns, dr.ALERT_COLUMNS)

    # ---------------------------------------------------------- rule behaviour
    def test_process_access_actor_is_the_source_process(self):
        # Event 10 has no ProcessGuid; the actor is SourceProcessGUID
        tool = "C:\\Temp\\tool.exe"
        rows = self.alerts([ev1(1, guid="{SRC}", image=tool, orig="tool.exe"),
                            ev10(2, tool, "C:\\Windows\\System32\\lsass.exe", "0x1010")],
                           [rule("R4_LSASS_MEMORY_READ")]).collect()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].actor_guid, rows[0].actor_user), ("{SRC}", "LAB\\Administrator"))

    def test_followup_confirms_only_a_matching_connection(self):
        r1 = [rule("R1_OFFICE_DNS_NON_MS")]
        hit = self.alerts([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;"), ev3(3, "1.2.3.4")], r1).first()
        miss = self.alerts([ev1(1), ev22(2, "evil.example", "::ffff:1.2.3.4;"), ev3(3, "8.8.8.8")], r1).first()
        self.assertTrue(hit.confirmed)
        self.assertFalse(miss.confirmed)

    def test_missing_domain_is_flagged_not_silently_dropped(self):
        raw = {"EventRecordID": "9", "UtcTime": "2023-01-27 11:30:14.000",
               "ProcessGuid": "{AAAAAAAA-0000-0000-0000-000000000001}",
               "Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"}
        self.assertEqual(self.alerts([line(22, raw)], [rule("R1_OFFICE_DNS_NON_MS")]).count(), 1)

    def test_user_falls_back_to_other_events_when_process_start_is_missing(self):
        r = self.alerts([ev22(2, "evil.example", "::ffff:1.2.3.4;"), ev3(3, "1.2.3.4")],
                        [rule("R1_OFFICE_DNS_NON_MS")]).first()
        self.assertEqual((r.actor_user, r.user_source), ("LAB\\Administrator", "other_event"))

    # ---------------------------------------------------------- real data
    @unittest.skipUnless(os.path.exists(REAL_DATA), "sample data file not present")
    def test_real_sample_rule_counts(self):
        silver = sp.parse_sysmon(sp.load_bronze(self.spark, REAL_DATA))
        alerts = dr.run_rules(self.spark, silver).cache()
        counts = {r.rule_id: r["count"] for r in alerts.groupBy("rule_id").count().collect()}
        self.assertEqual(counts, {"R1_OFFICE_DNS_NON_MS": 1, "R5_RUN_KEY_WRITE": 2,
                                  "R6_NETWORK_FROM_USER_WRITABLE_DIR": 6,
                                  "R7_DNS_FILE_SHARING_SERVICE": 1, "R8_ARCHIVE_THEN_OFFICE_OPEN": 3})
        self.assertEqual(alerts.filter("rule_id = 'R8_ARCHIVE_THEN_OFFICE_OPEN' AND confirmed").count(), 1)
        # the generic R1 must agree with the hand-written detect_office_dns()
        r1 = alerts.filter("rule_id = 'R1_OFFICE_DNS_NON_MS'").select(
            "event_time", F.col("evidence").alias("query_name"),
            F.col("followup_count").alias("connections_after_lookup"), F.col("confirmed").alias("connected"))
        fn = sp.detect_office_dns(silver).select(*r1.columns)
        self.assertEqual((r1.exceptAll(fn).count(), fn.exceptAll(r1).count()), (0, 0))


if __name__ == "__main__":
    unittest.main()
```
