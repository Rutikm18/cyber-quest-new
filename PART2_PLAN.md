# Part 2 plan: Office app → DNS lookup to an unusual domain

Everything in this plan was **run on the real data** (pyspark 4.3.0, your `sysmon_pipeline.py` with the Part 1 `logged_time` edits). The code cells in section 6 were run twice, top to bottom, with the same results both times. You still run each step yourself and write the markdown in your own words.

---

## 1. The goal, in one sentence

> *Find an Office program (Word, Excel, ...) that looks up a domain which is not a known Microsoft domain, then show the analyst who opened what, and whether the program really connected to the address it looked up.*

The README asks for three things in Part 2: a query that **proves the hypothesis**, a **result dataframe with triage columns**, and your **design process documented**. The plan covers all three.

---

## 2. What other companies do (research)

| Source | What they do | What we take from it |
|---|---|---|
| **Splunk**, *Windows Spearphishing Attachment Connect To None MS Office Domain* (T1566.001) | Sysmon Event 22, `Image` is an Office binary (winword, excel, powerpnt, onenote, msaccess, mspub, visio...), `QueryName` NOT `*.office.com` / `*.office.net`. Type **Hunting**. Ships an empty filter macro for false positives. Listed under the **AsyncRAT** and Spearphishing Attachments stories. | This is **the same hypothesis**. Your dataset comes from Splunk's Attack Range, and `asyncrat.doc` matches that story, so the file was very likely made to test this rule. That's my inference, not stated in the file. **Start from the industry rule, then improve it.** |
| **Splunk**, *Suspicious Process DNS Query Known Abuse Web Services* / *Windows Abused Web Services* | The opposite approach: a **denylist** of abused services (pastebin, discord, telegram, ...). | Denylists only catch known services. Our allowlist catches **any** non-Microsoft domain. A denylist works better as a severity booster (Part 3). |
| **SigmaHQ**, *Office Application Initiated Network Connection To Non-Local IP* and *...Over Uncommon Ports* | Uses Sysmon **Event 3** (network), not DNS: Office opening connections to public IPs or unusual ports. | Covers a **blind spot** of the DNS rule: a connection straight to an IP, with no lookup. We use Event 3 as **proof** after the lookup. |
| **Elastic**, *Suspicious MS Office Child Process* | Office starting cmd, powershell, mshta, and so on. | Covers another **blind spot**: a child process does the lookup, not Word. Word has **no child processes** in this data, so we document it instead of building it. |
| **Microsoft Defender**, `DeviceNetworkEvents` (`InitiatingProcessFileName =~ "winword.exe"`, `RemoteUrl`) | The same idea in KQL, on Defender's own data. | Shows the logic carries across tools, which supports normalization in Part 3. |
| **Trend Micro** AsyncRAT campaign analysis | AsyncRAT delivered through **legitimate file-hosting services** (Dropbox, WebDAV behind Cloudflare). | Attackers host payloads on **legitimate** services, so domain reputation alone isn't enough, and threat intel may call mediafire "clean". Detect the **behavior**. I found no report tying AsyncRAT to MediaFire specifically. |

**Frameworks that shape the write-up:**
- **Palantir ADS** (Alerting and Detection Strategy): the headings for your Part 2 markdown (section 7).
- **Pyramid of Pain** (David Bianco): domains and hashes are easy for attackers to change, and behavior is hard. That's why the rule must **not** be `query_name = 'www.mediafire.com'`.
- **MITRE ATT&CK**: T1566.001 Spearphishing Attachment, T1204.002 User Execution: Malicious File.
- **Detection as code** (how Splunk, Elastic and Sigma ship rules): the rule lives in versioned code, has unit tests, and is tested against recorded attack data. You already have this with `sysmon_pipeline.py`, 32 tests, and the real-file test.

---

## 3. The approach: two layers that check each other

```
Layer 1  NOTEBOOK   step-by-step Spark SQL views     → easy to read, shows the reasoning (for the grader)
Layer 2  MODULE     detect_office_dns() + unit tests → reusable, tested (for "production")
Check    CROSS-CHECK both must return the same rows  → two independent methods agree = confidence
```

**Why this is low-friction and reusable:**
1. **One helper, `stage()`**: each step is *create view → count → compare with expected → show*. Every step looks the same, so there's less to read and fewer mistakes.
2. **Views build on views** (`p2_s1_dns` → `p2_s2_office` → ...). Each step is small and can be inspected on its own.
3. **Lookup tables, not lists pasted into SQL**: `lkp_office_apps` and `lkp_allowed_domains` come from `OFFICE_APPS` / `ALLOW_SUFFIXES` in the module. To tune, change one list and both layers follow. This is how Splunk lookups and macros, and Sentinel watchlists, work.
4. **Re-runnable**: `CREATE OR REPLACE` means running a cell twice gives the same result (tested).
5. **Fails loudly**: every step `assert`s its expected count, so a wrong result stops the notebook instead of quietly passing.

**About "retries":** these Spark queries read a local file, so nothing fails at random and nothing needs retrying. If a count is wrong, retrying gives the same wrong count. What you need instead is the **"if it doesn't match"** column in section 4: the likely cause and the fix. **Real retries (with backoff) belong in Part 3**, for threat-intel API calls, which can time out or hit rate limits (HTTP 429).

---

## 4. The stages

| Stage | Question it answers | Condition | Expected | If it doesn't match |
|---|---|---|---|---|
| 1 | What DNS lookups exist? | `event_code = 22` | **16** | Not 16: the parse changed. Re-run Part 1 and check `validate_silver`. |
| 2 | Which were made by an Office app? | `image_name` in the Office list, **or** Event 1 `OriginalFileName` in the list | **8** (all winword.exe) | 13: you matched "office" in the path (ClickToRun, OfficeSetup). 0: you compared `WINWORD.EXE` without lower-casing. |
| 3 | Which go to a non-Microsoft domain? | NOT (domain = suffix OR domain ends with `.` + suffix) | **1** (`www.mediafire.com`) | 0: allowlist too broad. 8: you matched only exact domains, so sub-domains like `ecs.office.com` aren't allowed. (A missing leading dot doesn't change the count here, but lets `notoffice.com` through: see Cell J.) |
| 4 | Who, and what document? | LEFT JOIN Event 1 on `computer` + `process_guid` | **1**, user filled in | User empty: joined on the wrong key (path or PID). An INNER JOIN also gives 1 row here, but in other data it would drop alerts for processes started before logging (failure #7). |
| 5 | Did it really connect? | LEFT JOIN Event 3: outbound, same process, IP in `query_ips`, 0–60 s after | **1**, `connections_after_lookup = 3`, first at `11:30:14.528`, `104.16.54.48:443` | 0 connections: `::ffff:` not stripped, or the time condition reversed (connection *before* the lookup). 3 rows instead of 1: forgot `GROUP BY`. |
| 6 | Analyst view | the columns for triage | **1** | — |
| ✔ | Do SQL and function agree? | `exceptAll` both ways | **0 / 0** | Difference: one of the two changed. Compare stage by stage. |

---

## 5. Failure areas (each small thing), and how each is handled

| # | What can go wrong | Effect | How it's handled | Evidence |
|---|---|---|---|---|
| 1 | Case differences (`WINWORD.EXE` vs `winword.exe`; `root` vs `Root`) | missed detection | compare `image_name` (lower-cased file name) | path differs between Event 1 and Event 22 in this data |
| 2 | Matching "office" anywhere in the path | false positives (ClickToRun, OfficeSetup) | exact list of Office app names | 13 vs 8 rows |
| 3 | `LIKE '%office.com'` | **look-alike bypass**: `notoffice.com` counts as allowed | `= suffix OR endswith('.' + suffix)` | Cell J: `True` vs `False` |
| 4 | `NOT (...)` when the domain is NULL | row **silently dropped** | `LEFT ANTI JOIN` keeps it | Cell J: `0` vs `1` |
| 5 | Hard-coding `mediafire` | only finds what you already knew | behavior rule + allowlist | Pyramid of Pain |
| 6 | Joining on path or PID | wrong process (PIDs are reused; path case differs) | `computer` + `process_guid` | — |
| 7 | INNER JOIN to Event 1 | alert lost if the process started before logging | LEFT JOIN, blank context still alerts | 3 of 16 DNS rows (svchost ×2, unknown ×1) have no Event 1 |
| 8 | Event 3 joined without limits | many-to-many blow-up; false "connected" | same process + resolved IP + outbound + time window, then `GROUP BY` the DNS event | — |
| 9 | Ordering by the log-write time | wrong sequence | `event_time` (UtcTime) | DNS logged 1.76 s before its connection, though they happened 5 ms apart |
| 10 | `first()` after a join | value can change between runs (Spark docs) | `min_by(value, event_time)` | fix proposed in section 8 |
| 11 | Renamed Office binary | missed detection | `OriginalFileName` from Event 1 | unit test `test_renamed_office_binary...` |
| 12 | DNS answers as `::ffff:1.2.3.4` | connection proof never matches | `query_ips` cleaned in Part 1 | — |
| 13 | Allowlist too broad (sharepoint, onedrive, blob storage) | attacker-hosted files pass | small reviewed list; user-content services left out on purpose | — |
| 14 | A **child** process does the lookup (macro → powershell) | missed | **blind spot**: documented (Elastic's child-process rule covers it) | Word has 0 children here |
| 15 | Connection by IP with no DNS, DNS cache, DoH or proxy | missed | **blind spot**: documented (Sigma's Event 3 rule covers part of it) | Word connected to **9 IPs that appear in no DNS answer** in this data |
| 16 | Failed lookups (`QueryStatus` ≠ 0) | an attacker domain that is down would be missed if filtered | don't filter on status | all 16 here are status 0 |
| 17 | Trailing dot (`ecs.office.com.`) | false positive (not a miss) | note it; strip it if it appears | 0 in this data |
| 18 | Reading `sha256` as the document's hash | wrong threat-intel conclusion | it's the hash of **WINWORD.EXE**; the `.doc` hash isn't in the data | `D2E821…` = WinWord.exe |
| 19 | Old notebook state | wrong or stale output | Restart → Run All before saving | your parse cell showed a stale `54` |
| 20 | Timezone shown as IST | times off by 5.5 h | `configure_spark()` | already done |

---

## 6. Notebook cells (tested; paste into the Part 2 section in this order)

Put each cell under `## Part 2: Detection Engineering`. Before each code cell, add a short markdown cell in your own words: **what this step does, and why**.

### Cell A: setup (helper + lookup tables)
```python
# Part 2 setup: one helper + two small lookup tables.
# The lookups come from the module, so the SQL below and detect_office_dns() use the SAME lists.
from sysmon_pipeline import OFFICE_APPS, ALLOW_SUFFIXES

WINDOW_SECONDS = 60   # a connection counts as "after the lookup" if it starts within 60 s

def stage(view, sql, expected, cols="*", order_by=None, n=20):
    """Create (or replace) a view from SQL, check its row count, show it.
    Safe to re-run: CREATE OR REPLACE never stacks old results."""
    spark.sql(f"CREATE OR REPLACE TEMP VIEW {view} AS {sql}")
    got = spark.table(view).count()
    print(f"{view}: {got} rows (expected {expected}) -> {'OK' if got == expected else 'MISMATCH'}")
    show_sql = f"SELECT {cols} FROM {view}" + (f" ORDER BY {order_by}" if order_by else "")
    spark.sql(show_sql).show(n, truncate=False)
    assert got == expected, f"{view}: expected {expected} rows, got {got}"

spark.createDataFrame([(a.lower(),) for a in OFFICE_APPS], "app STRING") \
     .createOrReplaceTempView("lkp_office_apps")
spark.createDataFrame([(s.lower(),) for s in ALLOW_SUFFIXES], "suffix STRING") \
     .createOrReplaceTempView("lkp_allowed_domains")
spark.table("lkp_allowed_domains").show()
```
**Expected:**
```
+-------------------+
|             suffix|
+-------------------+
|         office.com|
|         office.net|
|      microsoft.com|
|microsoftonline.com|
+-------------------+
```

### Cell B: Stage 1 - every DNS lookup
```python
# Stage 1: start wide. Every DNS lookup (Sysmon Event 22), so later filters show what they remove.
stage("p2_s1_dns", """
SELECT computer, event_record_id, event_time, process_guid,
       image, image_name, query_name, query_name_lc, query_ips
FROM sysmon_silver
WHERE event_code = 22
""", expected=16, cols="event_time, image_name, query_name", order_by="event_time")
```
**Expected:**
```
p2_s1_dns: 16 rows (expected 16) -> OK   (then 16 lookups: 8 winword.exe, 4 officeclicktorun.exe, 2 svchost.exe, 1 officesetup.exe, 1 <unknown process>)
```

### Cell C: Stage 2 - made by an Office app
```python
# Stage 2: keep lookups made by an Office app.
# Matched by program file name (lower-cased) OR by OriginalFileName at process start (Event 1),
# so a renamed WINWORD.EXE is still caught. LEFT JOINs: no rows are lost by the joins themselves.
stage("p2_s2_office", """
SELECT d.*,
       CASE WHEN a.app IS NOT NULL THEN 'image' ELSE 'original_file_name' END AS matched_by
FROM p2_s1_dns d
LEFT JOIN lkp_office_apps a
       ON d.image_name = a.app
LEFT JOIN (SELECT DISTINCT s.computer, s.process_guid
           FROM sysmon_silver s
           JOIN lkp_office_apps o ON lower(s.original_file_name) = o.app
           WHERE s.event_code = 1) r
       ON d.computer = r.computer AND d.process_guid = r.process_guid
WHERE a.app IS NOT NULL OR r.process_guid IS NOT NULL
""", expected=8, cols="event_time, image_name, query_name, matched_by", order_by="event_time")
```
**Expected:**
```
p2_s2_office: 8 rows (expected 8) -> OK   (all winword.exe, matched_by = image)
```

### Cell D: Stage 3 - domain is not on the allowlist
```python
# Stage 3: drop lookups to known Microsoft domains.
# A domain is allowed only if it IS a suffix (office.com) or a TRUE sub-domain (x.office.com).
# LEFT ANTI JOIN = "keep rows with NO match". Unlike NOT(...), it keeps a row whose domain is NULL
# instead of silently dropping it.
stage("p2_s3_unusual", """
SELECT d.*
FROM p2_s2_office d
LEFT ANTI JOIN lkp_allowed_domains w
       ON d.query_name_lc = w.suffix
       OR endswith(d.query_name_lc, concat('.', w.suffix))
""", expected=1, cols="event_time, image_name, query_name, query_ips")
```
**Expected:**
```
p2_s3_unusual: 1 rows (expected 1) -> OK
|2023-01-27 11:30:14.523|winword.exe|www.mediafire.com|[104.16.54.48, 104.16.53.48]|
```

### Cell E: Stage 4 - who and what (process context)
```python
# Stage 4: the DNS event has no user, command line or hash. Get them from the process start
# (Event 1) of the SAME process: join on computer + process_guid (never on path or PID).
# LEFT JOIN: if the process started before logging began, we still alert, with blank context.
stage("p2_s4_context", """
SELECT d.*,
       p.user AS proc_user, p.logon_id, p.process_id, p.command_line,
       p.parent_image, p.parent_command_line, p.sha256,
       p.current_directory, p.integrity_level
FROM p2_s3_unusual d
LEFT JOIN (SELECT * FROM sysmon_silver WHERE event_code = 1) p
       ON d.computer = p.computer AND d.process_guid = p.process_guid
""", expected=1, cols="event_time, proc_user, parent_image, command_line, integrity_level")
```
**Expected:**
```
p2_s4_context: 1 rows (expected 1) -> OK
user WIN-HOST-CTUS-A\Administrator | parent C:\Windows\explorer.exe | ...WINWORD.EXE" /n "C:\Temp\asyncrat\loader\asyncrat.doc" /o "" | High
```

### Cell F: Stage 5 - did it connect? (proof)
```python
# Stage 5: did the same process then connect OUT to an IP the lookup returned, within the window?
# One output row per DNS event (computer + event_record_id). min_by = value from the EARLIEST
# connection, so the result is the same on every run.
stage("p2_s5_connection", f"""
SELECT d.computer, d.event_record_id,
       COUNT(n.dest_ip)                  AS connections_after_lookup,
       MIN(n.event_time)                 AS first_connection,
       min_by(n.dest_ip,   n.event_time) AS first_dest_ip,
       min_by(n.dest_port, n.event_time) AS first_dest_port
FROM p2_s4_context d
LEFT JOIN sysmon_silver n
       ON  n.event_code = 3
       AND n.initiated = true
       AND n.computer = d.computer
       AND n.process_guid = d.process_guid
       AND array_contains(d.query_ips, n.dest_ip)
       AND n.event_time >= d.event_time
       AND n.event_time <= d.event_time + INTERVAL {WINDOW_SECONDS} SECONDS
GROUP BY d.computer, d.event_record_id
""", expected=1)
```
**Expected:**
```
p2_s5_connection: 1 rows (expected 1) -> OK
|win-host-ctus-attack-range-212|342184|3|2023-01-27 11:30:14.528|104.16.54.48|443|
```

### Cell G: Stage 6 - final analyst view
```python
# Stage 6: one row per suspicious lookup, with the columns an analyst needs for triage.
stage("p2_detections", """
SELECT d.event_time, d.computer, d.proc_user, d.logon_id, d.process_id,
       d.image, d.matched_by, d.query_name, d.query_ips,
       d.command_line, d.parent_image, d.parent_command_line, d.sha256,
       d.current_directory, d.integrity_level,
       c.connections_after_lookup, c.first_connection, c.first_dest_ip, c.first_dest_port,
       c.connections_after_lookup > 0 AS connected
FROM p2_s4_context d
JOIN p2_s5_connection c USING (computer, event_record_id)
""", expected=1, order_by="event_time")

df_detections = spark.table("p2_detections")
df_detections.show(truncate=False, vertical=True)
```
**Expected:**
```
p2_detections: 1 rows (expected 1) -> OK
event_time 2023-01-27 11:30:14.523 | proc_user WIN-HOST-CTUS-A\Administrator | query_name www.mediafire.com
connections_after_lookup 3 | first_connection 2023-01-27 11:30:14.528 | first_dest_ip 104.16.54.48 | first_dest_port 443 | connected true
```

### Cell H: cross-check SQL vs the tested function
```python
# Two independent implementations must agree: the step-by-step SQL above and
# detect_office_dns() in sysmon_pipeline.py (covered by the unit tests).
key = ["event_time", "computer", "proc_user", "query_name", "command_line", "sha256",
       "connections_after_lookup", "first_connection", "connected"]
from_function = detect_office_dns(df_silver).select(*key)
from_sql = df_detections.select(*key)
only_sql = from_sql.exceptAll(from_function).count()
only_fn = from_function.exceptAll(from_sql).count()
print("rows only in SQL:", only_sql, "| rows only in function:", only_fn)
assert only_sql == 0 and only_fn == 0, "SQL and function disagree"
print("SQL stages and detect_office_dns() agree.")
```
**Expected:**
```
rows only in SQL: 0 | rows only in function: 0
SQL stages and detect_office_dns() agree.
```

### Cell I: funnel (what each condition removed)
```python
spark.sql("""
SELECT '1 all DNS lookups' AS stage, COUNT(*) AS rows FROM p2_s1_dns
UNION ALL SELECT '2 made by an Office app',   COUNT(*) FROM p2_s2_office
UNION ALL SELECT '3 domain not allowlisted',  COUNT(*) FROM p2_s3_unusual
UNION ALL SELECT '4 + process context',       COUNT(*) FROM p2_s4_context
UNION ALL SELECT '5 + connection proof',      COUNT(*) FROM p2_detections
""").show(truncate=False)
```
**Expected:**
```
|1 all DNS lookups       |16  |
|2 made by an Office app |8   |
|3 domain not allowlisted|1   |
|4 + process context     |1   |
|5 + connection proof    |1   |
```

### Cell J: robustness checks (the traps, proven)
```python
# 1) Same result with Splunk's published allowlist (only *.office.com and *.office.net)?
splunk_style = spark.sql("""
SELECT COUNT(*) FROM p2_s2_office
WHERE NOT (endswith(query_name_lc, '.office.com') OR endswith(query_name_lc, '.office.net'))
""").first()[0]
print("Splunk-style allowlist result:", splunk_style, "row(s)")

# 2) Look-alike trap: LIKE '%office.com' wrongly allows 'notoffice.com'
print("'notoffice.com' LIKE '%office.com'      ->", spark.sql("SELECT 'notoffice.com' LIKE '%office.com'").first()[0])
print("endswith('notoffice.com', '.office.com') ->", spark.sql("SELECT endswith('notoffice.com', '.office.com')").first()[0])

# 3) NULL trap: NOT(...) silently drops a row whose domain is NULL; the anti-join keeps it
print("NOT(...) keeps a NULL-domain row:", spark.sql(
    "SELECT COUNT(*) FROM (SELECT CAST(NULL AS STRING) AS q) WHERE NOT endswith(q, '.office.com')").first()[0])
print("anti-join keeps a NULL-domain row:", spark.sql("""
    SELECT COUNT(*) FROM (SELECT CAST(NULL AS STRING) AS q) d
    LEFT ANTI JOIN lkp_allowed_domains w ON d.q = w.suffix OR endswith(d.q, concat('.', w.suffix))""").first()[0])
```
**Expected:**
```
Splunk-style allowlist result: 1 row(s)
'notoffice.com' LIKE '%office.com'      -> True
endswith('notoffice.com', '.office.com') -> False
NOT(...) keeps a NULL-domain row: 0
anti-join keeps a NULL-domain row: 1
```

---

## 7. Markdown for Part 2 (Palantir ADS headings; write in your own words)

Put one markdown cell **at the top of Part 2** (before Cell A), and one **at the end** (after Cell J).

**Top: hypothesis and approach**
- **Hypothesis** in one sentence (section 1).
- **Approach**: start from Splunk's published rule (Event 22 + Office image + not an Office domain), then add three things: process context (Event 1), connection proof (Event 3), and safer matching (lower-case, renamed binaries, true sub-domain allowlist).
- **Why not `query_name = 'www.mediafire.com'`**: Pyramid of Pain. The rule must find the *behavior*, for any domain.

**End: the ADS summary**
- **Goal**: what the rule finds.
- **ATT&CK**: T1566.001 Spearphishing Attachment, T1204.002 User Execution: Malicious File.
- **Technical context**: Event 22 has no user, hash or command line, so we join Event 1 on `computer` + `process_guid`. Event 3 `initiated = true` means outbound. `event_time` is used, not `logged_time`.
- **Blind spots and assumptions**: rows 14 and 15 of section 5; only 2 hosts and 15 minutes (no baseline); no email logs (can't prove the file came by email); no proxy logs (can't see the full URL or what was downloaded); the document's own hash isn't in the data.
- **False positives**: legitimate documents with external links or images, add-ins, Microsoft domains not on the list. Tuning: add a domain to the lookup only after review, never user-content services.
- **Validation**: 33 unit tests, the real-file test, the stage counts (16 → 8 → 1), and the SQL-vs-function cross-check = 0 / 0.
- **Priority**: Splunk ships this as *Hunting* (noisy alone). Connection proof and context make it alert-worthy. Severity is set in Part 3.
- **Response**: who opened what (user, document, parent), what it contacted (domain, IPs, port), next steps (proxy logs for the URL, get the `.doc` from `C:\Temp\asyncrat\loader\`, check other hosts for the same domain). Details in Part 3.

---

## 8. Proposed module fix (needs your OK)

In `detect_office_dns`, the `dest_port` uses `F.first(...)`, which Spark documents as able to change between runs. `min_by` always takes the port of the **earliest** connection.

**`sysmon_pipeline.py`**, in the `return (j.groupBy("dns_id")...` block. Change:
```python
                  F.first("n_port").alias("dest_port"))
```
to:
```python
                  F.min_by("n_port", "net_time").alias("dest_port"))  # port of the EARLIEST connection
```

**`tests/test_sysmon_pipeline.py`**: add above `def test_alert_carries_process_id_and_logon_id(self):`
```python
    def test_dest_port_comes_from_the_earliest_connection(self):
        late = json.loads(ev3(3, "1.2.3.4", t="2023-01-27 11:30:20.000"))     # port 443, later
        early = json.loads(ev3(4, "1.2.3.4", t="2023-01-27 11:30:15.000"))
        raw = json.loads(early["_raw"]); raw["DestinationPort"] = "8443"; early["_raw"] = json.dumps(raw)
        df = self.silver([ev1(1), ev22(2, "evil.example"), json.dumps(late), json.dumps(early)])
        r = sp.detect_office_dns(df).first()
        self.assertEqual((r.connections_after_lookup, r.dest_port), (2, 8443))
```
Result: `Ran 33 tests ... OK`. **To be honest:** the old `first()` code also passed this test 5 times out of 5 on this tiny data, so I can't show it failing. The fix gives a guarantee that the old code didn't have.

---

## 9. Order of work (checklist)

- [ ] 0. Finish Part 1 (the `logged_time` edits, 32 tests passing) and push
- [ ] 1. Answer the 4 decisions in the chat
- [ ] 2. Markdown: hypothesis and approach (section 7, top)
- [ ] 3. Cell A (setup) → check the 4 suffixes print
- [ ] 4. Cells B to G, one at a time, **predicting the count before you run each**
- [ ] 5. Cell H (cross-check) → `0 | 0`
- [ ] 6. Cells I and J (funnel, traps)
- [ ] 7. Markdown: ADS summary (section 7, end)
- [ ] 8. Module fix (section 8) → `Ran 33 tests ... OK`
- [ ] 9. Restart → Run All → Save → commit → push
- [ ] 10. AI-usage log: what Claude proposed, what you checked, what was wrong

---

## 10. Sources

- Splunk: [Windows Spearphishing Attachment Connect To None MS Office Domain](https://research.splunk.com/endpoint/1cb40e15-cffa-45cc-abbd-e35884a49766) (read from search results; the page itself is blocked in my session)
- Splunk: [Suspicious Process DNS Query Known Abuse Web Services](https://research.splunk.com/endpoint/3cf0dc36-484d-11ec-a6bc-acde48001122), [Windows Abused Web Services](https://research.splunk.com/network/01f0aef4-8591-4daa-a53d-0ed49823b681/), [Spearphishing Attachments story](https://research.splunk.com/stories/spearphishing_attachments/)
- Splunk blog: [AsyncRAT Crusade: Detections and Defense](https://www.splunk.com/en_us/blog/security/asyncrat-crusade-detections-and-defense) (**not read**: blocked in my session)
- SigmaHQ (mirror): [Office Application Initiated Network Connection To Non-Local IP](https://detection.fyi/sigmahq/sigma/windows/network_connection/net_connection_win_office_outbound_non_local_ip), [...Over Uncommon Ports](https://detection.fyi/sigmahq/sigma/windows/network_connection/net_connection_win_office_uncommon_ports)
- Elastic: [Suspicious MS Office Child Process](https://www.elastic.co/guide/en/security/current/suspicious-ms-office-child-process.html), [Sysmon Event ID 22 audit policy](https://www.elastic.co/docs/reference/security/prebuilt-rules/audit_policies/windows/sysmon_eventid22_dns_query)
- Microsoft: [DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
- Trend Micro: [Analyzing a multi-stage AsyncRAT campaign via MDR](https://www.trendmicro.com/en_us/research/26/a/analyzing-a-a-multi-stage-asyncrat-campaign-via-mdr.html)
- Palantir: [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- MITRE ATT&CK: [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/)
- Spark: [`first` (non-deterministic)](https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.functions.first.html), [`min_by`](https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.functions.min_by.html)

**What I tested:** all cells in section 6 (run twice, on the real data), the SQL-vs-function cross-check, the traps in Cell J, and the module fix with your full test suite (33 OK). **What I didn't test:** your Mac setup. **Not verified:** that Splunk built this dataset for this exact rule (it's a strong inference).
