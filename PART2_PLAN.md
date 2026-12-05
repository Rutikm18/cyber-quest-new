# Part 2: complete step-by-step guide (detection engineering)

**What this is:** every step to finish Part 2, in order, with the exact code, the output you should see, the edge cases, and how to test. **You run every step yourself.**

**What I ran before writing this** (on a copy of your code: `origin/main` + the Part 1 `logged_time` edits, pyspark 4.3.0, Linux):
- the module changes below → **43 of 43 tests pass**
- a "break it on purpose" check: I planted **10 different bugs**, one at a time, and **each one made a test fail** (section 7)
- all notebook cells below, **twice, top to bottom, on the real data**, with the same results both times
- the Java fix for cell 1 (Step 0) on Linux

**Two choices I made because you said "use that approach". Drop them if you want:**
1. A new result column, **`seconds_after_open`**: seconds between Word starting and the DNS lookup (2.668 here).
2. The **MITRE mapping T1221 (Template Injection)**, marked **"likely", not proven** (reasons in Step 7).

---

## 0. The big picture

The README asks for three things in Part 2: (1) a query that **proves the hypothesis**, (2) a **result table with triage columns**, (3) your **design process, documented**.

```
Step 0  Fix cell 1 (Java path)              → notebook runs on any machine, not only your Mac
Step 1  Finish Part 1 edits (logged_time)   → if not done yet
Step 2  Module: 5 small edits               → detect_office_dns() returns record id, timing, earliest port
Step 3  Tests: 1 helper fix + 11 new tests  → 43 tests OK
Step 4  Notebook: markdown + 12 code cells  → explore → 6 stages → cross-check → funnel → traps
Step 5  Edge factors                        → what can go wrong, and which test proves it's handled
Step 6  Testing strategy                    → 7 layers, incl. "break it on purpose"
Step 7  Write-up (ADS headings)             → the "design process documented" part
Step 8  Final checks                        → Restart & Run All, tests, git
```

**Two layers that check each other** (the core idea, worth saying in the interview):
```
Layer 1  NOTEBOOK   step-by-step Spark SQL views     → easy to read, shows the reasoning
Layer 2  MODULE     detect_office_dns() + unit tests → reusable, tested
Check    both must return exactly the same rows      → two independent methods agree = confidence
```

---

## Step 0. Fix cell 1 (Java path)

**Problem:** cell 1 always sets `JAVA_HOME` to your Mac's Homebrew path. On any other machine (the grader's, the devcontainer) that folder doesn't exist and Spark fails to start (`JAVA_GATEWAY_EXITED`; I reproduced it).

**Change** in cell 1:
```python
os.environ["JAVA_HOME"] = "/opt/homebrew/opt/openjdk@21"
```
**to:**
```python
_MAC_JAVA = "/opt/homebrew/opt/openjdk@21"          # my Mac; other machines use their own Java
if "JAVA_HOME" not in os.environ and os.path.isdir(_MAC_JAVA):
    os.environ["JAVA_HOME"] = _MAC_JAVA
```
**Why:** only set it if nobody set it already **and** the folder exists. On your Mac nothing changes. Elsewhere, Spark uses that machine's Java.

**Check:** Restart kernel → run cell 1 and the Spark cell → no error.

---

## Step 1. Finish Part 1 first (if not done)

Apply the `logged_time` edits we did earlier (a–f in our chat), then run the tests: **`Ran 32 tests ... OK`**. Part 2 doesn't use `logged_time`, but the test counts below assume these edits are in. Without them, expect **41** instead of 43 at the end of Step 3.

---

## Step 2. Module: 5 small edits in `detect_office_dns()` (`sysmon_pipeline.py`)

Each edit: **find** the first block, **replace** it with the second.

**Edit 2a: keep the Windows record id of the DNS event** (so an analyst can find the original log line)
```python
                 .select("computer", "process_guid", "process_id", "event_time", "image", "image_name",
                         "query_name", "query_ips")
```
→
```python
                 .select("computer", "event_record_id", "process_guid", "process_id", "event_time",
                         "image", "image_name", "query_name", "query_ips")
```

**Edit 2b: keep the process start time from Event 1**
```python
                  .select("computer", "process_guid", F.col("user").alias("proc_user"),
```
→
```python
                  .select("computer", "process_guid", F.col("event_time").alias("proc_start_time"),
                          F.col("user").alias("proc_user"),
```

**Edit 2c: seconds between the program starting and the lookup**
```python
    j = (j.filter(by_path | by_orig)
          .withColumn("matched_by", F.when(by_path, "image").otherwise("original_file_name")))
```
→
```python
    j = (j.filter(by_path | by_orig)
          .withColumn("matched_by", F.when(by_path, "image").otherwise("original_file_name"))
          # how long after the Office program started did it make this lookup? (null if no Event 1)
          .withColumn("seconds_after_open", F.round(
              F.expr("(unix_millis(event_time) - unix_millis(proc_start_time)) / 1000.0"), 3)
              .cast("double")))   # plain number (the division gives a DECIMAL)
```
Why each part:
- `unix_millis` turns a timestamp into milliseconds since 1970, so subtracting two of them gives milliseconds.
- `/ 1000.0` turns that into seconds, and `round(..., 3)` keeps milliseconds.
- `.cast("double")`: dividing by `1000.0` gives a DECIMAL type, which prints as `Decimal('2.668')` in Python. A test caught this.
- If there is no Event 1 (the process started before logging began), `proc_start_time` is NULL, so the result is NULL, not a wrong number.

**Edit 2d: output the new columns**
```python
    keep = ["event_time", "computer", "proc_user", "logon_id", "process_id", "image", "matched_by",
```
→
```python
    keep = ["event_time", "computer", "event_record_id", "proc_user", "logon_id", "process_id", "image",
            "matched_by", "proc_start_time", "seconds_after_open",
```

**Edit 2e: the port of the EARLIEST connection, every run**
```python
                  F.first("n_port").alias("dest_port"))
```
→
```python
                  F.min_by("n_port", "net_time").alias("dest_port"))  # port of the EARLIEST connection
```
**Why:** after a join, Spark's `first()` can return a different row on different runs (Spark's docs say so). `min_by(port, time)` always takes the port from the row with the smallest time. **Question you may get:** *"You still use `first()` for the other columns. Why is that OK?"* Answer: inside one group (one DNS event), those columns have the **same value on every row**, because they come from the one DNS event and its one process start. Only the connection columns differ between rows, and those use `count`, `min` and `min_by`.

---

## Step 3. Tests (`tests/test_sysmon_pipeline.py`)

**Edit 3a: fix the test helper (a real bug that a new test exposed)**
```python
    def silver(self, lines, **kw):
        path = os.path.join(self.tmp.name, f"{self.id()}.json")
```
→
```python
    def silver(self, lines, **kw):
        # a NEW file every call: Spark reads lazily, so reusing one name lets a later write
        # change what an earlier DataFrame sees
        self.__class__.n_files = getattr(self.__class__, "n_files", 0) + 1
        path = os.path.join(self.tmp.name, f"{self.id()}_{self.n_files}.json")
```
**Why:** Spark is **lazy**: `self.silver(...)` only *plans* to read the file, and the read happens later at `.first()`. The window test builds two DataFrames in one test. With one file name, the second write replaced the file before the first DataFrame was read, so the first DataFrame saw the **second** one's data and the test failed for the wrong reason. A unique name per call fixes it. *Good interview story: "a test failed, and the bug was in my test, not my detection. Here's how I found it."*

**Edit 3b: add 11 tests.** Paste this block **just above** the line `    # ---------------------------------------------------------- tier A / tier B fields`:
```python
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
```

**What each test proves:**

| Test | It proves | Why it matters |
|---|---|---|
| `dest_port_comes_from_the_earliest_connection` | the port shown is from the first connection | `first()` could show any of them |
| `seconds_after_open_and_record_id` | 11:30:11.000 → 11:30:14.500 = **3.5** s; record id carried | the new columns are right |
| `seconds_after_open_is_null_without_process_start` | no Event 1 → NULL, no crash, still alerts | process started before logging |
| `connection_exactly_at_window_end_counts_but_not_after` | 60.000 s counts, 60.001 s doesn't | off-by-one on `<=` vs `<` |
| `connection_before_the_lookup_is_not_counted` | a connection 1 ms **before** the lookup isn't proof | the lookup must come first |
| `ipv6_answer_is_matched` | IPv6 answers work like IPv4 | no IPv4-only assumption |
| `cname_only_answer_cannot_prove_a_connection` | an answer with only an alias name (no IP) gives `[]`, and the alert stays, `connected = false` | still alerts, just unproven |
| `same_guid_on_another_host_is_not_joined` | a connection on **another computer** with the same GUID isn't joined | GUIDs are unique per host, not globally |
| `trailing_dot_microsoft_domain_is_flagged_not_missed` | `ecs.office.com.` (DNS root dot) is flagged | the error direction is safe: noise, not a missed attack |
| `missing_domain_is_flagged_not_silently_dropped` | a lookup with **no domain** still alerts | `NOT (NULL)` is NULL, and filters drop NULL rows |
| `real_sample_seconds_after_open` | real file: **2.668** s, port **443**, record **342184** | ties the tests to the actual data |

**Run** (Terminal, in the repo folder, venv active):
```bash
python -m unittest discover -s tests -v
```
**Expected:** `Ran 43 tests ... OK` (41 if Step 1 isn't done).

**Important:** after editing `sysmon_pipeline.py`, **restart the notebook kernel**. Python keeps the old version of an imported module in memory, so the notebook won't see your edits until you restart.

---

## Step 4. Notebook cells (Part 2 section)

Put these under `## Part 2: Detection Engineering`, in this order. Before each code cell, add a **short markdown cell in your own words** (I give the idea; you write it).

**First, a markdown cell at the top of Part 2:**
- **Hypothesis:** an Office program (Word, Excel, ...) looks up a domain that is not a known Microsoft domain, because a malicious document makes it fetch something.
- **Approach:** start from Splunk's published rule for this exact case (*Windows Spearphishing Attachment Connect To None MS Office Domain*: Event 22, Office program, not an Office domain). Then add: process context (Event 1), connection proof (Event 3), and safer matching (lower-case names, renamed programs, true sub-domains only).
- **Why not `query_name = 'www.mediafire.com'`:** that only finds what I already know. Attackers change domains easily (Pyramid of Pain). The rule must find the **behavior**.

### Cell A: setup (helper + lookup tables)
*Markdown above it (your words):* Setup: one helper that checks each step's row count, and two lookup tables (Office programs, allowed Microsoft domains) taken from the module so the SQL and the function use the same lists.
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

### Cell E1: explore - which programs look up which domains?
*Markdown above it (your words):* Explore first: which programs look up which domains? What does normal look like here? Which rows are not Microsoft?
```python
# Explore BEFORE writing the rule: what normal looks like in this file.
# non_microsoft = the domain matches none of the allowlist suffixes.
# COUNT(DISTINCT ...) because the LEFT JOIN could repeat a row if two suffixes matched.
spark.sql("""
SELECT d.image_name,
       d.query_name,
       COUNT(DISTINCT d.computer, d.event_record_id) AS lookups,
       MAX(w.suffix) IS NULL                          AS non_microsoft
FROM sysmon_silver d
LEFT JOIN lkp_allowed_domains w
       ON d.query_name_lc = w.suffix OR endswith(d.query_name_lc, concat('.', w.suffix))
WHERE d.event_code = 22
GROUP BY d.image_name, d.query_name
ORDER BY non_microsoft DESC, d.image_name, d.query_name
""").show(50, truncate=False)
```
**Expected:**
```
image_name           query_name                         lookups non_microsoft
svchost.exe          oneclient.sfx.ms                   1       true    <- Microsoft (OneDrive) but not on the list; not Office, so no alert
winword.exe          www.mediafire.com                  1       true    <- the only Office row that is true
<unknown process>    ecs.office.com                     1       false
officeclicktorun.exe ecs.office.com                     2       false
... 10 more rows, all false (Office updater, svchost, and Word looking up *.office.com / *.office.net)
```

### Cell E2: explore - how soon after Word opened did it look each domain up?
*Markdown above it (your words):* Timing: how many seconds after Word started did it look up each domain? A document that fetches something from the internet does it within seconds of opening.
```python
# Timing tells the story: a document that pulls something from the internet does it
# seconds after it opens. Join each Office DNS lookup to the start (Event 1) of the same process.
spark.sql("""
SELECT d.image_name, d.query_name, d.event_time AS lookup_time, p.event_time AS proc_start_time,
       CAST(round((unix_millis(d.event_time) - unix_millis(p.event_time)) / 1000.0, 3) AS DOUBLE)
           AS seconds_after_open
FROM sysmon_silver d
JOIN lkp_office_apps a ON d.image_name = a.app
JOIN sysmon_silver p
  ON p.event_code = 1 AND p.computer = d.computer AND p.process_guid = d.process_guid
WHERE d.event_code = 22
ORDER BY seconds_after_open
""").show(truncate=False)
```
**Expected:**
```
8 rows, all winword.exe, proc_start_time 2023-01-27 11:30:11.855
ecs.office.com                      2.102
support.content.office.net          2.106
www.mediafire.com                   2.668   <- 0.56 s after Word's own start-up lookups
augloop.office.com                 39.049
messaging.lifecycle.office.com     48.535
metadata.templates.cdn.office.net  50.256
binaries.templates.cdn.office.net  50.362
uci.cdn.office.net                 54.251
```

### Cell B: Stage 1 - every DNS lookup
*Markdown above it (your words):* Stage 1: start wide, with every DNS lookup, so each later filter shows what it removes.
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
*Markdown above it (your words):* Stage 2: keep lookups made by an Office program, matched by file name or by the original file name at start (catches a renamed WINWORD.EXE).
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
*Markdown above it (your words):* Stage 3: remove known Microsoft domains. Exact or true sub-domain match only, so `notoffice.com` is not allowed. Anti-join so a missing domain is not silently dropped.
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
*Markdown above it (your words):* Stage 4: DNS events have no user, command line or hash. Get them from the start event of the same process (computer + process_guid). Also: seconds from start to lookup.
```python
# Stage 4: the DNS event has no user, command line or hash. Get them from the process start
# (Event 1) of the SAME process: join on computer + process_guid (never on path or PID).
# LEFT JOIN: if the process started before logging began, we still alert, with blank context.
stage("p2_s4_context", """
SELECT d.*,
       p.event_time AS proc_start_time,
       CAST(round((unix_millis(d.event_time) - unix_millis(p.event_time)) / 1000.0, 3) AS DOUBLE)
           AS seconds_after_open,
       p.user AS proc_user, p.logon_id, p.process_id, p.command_line,
       p.parent_image, p.parent_command_line, p.sha256,
       p.current_directory, p.integrity_level
FROM p2_s3_unusual d
LEFT JOIN (SELECT * FROM sysmon_silver WHERE event_code = 1) p
       ON d.computer = p.computer AND d.process_guid = p.process_guid
""", expected=1, cols="event_time, seconds_after_open, proc_user, parent_image, command_line")
```
**Expected:**
```
p2_s4_context: 1 rows (expected 1) -> OK
seconds_after_open 2.668 | user WIN-HOST-CTUS-A\Administrator | parent C:\Windows\explorer.exe | ...WINWORD.EXE" /n "C:\Temp\asyncrat\loader\asyncrat.doc" /o ""
```

### Cell F: Stage 5 - did it connect? (proof)
*Markdown above it (your words):* Stage 5: proof. Did the same process connect out to an IP the lookup returned, within 60 seconds?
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
*Markdown above it (your words):* Stage 6: the result table, one row per suspicious lookup, with the columns an analyst needs to triage.
```python
# Stage 6: one row per suspicious lookup, with the columns an analyst needs for triage.
stage("p2_detections", """
SELECT d.event_time, d.computer, d.event_record_id, d.proc_user, d.logon_id, d.process_id,
       d.image, d.matched_by, d.proc_start_time, d.seconds_after_open, d.query_name, d.query_ips,
       d.command_line, d.parent_image, d.parent_command_line, d.sha256,
       d.current_directory, d.integrity_level,
       c.connections_after_lookup, c.first_connection, c.first_dest_ip, c.first_dest_port,
       c.connections_after_lookup > 0 AS connected
FROM p2_s4_context d
JOIN p2_s5_connection c USING (computer, event_record_id)
""", expected=1, cols="event_time, query_name, seconds_after_open, connected")

df_detections = spark.table("p2_detections")
df_detections.show(truncate=False, vertical=True)
```
**Expected:**
```
p2_detections: 1 rows (expected 1) -> OK
event_time 2023-01-27 11:30:14.523 | event_record_id 342184 | proc_start_time 2023-01-27 11:30:11.855 | seconds_after_open 2.668
proc_user WIN-HOST-CTUS-A\Administrator | query_name www.mediafire.com
connections_after_lookup 3 | first_connection 2023-01-27 11:30:14.528 | first_dest_ip 104.16.54.48 | first_dest_port 443 | connected true
```

### Cell H: cross-check SQL vs the tested function
*Markdown above it (your words):* Check: two independent methods (step-by-step SQL, tested Python function) must return the same rows.
```python
# Two independent implementations must agree: the step-by-step SQL above and
# detect_office_dns() in sysmon_pipeline.py (covered by the unit tests).
key = ["event_time", "computer", "event_record_id", "proc_user", "query_name", "command_line",
       "sha256", "seconds_after_open", "connections_after_lookup", "first_connection",
       "dest_port", "connected"]
from_function = detect_office_dns(df_silver).select(*key)
from_sql = df_detections.withColumnRenamed("first_dest_port", "dest_port").select(*key)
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
*Markdown above it (your words):* Funnel: how many rows each condition removed (16 → 8 → 1).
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
*Markdown above it (your words):* Traps: prove the three mistakes I avoided (narrow allowlist, look-alike domain, NULL domain).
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

**The stage table** (put it in a markdown cell after Cell G, or in the README):

| Stage | Question | Condition | Expected | If it doesn't match |
|---|---|---|---|---|
| 1 | What DNS lookups exist? | `event_code = 22` | **16** | Not 16: the parse changed. Re-run Part 1 and check `validate_silver`. |
| 2 | Made by an Office app? | `image_name` in the list, **or** Event 1 `OriginalFileName` in the list | **8** (all winword.exe) | 13: you matched "office" anywhere in the path (ClickToRun, OfficeSetup). 0: you compared `WINWORD.EXE` without lower-casing. |
| 3 | Non-Microsoft domain? | anti-join: domain = suffix OR ends with `.` + suffix | **1** (`www.mediafire.com`) | 0: allowlist too broad. More than 1: suffix match without the leading dot, or no lower-casing. |
| 4 | Who, what document, how soon? | LEFT JOIN Event 1 on `computer` + `process_guid` | **1**, user filled in, `seconds_after_open` = 2.668 | User empty: joined on the wrong key (path or PID). Fewer rows: INNER instead of LEFT. |
| 5 | Did it really connect? | LEFT JOIN Event 3: outbound, same process, IP in `query_ips`, 0–60 s after | **1**, 3 connections, first at `11:30:14.528`, `104.16.54.48:443` | 0 connections: `::ffff:` not stripped, or `logged_time` used instead of `event_time`. More than 1 row: no `GROUP BY`. |
| 6 | Analyst view | columns for triage | **1** | — |
| ✔ | SQL and function agree? | `exceptAll` both ways | **0 / 0** | One of the two changed: compare stage by stage. |

---

## Step 5. Edge factors: what can go wrong, and what proves it's handled

**How to read this table:** "Handled" means a test fails if someone breaks it. "Blind spot" means the rule **cannot** see it. You don't fix those; you **write them down** (Step 7). Saying "my rule can't see X, and here's what would" is a strong answer in an interview.

### A. Matching the program

| # | Edge case | What goes wrong | How it's handled | Proved by |
|---|---|---|---|---|
| A1 | Upper/lower case (`WINWORD.EXE`, `Root` vs `root`) | missed detection | compare `image_name` (lower-cased file name only) | `test_process_name_is_lowercased_for_comparison` |
| A2 | Renamed Word (`invoice.exe`) | missed detection | also match Event 1 `OriginalFileName` (stored inside the program file) | `test_renamed_office_binary_is_caught_by_original_filename` |
| A3 | "office" anywhere in the path | false alerts (ClickToRun, OfficeSetup) | exact list of Office program names | stage 2 = 8, not 13 |
| A4 | Non-Office program looks up a strange domain | not this rule's job | ignored on purpose | `test_non_office_program_is_ignored` |
| A5 | New Outlook (`olk.exe`) isn't in `OFFICE_APPS` | missed if the attack uses new Outlook | **to check**: I believe new Outlook runs as `olk.exe`, but I didn't verify it. Add it only after you check | — |
| A6 | DNS event has `<unknown process>` (1 row here: `ecs.office.com`) | the program is unknown, so no program-based rule can match it | **blind spot**: count it in data quality | Cell E1 |

### B. Matching the domain

| # | Edge case | What goes wrong | How it's handled | Proved by |
|---|---|---|---|---|
| B1 | Look-alike: `notoffice.com` | **bypass**: `LIKE '%office.com'` says it's allowed | `= suffix OR endswith('.' + suffix)` | `test_lookalike_domain_is_not_allowlisted`, Cell J |
| B2 | Domain is NULL (missing) | row **silently dropped** (`NOT(NULL)` is NULL) | `coalesce(..., '')` in the function; `LEFT ANTI JOIN` in SQL | `test_missing_domain_is_flagged_not_silently_dropped`, Cell J |
| B3 | Upper-case domain (`ECS.OFFICE.COM`) | false alert | compare `query_name_lc` (lower-cased in Part 1) | by design, no direct test |
| B4 | Trailing dot `ecs.office.com.` | false alert (not a miss) | safe direction. Strip the dot in Part 3 if it ever appears (0 rows here) | `test_trailing_dot_microsoft_domain_is_flagged_not_missed` |
| B5 | Allowlist too small (`oneclient.sfx.ms` is Microsoft OneDrive, but not on the list) | false alert if an Office app looks it up | review before adding; here only svchost looked it up, so no alert | Cell E1 |
| B6 | Allowlist too big (sharepoint, onedrive, blob storage) | **attacker-hosted files pass** | user-content services left out **on purpose** (comment in the module) | — |
| B7 | Legit file-hosting (mediafire, dropbox) | threat intel may call it "clean" | the rule is about **behavior**, not reputation | — |
| B8 | Failed lookups (`QueryStatus` ≠ 0) | a dead attacker domain would be missed if filtered | no filter on status | all 16 are 0 here |

### C. Joins and time

| # | Edge case | What goes wrong | How it's handled | Proved by |
|---|---|---|---|---|
| C1 | Join on path or PID | wrong process (PIDs are reused; path case differs) | `computer` + `process_guid` | by design: every join test uses the GUID (no test plants a PID join) |
| C2 | Same GUID on two hosts | connections from another computer joined | `computer` in every join | `test_same_guid_on_another_host_is_not_joined` |
| C3 | No Event 1 (process started before logging) | alert lost with INNER JOIN | LEFT JOIN: alert with blank context, NULL `seconds_after_open` | `test_missing_process_start_event_still_alerts_with_blank_context`, `test_seconds_after_open_is_null_without_process_start` |
| C4 | Inbound connection | false proof | `initiated = true` (outbound only) | `test_inbound_connection_does_not_count_as_proof` |
| C5 | Connection to an IP the lookup didn't return | false proof | `array_contains(query_ips, dest_ip)` | `test_connection_to_a_different_ip_is_not_counted` |
| C6 | `::ffff:1.2.3.4` in answers | proof never matches | cleaned to `1.2.3.4` in Part 1 (`query_ips`) | `test_dns_answers_are_cleaned_to_plain_ips` |
| C7 | IPv6 answer | proof missed | same array match, no IPv4-only code | `test_ipv6_answer_is_matched` |
| C8 | Only an alias name (CNAME) in the answer | no IP, so no proof | alert stays, `connected = false` | `test_cname_only_answer_cannot_prove_a_connection` |
| C9 | Window edge: exactly 60 s | off-by-one | `<=` (inclusive) | `test_connection_exactly_at_window_end_counts_but_not_after` |
| C10 | Connection **before** the lookup | false proof | `net_time >= event_time` | `test_connection_before_the_lookup_is_not_counted` |
| C11 | Connection after 60 s | not counted (could be real) | 60 s is a choice: say why. Here the first connection is 5 ms after the lookup | `test_late_connection_is_not_counted` |
| C12 | Many connections per lookup | row blow-up | `GROUP BY` the DNS event; count + earliest | stage 5 = 1 row, 3 connections |
| C13 | Which port to show | changes between runs | `min_by(port, time)` | `test_dest_port_comes_from_the_earliest_connection` |
| C14 | Using `logged_time` instead of `event_time` | wrong order: the DNS event was written 1.76 s **after** it happened | detection uses `event_time` (UtcTime) | by design; Part 1 check `logged_before_event` |
| C15 | Duplicate Event 1 for one GUID | duplicate alert rows | function: `dropDuplicates`; SQL: stage count `assert` stops it | stage 4 = 1 |

### D. Blind spots (the rule can't see these, so document them)

| # | Blind spot | What would catch it |
|---|---|---|
| D1 | A **child** process does the lookup (macro → powershell) | Elastic's *Suspicious MS Office Child Process* (Word has 0 children here) |
| D2 | Connection straight to an IP, with no DNS lookup | Sigma's *Office Application Initiated Network Connection To Non-Local IP* (Word connected to **9 IPs that appear in no DNS answer** here) |
| D3 | DNS cache hit (no new lookup), DNS-over-HTTPS, or a web proxy | proxy or firewall logs |
| D4 | Domain on the allowlist but the attacker controls the content (SharePoint, OneDrive) | proxy logs with the full URL, and file-download events |
| D5 | Shared CDN IP (`104.16.x.x` is Cloudflare) | not a blind spot of the rule itself, but **threat intel on the IP is weak** (Part 3) |
| D6 | No baseline: 15 minutes, 2 hosts | can't measure the false-alert rate. Say so honestly |
| D7 | No email logs | can't prove the file **arrived by email** (the "spearphishing" part is inferred from the `.doc` in a 7-Zip-extracted folder) |
| D8 | The document's own hash isn't in the data | `sha256` is **WINWORD.EXE's** hash, not the `.doc`'s. Don't send it to threat intel as "the malware" |

### E. Notebook and environment

| # | Edge case | Handled by |
|---|---|---|
| E1 | Old cell output saved (your parse cell showed a stale `54`) | Restart → Run All before saving |
| E2 | Edited the module but the notebook uses the old one | restart the kernel after module edits |
| E3 | Mac-only Java path | Step 0 |
| E4 | Times shown in your local timezone (IST) | `configure_spark()` sets UTC |
| E5 | Running a cell twice stacks results | `CREATE OR REPLACE` views (tested: second run is the same) |
| E6 | `LIKE` with Windows backslashes errors in Spark SQL | never use `LIKE` on paths. Use `image_name` or `contains()` |

---

## Step 6. Testing strategy: 7 layers

| Layer | What | Where | Result |
|---|---|---|---|
| 1. Unit tests | tiny fake events, one behavior per test | `tests/` | 43 OK |
| 2. Edge-case tests | the 11 new tests (Step 3) | `tests/` | included above |
| 3. Real-data tests | the whole real file → exactly 1 alert with known values | `tests/` | 2.668 s, 443, 342184 |
| 4. Notebook asserts | every stage checks its row count and stops if wrong | `stage()` helper | 16 → 8 → 1 → 1 → 1 → 1 |
| 5. Two methods agree | step-by-step SQL vs the Python function, `exceptAll` both ways | Cell H | 0 / 0 |
| 6. Break it on purpose | plant a bug, see that a test fails, undo it | by hand | 10 of 10 caught (below) |
| 7. Fresh run | Restart kernel → Run All, twice; same output | notebook | — |

**Layer 6 in detail: does each test really guard something?** I made 10 copies of the function, each with one bug, and ran all tests on each:

| Bug planted | Caught by |
|---|---|
| removed "connection must be after the lookup" | `test_connection_before_the_lookup_is_not_counted` |
| window `<=` changed to `<` | `test_connection_exactly_at_window_end_counts_but_not_after` |
| removed `computer` from the connection join | `test_same_guid_on_another_host_is_not_joined` |
| removed "IP must be in the DNS answer" | `test_connection_to_a_different_ip_is_not_counted`, `test_cname_only_answer...` |
| removed "outbound only" | `test_inbound_connection_does_not_count_as_proof` |
| `endswith(s)` instead of `endswith("." + s)` | `test_lookalike_domain_is_not_allowlisted` |
| removed the `OriginalFileName` match | `test_renamed_office_binary_is_caught_by_original_filename` |
| INNER instead of LEFT join to Event 1 | `test_missing_process_start_event...`, `test_seconds_after_open_is_null...` |
| port of the **latest** connection instead of the earliest | `test_dest_port_comes_from_the_earliest_connection` |
| removed the NULL-domain guard | `test_missing_domain_is_flagged_not_silently_dropped` (**this test didn't exist at first; this check is how I found the gap**) |

**Try two of these yourself** (good for the interview: "I checked my tests can actually fail"):
1. In `sysmon_pipeline.py`, change `name.endswith("." + s)` to `name.endswith(s)` → run the tests → `test_lookalike_domain_is_not_allowlisted` fails → **undo**.
2. Delete the line `                    & (net.net_time >= j.event_time)` → `test_connection_before_the_lookup_is_not_counted` fails → **undo**.

**About "retries":** Part 2 reads a local file. Nothing fails at random, so a retry gives the same wrong answer. You need the **"if it doesn't match"** column instead. Real retries (with backoff, for timeouts and HTTP 429) belong in **Part 3**, for threat-intel API calls.

---

## Step 7. Write-up: markdown cell at the end of Part 2 (Palantir ADS headings, in your own words)

**ADS** (Alerting and Detection Strategy, from Palantir) is a standard way to document a detection. Use its headings; keep each to 1–3 sentences.

- **Goal:** find an Office program that resolves a non-Microsoft domain, and show who opened what and whether it connected.
- **Categorization (MITRE ATT&CK):**
  - **T1566.001** Phishing: Spearphishing Attachment (the hypothesis)
  - **T1204.002** User Execution: Malicious File (the user opened `asyncrat.doc`)
  - **T1221** Template Injection: **likely, not proven.** Evidence:
    1. the source log file is named `sysmon_office_doc_abuses_rels.log` (your `_source_file` column). `.rels` files in a Word document hold links to outside resources, such as a remote template.
    2. the mediafire lookup is **2.668 s** after Word started, **0.56 s** after Word's own start-up lookups. That's too fast for a person to read the document and click a link, so it looks automatic.
    3. Word starts **no child processes**, so this isn't the usual macro → PowerShell pattern.

    **What would prove it:** the `.doc` itself (its `.rels` file) or proxy logs showing the URL fetched. Neither is in the data.
- **Strategy abstract:** Event 22 (DNS) → Office program → not on the allowlist → add context from Event 1 → proof from Event 3 within 60 s.
- **Technical context:** Event 22 has no user, hash or command line, so join Event 1 on `computer` + `process_guid`. `initiated = true` means outbound. Order by `event_time` (when it happened), not `logged_time` (when Windows wrote it).
- **Blind spots and assumptions:** section D of Step 5 (D1–D8).
- **False positives:** documents with legitimate outside links or images, add-ins, Microsoft domains not on the list (example in this data: `oneclient.sfx.ms`). Tuning: add a domain only after review, never user-content services.
- **Validation:** 43 unit tests (11 for edge cases), the real-file test, stage counts 16 → 8 → 1, SQL vs function = 0 / 0, 10 of 10 planted bugs caught.
- **Priority:** Splunk ships the basic rule as *Hunting* (too noisy to alert on alone). Connection proof, process context and timing make it alert-worthy. Severity is set in Part 3.
- **Response:** who (user, host, logon id), what (document path from the command line, parent `explorer.exe`, Word's hash), where to (domain, IPs, port 443), when (2.668 s after open). Next steps: proxy logs for the full URL; collect `C:\Temp\asyncrat\loader\asyncrat.doc`; search other hosts for the same domain; check what 7-Zip extracted at 11:29:57.

---

## Step 8. Final checks (in this order)

- [ ] `python -m unittest discover -s tests -v` → **43 OK**
- [ ] Notebook: **Kernel → Restart → Run All** → every stage says `OK`, Cell H says `0 | 0`
- [ ] Run All a **second time** → same output
- [ ] No stale outputs (search the saved notebook for `54`)
- [ ] Markdown above every code cell is in **your words**
- [ ] AI-usage log: what Claude proposed (min_by, seconds_after_open, edge tests, the test-helper fix, T1221 as "likely"), what you checked yourself, what Claude got wrong earlier (for example the "7 unknown DNS rows" claim, which was really 1)
- [ ] **Before any push:** the repo is **public**, and Rearc's README says the quest must not be shared. Make it **private** first.

---

## 9. Questions you may get in the interview (short answers)

| Question | Answer |
|---|---|
| Why not just search for mediafire? | It only finds what I already know. Attackers change domains in minutes; behavior is harder to change (Pyramid of Pain). |
| Why an allowlist and not a denylist? | A denylist only catches known services. The allowlist flags **any** new domain; a denylist can still raise severity in Part 3. |
| Why `process_guid` and not PID? | PIDs are reused. Sysmon's GUID is unique per process on a host. Plus `computer`, because GUIDs aren't unique across hosts. |
| Why LEFT JOIN to Event 1? | If the process started before logging began, there's no Event 1. An INNER JOIN would silently lose the alert. |
| Why 60 seconds? | The real connection came 5 ms after the lookup. 60 s leaves room for slow networks without joining unrelated later traffic. It's a parameter (`window_seconds`). |
| Why `event_time`, not `logged_time`? | Windows writes DNS events late (1.76 s here). Ordering by write time can put the connection **before** its lookup. |
| How do you know your tests work? | I planted 10 bugs; each made a test fail. One planted bug passed at first, which showed a missing test (NULL domain), so I added it. |
| What can't your rule see? | Child processes, direct-IP connections, DNS cache or DoH, allowlisted file-sharing. Each one has a rule that would catch it. |
| Is it T1221? | Likely, from the log file name and the 2.668 s timing. Not proven without the document or proxy logs. |
| What would you do with more time? | Benign baseline data to measure false alerts; Sigma-format rules; proxy logs; a rule for Office child processes. |

---

## 10. What I verified and what I didn't

**Verified (on a copy of your code, pyspark 4.3.0, Linux):** 43/43 tests; 10/10 planted bugs caught; all notebook cells twice on the real data (same results); SQL vs function 0/0; the Java fix starts Spark when the Mac path doesn't exist.

**Not verified:**
- your Mac (Java 21, your pyspark version), and the devcontainer image (Spark 4.0.3). The functions used (`min_by`, `unix_millis`, `endswith`) exist in Spark 3.3+, so they should work, but I didn't run them there.
- that new Outlook runs as `olk.exe` (A5)
- T1221 (an inference, see Step 7)
- that Splunk built this dataset to test this exact rule (a strong inference from the Attack Range host name and the `asyncrat` story)

---

## 11. Sources

- Splunk: [Windows Spearphishing Attachment Connect To None MS Office Domain](https://research.splunk.com/endpoint/1cb40e15-cffa-45cc-abbd-e35884a49766), [Spearphishing Attachments story](https://research.splunk.com/stories/spearphishing_attachments/)
- SigmaHQ (mirror): [Office Application Initiated Network Connection To Non-Local IP](https://detection.fyi/sigmahq/sigma/windows/network_connection/net_connection_win_office_outbound_non_local_ip)
- Elastic: [Suspicious MS Office Child Process](https://www.elastic.co/guide/en/security/current/suspicious-ms-office-child-process.html)
- Palantir: [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- MITRE ATT&CK: [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1221](https://attack.mitre.org/techniques/T1221/)
- Spark: [`first` (non-deterministic)](https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.functions.first.html), [`min_by`](https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.functions.min_by.html)
