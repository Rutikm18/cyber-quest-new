# Part 1 Approach: Load and Parse the Sysmon Sample

> DRAFT for my README. I must be able to explain every line in the interview, so rewrite it in my own words.
> Numbers below were measured on the sample file. Field tiers A and B were reviewed and approved, then implemented and tested.

## Frameworks I followed

| Framework | Used for |
|---|---|
| **Medallion architecture** (bronze, silver) | Keep raw data untouched; do all cleaning in a second layer, so I can re-run if I make a mistake |
| **Data-quality dimensions** (completeness, validity, uniqueness, consistency, timeliness) | Decide what to check after parsing |
| **MITRE ATT&CK data sources** (Process, File, Network Traffic, Windows Registry) and the **Sysmon event reference** | Decide which fields matter for a security analyst, not only for this hypothesis |
| **Field priority tiers P0 to P3** (my own simple scheme, below) | Explain why each field was kept or left out |
| **Task template**: Goal, Approach, Why, Finding, Check, Limits | Keep each small task consistent and easy to review |

**Field priority tiers**

| Tier | Meaning | Example |
|---|---|---|
| P0 | Needed to prove the hypothesis | `Image`, `QueryName`, `UtcTime`, `ProcessGuid` |
| P1 | Needed for an analyst to triage the alert | `CommandLine`, `ParentImage`, `Hashes`, `User` |
| P2 | Not needed for this hypothesis, but important for a security analyst hunting around it | `GrantedAccess`, registry `TargetObject`, `PipeName` |
| P3 | Excluded: Windows event metadata or noise | `Opcode`, `Keywords`, `CallTrace` |

---

## Task 1.1: Set up the environment
- **Goal:** a repeatable local Spark environment.
- **Approach:** local Python venv (`pyspark`, `pandas`, `ipykernel`) plus Java 21. Not Docker.
- **Why:** it already works, it is faster, and the README says the devcontainer is only validated on amd64 while my laptop is arm64. `requirements.txt` stays the single source of dependencies.
- **Check:** the notebook starts a Spark session.
- **Limit:** Java must be installed separately. The notebook sets `JAVA_HOME` in its first cell.

## Task 1.2: Understand the log source before parsing
- **Goal:** know what the data is, so I parse it correctly.
- **Approach:** profile the file with plain Python (counts per event type, per host, per field, time range) before touching Spark.
- **Finding:**
  - Source: **Sysmon** (`Microsoft-Windows-Sysmon/Operational`), forwarded by the Splunk Universal Forwarder and parsed by a Cribl pipeline into JSON lines.
  - Size: **28,017 events**, **2 Windows hosts** (a workstation with 23,506 events, a domain controller with 4,511), **15 minutes** (2023-01-27, 11:19:47 to 11:34:46 UTC).
  - 12 event types: file delete (23) 11,483; process access (10) 9,673; registry set (13) 4,125; file create (11) 1,790; network (3) 648; process start (1) 248; pipe connected (18) 17; **DNS (22) 16**; pipe created (17) 7; file time changed (2) 5; image load (7) 4; registry create/delete (12) 1.
  - Each line has a few outer fields (`Computer`, `EventCode`, `User`, `Description`, `_time`) and the rest of the event as JSON text inside `_raw`. `_raw` holds **70 distinct fields** across all event types.
- **Traps I found (and handled):**
  1. `Name`, `Guid`, `SystemTime`, `ProcessID`, `ThreadID` have stray single quotes, so I use the clean `UtcTime`.
  2. Process names change case (`WINWORD.EXE`, `Microsoft Shared` vs `microsoft shared`), so I compare lower-cased.
  3. `&lt;unknown process&gt;` is XML-escaped, so I unescape it.
  4. DNS answers look like `::ffff:1.2.3.4;`, but network events store `1.2.3.4`, so I clean them to match.
  5. `UserID` is `S-1-5-18` (SYSTEM) on **all** 28,017 events. It is the Sysmon service account, **not** the user of the process, so I do not use it.
  6. The outer `host` is one constant value (`f2c75b47cbb7`). It is the Cribl node, **not** the endpoint, so I use `Computer`.
  7. The DNS event has no user, hash or command line. They come from joining to the process-start event on `ProcessGuid`.
- **Limit:** one source type, 15 minutes, no email, proxy or Windows Security logs.

## Task 1.3: Load the data (bronze)
- **Goal:** get the file into Spark without changing it.
- **Approach:** `spark.read.json` in PERMISSIVE mode, so bad lines are kept and reported, not dropped. Add three lineage columns: `_source_file`, `_ingest_ts`, `_corrupt_record`.
- **Why:** bronze is the audit copy. If my parsing has a bug, I fix it and re-run from bronze.
- **Check:** **28,017 rows**, 13 columns (the original 10 plus the 3 lineage columns).
- **Limit:** inferred schema. If a feed adds a field, bronze picks it up silently, and silver validation reports it.

## Task 1.4: Choose which fields to parse (silver)
- **Goal:** keep what a security analyst needs, not just what this hypothesis needs, and explain it.
- **Approach:** list all 70 `_raw` fields, see which event types carry each, and assign a tier.
- **Parsed: 38 of 70 raw fields (54%)** plus 4 outer fields = 19 hypothesis/triage fields + 8 tier A + 11 tier B. The silver table has **54 columns** (the parsed fields plus derived ones such as `md5`, `sha256`, `query_ips`, `image_name`).

| Tier | Hypothesis and triage fields (the original 19) | Why |
|---|---|---|
| P0 | `Image`, `QueryName`, `QueryResults`, `QueryStatus`, `UtcTime`, `ProcessGuid`, `EventRecordID`, `Computer`, `EventCode` | Proves "Office app resolved a domain", links events, and gives a unique key and a time |
| P1 | `ParentProcessGuid`, `ParentImage`, `CommandLine`, `ParentCommandLine`, `OriginalFileName`, `Hashes`, `CurrentDirectory`, `IntegrityLevel`, `DestinationIp`, `DestinationHostname`, `DestinationPort`, `TargetFilename`, `User`, `Description` | Who, what ran, from where, with which file, and whether it connected |

- **Added after reviewing security-relevant fields beyond the hypothesis (approved, 19 fields):**

| Tier | Fields | Event | Why a security analyst wants them | What the sample shows |
|---|---|---|---|---|
| P1 | `RuleName` | all | The sensor's own tag (technique-style labels such as `T1137`) | Fires on Office installer activity, so it is context and not proof |
| P1 | `Initiated`, `Protocol`, `SourceIp`, `SourcePort` | 3 | Direction (inbound or outbound) and full connection details | All 46 of Word's connections are outbound (`Initiated = true`) TCP, 43 to port 443 and 3 to port 80. The detection now counts only outbound connections. |
| P1 | `LogonId`, `ProcessId`, `ParentProcessId` | 1 and others | Link to a logon session and to other tools. I use `ProcessId` (the real program), never `ProcessID` (the logging service: one value per host). | Word ran in logon session `0x24446e` with PID 4200. |
| P2 | `SourceImage`, `TargetImage`, `GrantedAccess`, `SourceProcessGUID`, `TargetProcessGUID` | 10 | Credential theft (for example LSASS access) | 9,673 events; 146 target LSASS, only by `aurora-agent.exe` and `svchost.exe`. Nothing suspicious. |
| P2 | `TargetObject`, `Details` | 13 | Persistence (registry changes) | 4,125 events, mostly the Office installer |
| P2 | `ImageLoaded`, `Signed`, `SignatureStatus` | 7 | Unsigned or odd code loaded | 4 events, all signed and valid |
| P2 | `PipeName` | 17, 18 | PowerShell and malware pipes | 24 events; 2 PowerShell host pipes |

- **Deliberately excluded (P3):** `CallTrace` (long, 9,673 rows), `Archived` and `IsExecutable` (file-delete noise), and Windows metadata (`Task`, `Opcode`, `Keywords`, `Level`, `Version`, `ThreadID`, `Name`, `Guid`, `Channel`, `SystemTime`, `UserID`, `ProcessID`). That is 12 metadata fields and 3 noise fields.
- **Parked for later (17, optional):** `Company`, `Product`, `FileVersion`, `Signature`, `CreationUtcTime`, `PreviousCreationUtcTime`, `EventType`, `DestinationPortName`, `SourcePortName`, `DestinationIsIpv6`, `SourceIsIpv6`, `SourceHostname`, `LogonGuid`, `TerminalSessionId`, `SourceProcessId`, `SourceThreadId`, `TargetProcessId`. Any of them can be added with one line, or read ad hoc with `get_json_object` on `_raw`.
- **Count check:** 19 + 8 + 11 = 38 parsed; 17 parked; 15 excluded; total 70.
- **Why this selection:** parse what the hypothesis and triage need, plus the few extra fields that let me say "I also checked for credential access and persistence". Adding a field is one line in a config map.
- **Limit:** event 10 and 13 are 49% of the file and mostly noise from security tools and the Office installer.

## Task 1.5: Parse and clean (silver)
- **Goal:** one flat table, with clean, comparable values.
- **Approach:** `from_json` with an explicit field list (config-driven), then clean:
  - XML entities unescaped
  - the `Hashes` text split into `md5`, `sha256`, `imphash`
  - DNS answers cleaned to a list of plain IPs (non-IP text such as CNAME entries is dropped)
  - lower-cased helper columns (`image_name`, `query_name_lc`)
  - `event_time` from `UtcTime`
  - a `parse_failed` flag and an `is_unknown_process` flag
  - all timestamps forced to UTC, in Spark and in Python (my laptop is IST, and Python showed times 5.5 hours off until I fixed it)
- **Why:** an explicit field list is faster, documented, and shows drift. `_raw` is kept as evidence.
- Types: `initiated` and `signed` are booleans; ports and process IDs are integers.
- **Check:** 54 columns; times such as `2023-01-27 11:30:14.523` match the log.
- **Limit:** only Sysmon. Another log type needs its own field map.

## Task 1.6: Validate the parse
- **Goal:** prove the parse is complete before building a detection on it.
- **Approach:** `validate_silver()` checks the data-quality dimensions:

| Dimension | Check | Result |
|---|---|---|
| Completeness | Required fields present per event type (1, 3, 7, 10, 11, 13, 17, 18, 22) | 0 missing |
| Validity | Valid JSON, valid timestamp, known event code | 0 / 0 / 0 failures |
| Uniqueness | No repeated `(computer, event_record_id, event_code)` | 0 duplicates |
| Consistency | Row count unchanged from bronze to silver | 28,017 = 28,017 |
| Timeliness | All times in UTC | confirmed |

- `strict=True` stops the run if anything fails.
- **Limit:** it checks structure, not whether the content is true.

## Task 1.7: Test it
- **Goal:** make sure the parser keeps working when logs change.
- **Approach:** 22 unit tests for the parser (`tests/test_sysmon_pipeline.py`) with small made-up log lines, plus real-file checks (row counts, the LSASS findings, distinct process IDs). I also broke the code on purpose in a copy to confirm the tests fail.
- **Found by testing:** a join crashed on duplicate column names; the "parse failed" flag missed bad JSON; Python displayed the wrong timezone.
- When I added tiers A and B, the stricter validation flagged my own test data for missing the new fields, which shows the check works.
- **Run:** `python -m unittest discover -s tests -v` gives `Ran 84 tests ... OK` (the whole repo suite — Parts 1–3; 22 of them cover this parser).

---

## What Part 1 gives Part 2
- Event 22 (DNS): 16 lookups; 8 from `WINWORD.EXE`, 7 to Microsoft domains and **1 to `www.mediafire.com`**.
- Context found while profiling: at 11:29:57 `7zG.exe` extracted an archive into `C:\Temp\asyncrat\loader\`; at 11:30:11 Word opened `asyncrat.doc`; at 11:30:14.523 Word resolved mediafire; at 11:30:14.528 it connected to the resolved IP.
- Checked beyond the hypothesis: the only programs touching LSASS are `aurora-agent.exe` (90 events, access `0x40`) and `svchost.exe` (56 events, `0x1400`). Nothing suggests credential theft. Event 13 persistence-type keys come from the Office installer.
- The lab also installed Office during the capture (`OfficeSetup.exe`, `msiexec.exe`, 11:22 to 11:28), which explains the registry, file and process-access noise.

## Data gaps and assumptions
No email, proxy or Windows Security logs; one source type; 2 hosts; 15 minutes (no baseline); 7 DNS rows have `<unknown process>` and cannot be attributed; I cannot prove the document arrived by email.

## AI usage for Part 1
Used Claude for: environment troubleshooting, the parsing module, the tests and this write-up. What it got wrong: it miscounted the approved field total once (39 instead of 38), which I caught on recount; it first omitted the file hash from the parse; its first detection join crashed on duplicate column names; its "parse failed" flag missed bad JSON; it first printed times in my local timezone. What I verified myself: row counts, event counts, the Word timeline.
