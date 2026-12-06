# Solution: Office spearphishing → DNS lookup detection

## Result

The hypothesis holds. One alert, `ALERT-000001`: **severity High, confidence 75/100**. Nothing else in the 28,017 events alerts.

| Time (UTC, 2023-01-27) | Event on `win-host-ctus-attack-range-212` |
|---|---|
| 11:29:44 | 7-Zip (opened by the user from Explorer) extracts an archive into `C:\Temp\` |
| 11:29:57 | 7-Zip extracts files into `C:\Temp\asyncrat\loader\` (same logon session as Word) |
| 11:30:11 | user opens `asyncrat.doc` in Word (parent `explorer.exe`) |
| 11:30:14.523 | Word looks up `www.mediafire.com`, 2.7 s after it started |
| 11:30:14.528 | Word connects to `104.16.54.48:443`, an IP the lookup returned (3 connections in total) |
| 11:30:15–16 | Word's web cache (`INetCache\Content.MSO`) gets 2 files, deleted at once; their SHA-256 is logged |
| after 11:31:06 | nothing: no child process, no new program, no other outbound traffic, no autostart (data ends 11:34:46) |

## How to run

```bash
pip install -r requirements.txt            # Java 17+ also needed
cp .env.example .env                        # optional: URLhaus key (git ignores .env)
set -a; source .env; set +a                 # without a key, threat intel shows not_checked
jupyter notebook template_notebook.ipynb    # Kernel -> Restart & Run All
python -m unittest discover -s tests        # 111 tests
```

| Path | Contents |
|---|---|
| `sysmon_pipeline.py` | Part 1: load, parse, data-quality checks |
| `detections/`, `hunts/`, `lookups/` | Part 2: rules, analytics queries and lists, as files |
| `usecases.py` | Part 2: loads, checks and runs those files |
| `investigate.py` | Part 2 R2: one call that scopes an alert (chains the scoping hunts) |
| `alerting.py` | Part 3: OCSF, alert table, threat intel, confidence score |
| `tests/` | 111 unit tests (no network) |

---

# A. How I built it

I ran the quest as a hypothesis-driven hunt that ends in a production detection, using the **PEAK** framework (Splunk SURGe). The detection is written up with **Palantir ADS** (Alerting and Detection Strategy) in notebook Part 2.

| PEAK phase | Quest part | Question | Output |
|---|---|---|---|
| Prepare | Part 1 | Can I trust the data, and does it hold what the hypothesis needs? | `sysmon_silver`: clean, validated events |
| Execute | Part 2 | Is the hypothesis true, and can I detect it reliably? | rule `det_001` and its alert |
| Act | Part 3 | What does an analyst need to act on it? | OCSF alert table + threat intel + confidence score |

Throughout: look at the data before deciding, check claims against primary sources, and test every behaviour (then break the code on purpose to test the tests).

## Part 1: Load and parse (Prepare)

**Goal:** a clean, trusted dataset that contains the evidence the hypothesis needs.

| Step | What I did | Why | Result |
|---|---|---|---|
| Hypothesis → evidence | mapped it to ATT&CK **T1566.001** + **T1204.002**; expected trace: Office process start (Event 1) → DNS lookup (Event 22) → outbound connection (Event 3), linked by `ProcessGuid` | know which fields are essential before parsing | all three event types present |
| Profile first | counted events, hosts, fields and the time range in plain Python | parsing blind gives wrong fields | 28,017 Sysmon events, 2 hosts, 15 min, 12 event types, only 16 DNS events; 70 fields inside `_raw` |
| Bronze → silver | raw file loaded unchanged (bad lines kept and flagged); all cleaning in a second layer | a parsing bug is fixed by re-running; nothing is lost | 28,017 rows in both |
| Choose fields | ranked all 70 fields P0 (prove) / P1 (triage) / P2 (security context) / P3 (noise) | serve the analyst, not only this hypothesis | 38 parsed, 17 parked, 15 excluded |
| Quality gate | `validate_silver(strict=True)`: completeness, validity, uniqueness, consistency, timeliness | a detection on broken data fails silently | 0 problems; strict mode stops the run otherwise |

**Data traps found while profiling:**

| Field | Looks like | Actually | Handling |
|---|---|---|---|
| `UserID` | the user | SYSTEM (the Sysmon service) on every row | user taken from the process start |
| `host` | the endpoint | the Cribl worker (one value) | host taken from `Computer` |
| DNS `QueryResults` | IPs | `::ffff:1.2.3.4;` (Event 3 stores `1.2.3.4`) | cleaned to plain IPs, so the join works |
| Event 22 | complete | no user, command line or hash | joined to the process start |

## Part 2: Detection engineering (Execute)

**Goal:** an actionable rule that finds this attack, nothing else, and attacks like it.

| Step | What I did | Why | Result |
|---|---|---|---|
| Baseline first | analytics: DNS lookups by program; seconds after the Office app started | see normal before writing a rule | only one Office lookup outside Microsoft (see B2, B3) |
| Behaviour, not domain | alert when an Office app resolves a domain **not on the Microsoft allowlist**; MediaFire is never named | domains are cheap to change (Pyramid of Pain); this catches new ones | 1 match |
| Add context | join the process start on `computer + process_guid` | analyst needs user, document, parent, hash | user, document, parent and hash on the alert |
| Proof step | same process → outbound connection to an IP **this** lookup returned, within 60 s → `confirmed`, severity Medium → High | a lookup alone is noisy (Splunk ships the basic rule as Hunting) | confirmed, 5 ms later |
| Rules as files | each rule is one TOML file: SQL, status, severity, ATT&CK, ADS, `expected_on_sample`; shared logic written once as views | reviewed in git like code; the same file runs in the notebook, the tests and a job | `det_004` (Office → a script interpreter / LOLBin) added as a 2nd production rule for the main maldoc TTP (0 on this clean sample); 2 more kept `experimental` (fire only on installers here) |
| Validate | the real sample must give exactly 1 alert; small example logs that must and must not alert | the sample has one attack; edge cases need their own logs | tests + notebook assertion |
| Scope in one call (R2) | `investigate(spark, alerts)`: process → files → IP spread → logon session → host window → log coverage, each step fed from the alert row; a step that cannot run is skipped with the reason, a failing step does not stop the rest; read-only | one click for the analyst, but every step stays a small, tested hunt file that can be run alone | the full chain from 7-Zip to Word to MediaFire, and what the logs cannot show |

**Scoping traps the R2 hunts handle:** a shared CDN address also serves other sites (`other_domains_on_ip`); an IP points to a domain only near its lookup (`hours_around_lookup`); a connection with no logged lookup (DNS cache) is still found (`looked_up_domain = false`); a process started before the window but acting inside it still counts (filter on event time); Event 10 names its actor in `source_*`; agents are tagged by **full path** (a `splunkd.exe` in a Temp folder is not an agent) and never removed; the window is computed in Spark, because Python would shift it to the laptop's time zone.

**Rule details that prevent silent misses or false matches:**

| Choice | Reason |
|---|---|
| Office app matched by file name **or** `OriginalFileName` | catches a renamed `WINWORD.EXE` |
| allowlist = the domain or a **true** sub-domain (`endswith('.' + domain)`) | `notoffice.com` is not `office.com` |
| `coalesce(flag, false)` | a NULL flag would make `WHERE` drop the row silently |
| LEFT join on `computer + process_guid` | PIDs are reused; a lookup with no logged process start still alerts |
| no `QueryStatus` filter | a failed lookup to an attacker domain still matters |
| SharePoint, OneDrive **not** allowlisted | attackers host payloads on trusted services |

## Part 3: Additional steps (Act)

**Goal:** turn the detection into an alert an analyst can triage, share and trust.

| Step | What I did | Why | Result |
|---|---|---|---|
| Normalize | every DNS lookup as an **OCSF 1.10.0 DNS Activity** event (class 4003) | vendor-neutral (AWS Security Lake, Splunk), with classes for events **and** alerts; ECS and CIM are tied to one vendor | 16 events; ids checked against the OCSF schema files |
| Alert table | each alert as an **OCSF Detection Finding** (class 2004) in `alert`, plus a flat view `alert_flat` | OCSF to store and share; flat columns for the queue and dashboard | 1 row with who, what, when, why, threat intel, next steps |
| Alert id | `ALERT-000001` for people; a same-event hash in `finding_info.uid_alt` | readable id; re-runs never raise the same alert twice | stable across runs; `append_new_alerts` is the idempotent sink (skips seen `uid_alt`s, continues numbering) |
| Threat intel | **URLhaus** (abuse.ch) host lookup **+ RDAP** domain age, only for domain evidence | "has this host served malware?" and "is the domain newly registered?"; two independent sources, both free | `not_checked` without a key; the alert is always kept |
| Confidence | score 0–100 = base + points, each with a reason | severity = how bad; confidence = how sure, and why | **75 (High)** |

**Confidence score:**

| Evidence | Points |
|---|---|
| rule matched | base 30 (Low on its own) |
| proof connection | +25 |
| lookup within 10 s of the Office app starting | +10 |
| file-sharing domain (`lookups/file_sharing_domains.txt`) | +10 |
| URLhaus lists the host / host on a blocklist | +25 / +10, × source reliability (Admiralty **B** = 0.8) × 0.5 on shared services |
| newly-registered domain (**RDAP**, < 30 days) | +20 × source reliability (Admiralty **A** = 1.0) |
| not listed, no key, error | 0, never negative: a clean answer is not proof of safety |

Bands: under 40 Low, 40–69 Medium, 70+ High.

**Safe by design:**
- **What leaves:** only domain evidence is sent outside; host and user names stay inside.
- **The key:** read from the environment only, never written in code or the notebook.
- **Failures:** a failed lookup keeps the alert and records the reason.
- **Severity:** threat intel never changes it.

---

# B. How I analysed this hypothesis

The hypothesis says an Office app, opened from a phishing attachment, makes a suspicious web call that Sysmon DNS logging (forwarded by Cribl) can show. I answered it with one question per step. Each step names the notebook cell that holds its evidence (cell numbers are from **Kernel → Restart & Run All**).

### B1. Can I trust the data?
- **Cell:** Part 1 parse cell `[4]`, `validate_silver(df_silver, strict=True)`
- **Finding:** 28,017 rows, 0 problems: no parse failures, no missing times, no unknown event codes, no duplicates, no missing required fields for any event type.

![B1: data-quality report](evidence/b1-data-quality.png)

### B2. Which programs looked up which domains?
- **Cell:** 2.5 A1 `[8]`, `hunt_dns_by_process`
- **Finding:** 14 program/domain pairs, all on the workstation. Only 2 are not on the Microsoft allowlist:
  - **Word → `www.mediafire.com`**;
  - `svchost.exe` → `oneclient.sfx.ms`, a documented OneDrive update address from a program that is not an Office app, so it is out of scope.

![B2: DNS baseline by program](evidence/b2-dns-baseline.png)

### B3. When did Word make that lookup?
- **Cell:** 2.5 A2 `[9]`, `hunt_office_dns_timing`
- **Finding:** 2.7 s after Word started, among its first three lookups, while the document was loading. Word's other seven lookups, all to Microsoft, ran from 2.1 s to 54 s.

![B3: Office lookup timing](evidence/b3-timing.png)

### B4. Did Word actually connect to it?
- **Cell:** 2.6 detection rule `[10]`, `det_001`
- **Finding:** yes, the alert is `confirmed`:
  - **connections:** 3 to the returned IPs, the first 5 ms after the lookup, to `104.16.54.48:443`;
  - **who and what:** user `Administrator`; document `C:\Temp\asyncrat\loader\asyncrat.doc`; parent `explorer.exe`, so the user opened it;
  - **Word itself:** SHA-256 `D2E8…323D`.

![B4: detection result](evidence/b4-detection.png)

### B5. Does the rule find this and nothing else?
- **Cells:** 2.7 validation `[11]`; 2.12 rule library `[13]`
- **Finding:** exactly 1 alert, and the assertion passes. The two experimental rules fire only on the Teams, OneDrive and Office installers, which is why they stay out of production.

![B5: validation and rule library](evidence/b5-validation.png)

### B6. What else did the Word process do?
- **Cell:** 2.11 response pivot R1 `[12]`, `hunt_process_activity`
- **Finding:**
  - 46 connections to 17 IPs, 8 DNS lookups, 17 registry writes;
  - 2 file writes (Word's recent-files shortcut `asyncrat.doc.LNK`) and 113 deletions of its own temp and cache files;
  - **0 child processes:** no sign of a macro launching a shell in this window.

![B6: response pivot](evidence/b6-pivot.png)

### B7. Where did the document come from?
- **Cell:** 2.13 scoping R2 `[14]`, step 4 (`hunt_logon_session`)
- **Finding:** in Word's logon session (`0x24446e`, the built-in Administrator, High integrity), 7-Zip's window (`7zG.exe`, started by Explorer) extracted an archive into `C:\Temp\` at 11:29:44 and files into `C:\Temp\asyncrat\loader\` at 11:29:57; Word opened `asyncrat.doc` from that folder 14 s later. Two extractions in a row fit an archive inside an archive, a common way to hide a document from scanners. The archive's name is not logged (`-ai#7zMap…` is an in-memory list) and there are no email logs, so delivery by email is inferred, not shown.
- **Look-alike in the same session:** at 11:22, 7-Zip extracted `OfficeSetup.exe` into `C:\Temp\` the same way: that is the lab installing Office (it also explains why this was Word's first run).

![B7: logon session](evidence/b7-session.png)

### B8. Did it spread, and what can the logs not show?
- **Cell:** 2.13 scoping R2 `[14]`, steps 2, 3, 5, 6
- **Spread (step 3):** only Word, on one host, connected to the MediaFire IPs; no other program and no other host.
- **Files (step 2):** right after the MediaFire connection Word wrote and deleted 2 files in its web cache (`INetCache\Content.MSO`: `1ED02ABF.wmf` and `A9AA4225.wmf`, same SHA-256 `591890CB…B612C4D7`; then `E99D19E2.png`). They are the only file hashes linked to the download. Sysmon tried to keep a copy and failed (`Archived: false - insufficient disk space`).
- **Host (step 5):** after Word opened, the only programs active on the host are Word, Windows services and the tagged agents (Splunk, Aurora, AWS SSM, Sysmon). No AsyncRAT default ports (6606, 7707, 8808), nothing run from a user-writable folder, no autostart write, nothing touching LSASS except the agents.
- **Coverage (step 6):** image loads (Event 7) 4 in the whole window and none from Word, so a macro engine loading would not be seen; the downloaded-from-internet mark (Event 15) 0; file creates are logged only for some extensions (no `.doc`, `.zip`, `.wmf`); the domain controller logs no DNS. "Nothing found" therefore means "nothing in what was logged".
- **Why every IOC checks clean in threat intel:** MediaFire is a legitimate service (feeds list URLs, not the domain), the IPs are shared Cloudflare addresses, the cache files are images, and a lab sample that was never uploaded is unknown, not safe. The detection works because it matches behaviour, not reputation.

![B8: scoping summary and log coverage](evidence/b8-scoping.png)

### B9. What does the analyst receive?
- **Cells:** 3.2 alert table `[16]`, 3.3 threat intel `[17]`, 3.4 confidence `[18]`
- **Finding:**
  - **the alert:** `ALERT-000001`, with who, what, when and the numbered next steps;
  - **threat intel:** the URLhaus verdict for `www.mediafire.com`;
  - **confidence:** 75 (30 base + 25 proof + 10 timing + 10 file-sharing domain), plus any threat-intel points.

![B9a: alert row](evidence/b9a-alert.png)
![B9b: threat intel](evidence/b9b-threat-intel.png)
![B9c: confidence reasons and queue](evidence/b9c-confidence.png)

### Verdict
The hypothesis is **supported**. An Office document opened by the user made Word resolve a public file-sharing domain and connect to it within seconds, which is the behaviour the hypothesis predicts.

| Certainty | What |
|---|---|
| **Confirmed** (in the logs) | the user extracted archives with 7-Zip, opened `asyncrat.doc` from the extracted folder, Word looked up MediaFire 2.7 s later, connected 5 ms after that and fetched web-cache files |
| **Likely** (fits, not proven) | the document loads remote content from MediaFire; an archive inside an archive |
| **Not seen** (in what was logged) | a macro, a child process, a dropped program, persistence, C2 traffic, spread to other hosts |
| **Unknown** (not in the data) | the email, the archive's name, the full URL, the document's hash, anything after 11:34:46 |

Next, outside this data: collect `asyncrat.doc` (still in `C:\Temp\asyncrat\loader\`), hash it and check it for macros and external links; proxy logs for the full URL; email logs for the sender.

---

## Validation

| Check | Covers | Result |
|---|---|---|
| Unit tests (Python 3.10 and 3.13) | parser, quality gate, every rule on the sample and on edge-case logs (incl. `det_004` TP/TN), OCSF fields, ids, score bands and cap, idempotent sink, threat intel and domain age with faked answers, the R2 scoping hunts (sample + edge cases) and the playbook (skip, failure, time zone) | 111 pass |
| Planted bugs | broke the code one place at a time, after a clean baseline run | every planted bug that applied was caught, after adding the one missing test the first run revealed |
| Notebook assertions | detection result, data quality | stop the run on any change |

## Limits and next steps

| Limit | Next step |
|---|---|
| 15 minutes, 2 hosts: no false-positive rate | run over weeks of real telemetry; tune the allowlist and score weights |
| one recorded attack | replay variants in a lab (Atomic Red Team T1566.001, T1204.002) |
| blind spots: child process makes the call (now covered by `det_004`), direct-IP connection, DNS-over-HTTPS or proxy, payload on an allowlisted Microsoft service | separate rules; proxy logs |
| no email or proxy logs | delivery is inferred; the full URL is unknown |
| Sysmon coverage: file creates only for some extensions, almost no image loads, no Event 15, archive disk full, no DNS on the domain controller | log `.doc`/`.zip` creates and Office image loads, turn on Event 15, give the archive space, enable DNS logging on the DC |
| live URLhaus lookup not run in my build environment | tested with faked answers; verify with a real key |

## Use of AI

I used **Claude (Claude Code)** as a pair programmer and research assistant. I set the direction and made every design decision; it was instructed to research and verify first, ask before design choices, and state what it had not verified.

| | |
|---|---|
| **Example instructions** | "Before implementing anything, do research, verify, find the best option, then implement." · "Ask me before any design decision. Say clearly what you changed and what you did not verify." · "I must be able to explain every line in the interview." |
| **Helped with** | research on how vendors detect this; checking claims against primary sources (OCSF schema, Sysmon DNS codes, URLhaus API, Splunk/Elastic docs); PySpark/SQL; tests; planted-bug runs; notebook text |
| **Got wrong (caught)** | reported "25 of 25 bugs caught" while its test runner was broken; fixed with a mandatory clean baseline, and the re-run exposed a real test gap · `least(100, NULL)` = 100 in Spark rated unscored rules High; caught by a test · claimed Splunk CIM has no alert model; removed · a Spark window that moved all alerts into one partition (warning noise); replaced · a field miscount, a duplicate-column join crash, local time instead of UTC · R2 printed the alert time in the laptop's time zone (now computed in Spark, with a test) · a planted bug (process ID matched without its host) passed the first R2 tests; a test was added |
| **Verified myself** | event counts, the Word timeline, every number in this document against the notebook output |
