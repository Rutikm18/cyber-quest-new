# Solution: Office spearphishing → DNS lookup detection

## Result

The hypothesis holds. One alert, `ALERT-000001`: **severity High, confidence 75/100**. Nothing else in the 28,017 events alerts.

| Time (UTC, 2023-01-27) | Event on `win-host-ctus-attack-range-212` |
|---|---|
| 11:29:57 | 7-Zip extracts files into `C:\Temp\asyncrat\loader\` |
| 11:30:11 | user opens `asyncrat.doc` in Word (parent `explorer.exe`) |
| 11:30:14.523 | Word looks up `www.mediafire.com`, 2.7 s after it started |
| 11:30:14.528 | Word connects to `104.16.54.48:443`, an IP the lookup returned (3 connections in total) |

## How to run

```bash
pip install -r requirements.txt            # Java 17+ also needed
cp .env.example .env                        # optional: URLhaus key (git ignores .env)
set -a; source .env; set +a                 # without a key, threat intel shows not_checked
jupyter notebook template_notebook.ipynb    # Kernel -> Restart & Run All
python -m unittest discover -s tests        # 96 tests
```

| Path | Contents |
|---|---|
| `sysmon_pipeline.py` | Part 1: load, parse, data-quality checks |
| `detections/`, `hunts/`, `lookups/` | Part 2: rules, analytics queries and lists, as files |
| `usecases.py` | Part 2: loads, checks and runs those files |
| `alerting.py` | Part 3: OCSF, alert table, threat intel, confidence score |
| `tests/` | 96 unit tests (no network) |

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
- **Source:** data profiling in Part 1. No notebook cell shows this.
- **Finding:** at 11:29:57, 14 s before Word opened the document, 7-Zip (`7zG.exe`) extracted files into `C:\Temp\asyncrat\loader\`. That is consistent with an archive delivered as an attachment. The archive's name is not logged, and there are no email logs, so delivery by email is inferred, not shown.

### B8. What does the analyst receive?
- **Cells:** 3.2 alert table `[15]`, 3.3 threat intel `[16]`, 3.4 confidence `[17]`
- **Finding:**
  - **the alert:** `ALERT-000001`, with who, what, when and the numbered next steps;
  - **threat intel:** the URLhaus verdict for `www.mediafire.com`;
  - **confidence:** 75 (30 base + 25 proof + 10 timing + 10 file-sharing domain), plus any threat-intel points.

![B8a: alert row](evidence/b8a-alert.png)
![B8b: threat intel](evidence/b8b-threat-intel.png)
![B8c: confidence reasons and queue](evidence/b8c-confidence.png)

### Verdict
The hypothesis is **supported**. An Office document opened by the user made Word resolve a public file-sharing domain and connect to it within seconds, which is the behaviour the hypothesis predicts. The phishing email itself is not in the data.

---

## Validation

| Check | Covers | Result |
|---|---|---|
| Unit tests (Python 3.10 and 3.13) | parser, quality gate, every rule on the sample and on edge-case logs (incl. `det_004` TP/TN), OCSF fields, ids, score bands and cap, idempotent sink, threat intel and domain age with faked answers | 96 pass |
| Planted bugs | broke the code one place at a time, after a clean baseline run | every planted bug that applied was caught, after adding the one missing test the first run revealed |
| Notebook assertions | detection result, data quality | stop the run on any change |

## Limits and next steps

| Limit | Next step |
|---|---|
| 15 minutes, 2 hosts: no false-positive rate | run over weeks of real telemetry; tune the allowlist and score weights |
| one recorded attack | replay variants in a lab (Atomic Red Team T1566.001, T1204.002) |
| blind spots: child process makes the call (now covered by `det_004`), direct-IP connection, DNS-over-HTTPS or proxy, payload on an allowlisted Microsoft service | separate rules; proxy logs |
| no email or proxy logs | delivery is inferred; the full URL is unknown |
| live URLhaus lookup not run in my build environment | tested with faked answers; verify with a real key |

## Use of AI

I used **Claude (Claude Code)** as a pair programmer and research assistant. I set the direction and made every design decision; it was instructed to research and verify first, ask before design choices, and state what it had not verified.

| | |
|---|---|
| **Example instructions** | "Before implementing anything, do research, verify, find the best option, then implement." · "Ask me before any design decision. Say clearly what you changed and what you did not verify." · "I must be able to explain every line in the interview." |
| **Helped with** | research on how vendors detect this; checking claims against primary sources (OCSF schema, Sysmon DNS codes, URLhaus API, Splunk/Elastic docs); PySpark/SQL; tests; planted-bug runs; notebook text |
| **Got wrong (caught)** | reported "25 of 25 bugs caught" while its test runner was broken; fixed with a mandatory clean baseline, and the re-run exposed a real test gap · `least(100, NULL)` = 100 in Spark rated unscored rules High; caught by a test · claimed Splunk CIM has no alert model; removed · a Spark window that moved all alerts into one partition (warning noise); replaced · a field miscount, a duplicate-column join crash, local time instead of UTC |
| **Verified myself** | event counts, the Word timeline, every number in this document against the notebook output |
