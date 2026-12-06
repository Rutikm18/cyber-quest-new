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
python -m unittest discover -s tests        # 84 tests
```

| Path | Contents |
|---|---|
| `sysmon_pipeline.py` | Part 1: load, parse, data-quality checks |
| `detections/`, `hunts/`, `lookups/` | Part 2: rules, analytics queries and lists, as files |
| `usecases.py` | Part 2: loads, checks and runs those files |
| `alerting.py` | Part 3: OCSF, alert table, threat intel, confidence score |
| `tests/` | 84 unit tests (no network) |

## Approach

I ran the quest as a hypothesis-driven hunt that ends in a production detection, using the **PEAK** framework (Splunk SURGe). The detection itself is written up with **Palantir ADS** (Alerting and Detection Strategy) in notebook Part 2.

| Phase | Part | Question | Output |
|---|---|---|---|
| **1. Prepare** | 1 | Can I trust the data, and does it hold what the hypothesis needs? | `sysmon_silver`: clean, validated events |
| **2. Execute** | 2 | Is the hypothesis true, and can I detect it reliably? | rule `det_001` and its alert |
| **3. Act** | 3 | What does an analyst need to act on it? | OCSF alert table + threat intel + confidence score |

Throughout: look at the data before deciding, check claims against primary sources, and test every behaviour (then break the code on purpose to test the tests).

---

## Phase 1: Prepare (Part 1)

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

---

## Phase 2: Execute (Part 2)

**Goal:** an actionable rule that finds this attack, nothing else, and attacks like it.

| Step | What I did | Why | Result |
|---|---|---|---|
| Baseline first | analytics: DNS lookups by program; seconds after the Office app started | see normal before writing a rule | Word: 8 lookups, 7 Microsoft + `www.mediafire.com` at 2.7 s (the Microsoft ones spread from 2.1 s to 54 s) |
| Behaviour, not domain | alert when an Office app resolves a domain **not on the Microsoft allowlist**; MediaFire is never named | domains are cheap to change (Pyramid of Pain); this catches new ones | 1 match |
| Add context | join the process start on `computer + process_guid` | analyst needs user, document, parent, hash | user `Administrator`, document `asyncrat.doc` |
| Proof step | same process → outbound connection to an IP **this** lookup returned, within 60 s → `confirmed`, severity Medium → High | a lookup alone is noisy (Splunk ships the basic rule as Hunting) | confirmed, 5 ms later |
| Rules as files | each rule is one TOML file: SQL, status, severity, ATT&CK, ADS, `expected_on_sample`; shared logic written once as views | reviewed in git like code; the same file runs in the notebook, the tests and a job | 2 extra rules kept `experimental`: on the sample they fire only on installers |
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

**Response** (in every alert): scope user/host/document/time → if confirmed, block the domain → pivot on the process (here: 46 connections to 17 IPs, **no child processes**) → check other hosts for the domain → collect the document and the extracted archive.

---

## Phase 3: Act (Part 3)

**Goal:** turn the detection into an alert an analyst can triage, share and trust.

| Step | What I did | Why | Result |
|---|---|---|---|
| Normalize | every DNS lookup as an **OCSF 1.10.0 DNS Activity** event (class 4003) | vendor-neutral (AWS Security Lake, Splunk), with classes for events **and** alerts; ECS and CIM are tied to one vendor | 16 events; ids checked against the OCSF schema files |
| Alert table | each alert as an **OCSF Detection Finding** (class 2004) in `alert`, plus a flat view `alert_flat` | OCSF to store and share; flat columns for the queue and dashboard | 1 row with who, what, when, why, threat intel, next steps |
| Alert id | `ALERT-000001` for people; a same-event hash in `finding_info.uid_alt` | readable id; re-runs never raise the same alert twice | stable across runs |
| Threat intel | **URLhaus** (abuse.ch) host lookup, only for domain evidence | answers "has this host served malware?"; free (VirusTotal's free tier is rate-limited) | `not_checked` without a key; the alert is always kept |
| Confidence | score 0–100 = base + points, each with a reason | severity = how bad; confidence = how sure, and why | **75 (High)** |

**Confidence score:**

| Evidence | Points |
|---|---|
| rule matched | base 30 (Low on its own) |
| proof connection | +25 |
| lookup within 10 s of the Office app starting | +10 |
| file-sharing domain (`lookups/file_sharing_domains.txt`) | +10 |
| URLhaus lists the host / host on a blocklist | +25 / +10, × source reliability (Admiralty **B** = 0.8) × 0.5 on shared services |
| not listed, no key, error | 0, never negative: a clean answer is not proof of safety |

Bands: under 40 Low, 40–69 Medium, 70+ High. The rule's points are SQL conditions in its TOML file, so tuning is a reviewed file change.

**Safe by design:**
- **What leaves:** only domain evidence is sent outside; host and user names stay inside.
- **The key:** read from the environment only, never written in code or the notebook.
- **Failures:** a failed lookup keeps the alert and records the reason.
- **Severity:** threat intel never changes it.

---

## Validation

| Check | Covers | Result |
|---|---|---|
| Unit tests (Python 3.10 and 3.13) | parser, quality gate, every rule on the sample and on edge-case logs, OCSF fields, ids, score bands and cap, threat intel with faked answers | 84 pass |
| Planted bugs | broke the code one place at a time, after a clean baseline run | 83 planted; every one that applied was caught after adding the one missing test it revealed |
| Notebook assertions | detection result, data quality | stop the run on any change |

## Limits and next steps

| Limit | Next step |
|---|---|
| 15 minutes, 2 hosts: no false-positive rate | run over weeks of real telemetry; tune the allowlist and score weights |
| one recorded attack | replay variants in a lab (Atomic Red Team T1566.001, T1204.002) |
| blind spots: child process makes the call, direct-IP connection, DNS-over-HTTPS or proxy, payload on an allowlisted Microsoft service | separate rules; proxy logs |
| no email or proxy logs | delivery is inferred; the full URL is unknown |
| live URLhaus lookup not run in my build environment | tested with faked answers; verify with a real key |

## Use of AI

I used **Claude (Claude Code)** as a pair programmer and research assistant. I set the direction and made every design decision; it was instructed to research and verify first, ask before design choices, and state what it had not verified.

| | |
|---|---|
| **Example instructions** | "Before implementing anything, do research, verify, find the best option, then implement." · "Ask me before any design decision. Say clearly what you changed and what you did not verify." · "I must be able to explain every line in the interview." |
| **Helped with** | research on how vendors detect this; checking claims against primary sources (OCSF schema, Sysmon DNS codes, URLhaus API, Splunk/Elastic docs); PySpark/SQL; tests; planted-bug runs; notebook text |
| **Got wrong (caught)** | reported "25 of 25 bugs caught" while its test runner was broken; fixed with a mandatory clean baseline, and the re-run exposed a real test gap · `least(100, NULL)` = 100 in Spark rated unscored rules High; caught by a test · claimed Splunk CIM has no alert model; removed · a field miscount, a duplicate-column join crash, local time instead of UTC |
| **Verified myself** | event counts, the Word timeline, every number in this document against the notebook output |
