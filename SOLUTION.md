# Solution: Office spearphishing → DNS lookup detection

**Result:** one alert, `ALERT-000001`: `WINWORD.EXE` opened `C:\Temp\asyncrat\loader\asyncrat.doc`, looked up `www.mediafire.com` 2.7 s later, and connected to the IP it returned 5 ms after the lookup. Severity High, confidence 75/100 (High). Nothing else in the sample alerts.

Everything runs in `template_notebook.ipynb` (outputs saved). The rule, the analytics and the lists are files (`detections/`, `hunts/`, `lookups/`); the code is in `sysmon_pipeline.py` (Part 1), `usecases.py` (Part 2) and `alerting.py` (Part 3).

## How to run
```bash
pip install -r requirements.txt            # plus Java 17 or later
cp .env.example .env                        # optional: add your URLhaus key (.env is never committed)
set -a; source .env; set +a                 # without a key the alert says ti_verdict = not_checked
jupyter notebook template_notebook.ipynb    # Kernel -> Restart & Run All
python -m unittest discover -s tests        # 84 tests
```

## Approach: PEAK (Prepare → Execute → Act)
PEAK is Splunk SURGe's threat-hunting framework. It fits a hypothesis-driven hunt that ends in a detection.

| Phase | Quest part | Question | Output |
|---|---|---|---|
| Prepare | Part 1 | Can I trust the data? | `sysmon_silver`: one clean, checked row per event |
| Execute | Part 2 | Is the hypothesis true in this data? | detection rule `det_001` and its result |
| Act | Part 3 | What does an analyst get? | `alert` (OCSF) and `alert_flat`, with threat intel and a confidence score |

## 1. Prepare: know the data (Part 1)
| Step | Decision | Because | Checked by |
|---|---|---|---|
| Hypothesis → evidence | Office process → DNS lookup (Sysmon Event 22) → outbound connection (Event 3). ATT&CK T1566.001, T1204.002 | name the evidence before looking at the data | all three event types are in the sample |
| Profile first | 28,017 Sysmon events, 2 hosts, 15 minutes, 12 event types, 16 DNS lookups | parsing blind gives wrong fields. Traps found: `UserID` is SYSTEM on every row, `host` is the Cribl node, DNS answers carry `::ffff:` | counts by event type, host and field |
| Bronze → silver | raw file loaded as is (bad lines kept and flagged); all cleaning in a second layer | a parsing bug is fixed by re-running; nothing is lost | 28,017 rows in both |
| Choose fields | 38 of 70 raw fields: the hypothesis, triage (user, command line, parent, hashes) and security context (LSASS access, registry, pipes); Windows metadata left out | the analyst needs more than the hypothesis, without the noise | 38 + 17 parked + 15 excluded = 70 |
| Clean values | UTC times, lower-case names, IPs from DNS answers, hashes split, XML unescaped | joins and comparisons must match exactly | times match the log to the millisecond |
| Quality gate | `validate_silver(strict=True)`: completeness, validity, uniqueness, consistency, timeliness | a rule on broken data misses silently | 0 problems in 28,017 rows |

## 2. Execute: prove the hypothesis (Part 2)
The rule is written up in the notebook with **Palantir ADS** (Alerting and Detection Strategy): goal, ATT&CK, strategy, blind spots, false positives, validation, priority, response.

| Step | Decision | Because | Checked by |
|---|---|---|---|
| Look before writing | two analytics: DNS lookups by program, and seconds after the Office app started | see what normal looks like first | Word made 8 lookups: 7 Microsoft, 1 MediaFire |
| Detect behavior, not a domain | Office app (file name, or the name compiled into a renamed copy) + domain not on the Microsoft allowlist (the domain or a true sub-domain) | domains are cheap to change (Pyramid of Pain); this also catches new domains, renamed Word and look-alikes (`notoffice.com`) | tests with renamed Word and look-alike domains |
| Add context | join the process start on `computer` + `process_guid` (LEFT join) | Event 22 has no user, document or hash; PIDs are reused; a missing start must still alert | test with no process start |
| Prove it | the same process connected to an IP this lookup returned, within 60 s → `confirmed`, severity Medium → High | a lookup alone is noisy | 3 connections, the first 5 ms after |
| Rules as files | each rule = one TOML file: SQL, ADS, status, severity, ATT&CK. Shared logic written once as views; only `production` rules run by default | reviewed in git like code; the same file runs in the notebook, the tests and a scheduled job | the two experimental rules fire only on installers, so they stay experimental |
| Validate | the real sample (exactly 1 alert) + small example logs that must or must not alert | the sample has one attack; edge cases need their own logs | unit tests, notebook asserts |

## 3. Act: make it usable (Part 3)
| Step | Decision | Because | Checked by |
|---|---|---|---|
| Normalize | every DNS lookup as an **OCSF** 1.10.0 DNS Activity event (class 4003) | open, vendor-neutral (Linux Foundation; AWS Security Lake, Splunk); one framework for events and alerts | class ids and fields checked against the OCSF schema files |
| Alert table | each alert as an OCSF Detection Finding (class 2004) in `alert`, plus a flat view `alert_flat` for the queue and dashboard | OCSF to store and share; flat columns for the analyst. `ALERT-000001` for people, a same-event key (`uid_alt`) so re-runs don't alert twice; next steps come from the rule's ADS | tests on every field |
| Threat intel | **URLhaus** (abuse.ch) host lookup, only for domain evidence | free; answers "has malware been hosted here?". Key only from the environment; no key or an error keeps the alert | tests with faked answers (no network) |
| Confidence | score 0–100 = base + points, each with a reason: base 30, proof +25, timing +10, file-sharing domain +10, URLhaus listing × source reliability (Admiralty B = 0.8) × 0.5 on shared services | severity says how bad, confidence says how sure; the reasons make the score explainable | 75 = High here; bands and cap tested |

## Validation
- 84 unit tests on Python 3.10 and 3.13. No network needed.
- Planted bugs: I broke the code one place at a time (83 bugs, after a clean baseline run). Every bug that applied made a test fail, after one missing test was added.

## Limits and next steps
- 15 minutes from 2 hosts: no baseline, so the false-alert rate can't be measured. Next: run the rule over weeks of real data.
- One recorded attack. Next: replay others in a lab (for example Atomic Red Team).
- Blind spots: a child process makes the call (macro → PowerShell), a connection straight to an IP, DNS-over-HTTPS or a proxy, a payload on an allowed service (SharePoint, OneDrive). Each needs its own rule or proxy logs.
- No email logs: delivery by email is assumed, not shown.
- Confidence points are expert judgment; tune them on real alerts. The live URLhaus lookup was not run in my build environment.

## AI use
> **DRAFT: rewrite in your own words and add your real prompts.**

- **Tool:** Claude (Claude Code), as a pair: research, code, tests, notebook text. I made the design decisions; it asked before each one.
- **Example prompts:** *(add yours, e.g. "research best approach for Part 3 and ask me before design decisions")*
- **How it helped:** checked claims against primary sources (OCSF schema files, the Sysmon `QueryStatus` codes, Splunk and Elastic docs); wrote PySpark/SQL and the tests; planted bugs to test the tests.
- **What it got wrong (caught and fixed):**
  - reported "25 of 25 bugs caught" while its test runner was broken (every test failed on import). Fixed with a clean baseline run that must pass first.
  - `least(100, NULL)` returns 100 in Spark, so rules without a score got High. Caught by a test.
  - claimed Splunk CIM has no alert model (it has one). Removed.
  - smaller slips: a field miscount (39 vs 38), a join that crashed on duplicate column names, times shown in local time instead of UTC.
- **What I verified myself:** row and event counts, the Word timeline, every number in this file against the notebook output.
