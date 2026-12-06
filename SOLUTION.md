# Solution: Office spearphishing → DNS lookup detection

## Summary

The hypothesis holds in this data. At 11:30:11 UTC on 2023-01-27, a user opened `C:\Temp\asyncrat\loader\asyncrat.doc` in Word on `win-host-ctus-attack-range-212`. About 2.7 seconds later, Word looked up `www.mediafire.com`, a public file-sharing service, and 5 ms after that it connected to one of the addresses the lookup returned, on port 443. Fourteen seconds before Word started, 7-Zip had extracted files into that same folder, which is consistent with an archive delivered as an attachment.

My detection raises exactly one alert on the sample, `ALERT-000001`: severity High, confidence 75 out of 100. Nothing else in the 28,017 events alerts.

The work runs end to end in `template_notebook.ipynb`, with outputs saved. I kept the logic out of notebook cells wherever I could:

| Where | What |
|---|---|
| `sysmon_pipeline.py` | loading, parsing and data-quality checks (Part 1) |
| `detections/`, `hunts/`, `lookups/` | the detection rules, the analytics queries and the shared lists, as plain files |
| `usecases.py` | loads, checks and runs those files (Part 2) |
| `alerting.py` | OCSF mapping, the alert table, threat intel, the confidence score (Part 3) |
| `tests/` | 84 unit tests, no network needed |

## How to run

```bash
pip install -r requirements.txt            # Java 17 or later is also needed for Spark
cp .env.example .env                        # optional: put a URLhaus key in .env (git ignores it)
set -a; source .env; set +a                 # without a key the notebook still runs; threat intel shows not_checked
jupyter notebook template_notebook.ipynb    # Kernel -> Restart & Run All
python -m unittest discover -s tests        # 84 tests
```

## How I approached it

I treated the quest as a hypothesis-driven threat hunt that ends in a production detection, and organised it around **PEAK** (Prepare, Execute, Act with Knowledge), Splunk SURGe's hunting framework. PEAK fits the quest's three parts closely:

| Phase | Quest part | The question I had to answer | What came out of it |
|---|---|---|---|
| Prepare | Part 1 | Can I trust this data, and does it contain what the hypothesis needs? | `sysmon_silver`: one clean, validated row per event |
| Execute | Part 2 | Is the hypothesis true here, and can I detect it reliably? | detection rule `det_001` and its result |
| Act | Part 3 | What does an analyst need to act on it? | an OCSF alert table with threat intel and a confidence score |

Inside the Execute phase I documented the detection itself with **Palantir's ADS** (Alerting and Detection Strategy) framework, because it forces the uncomfortable sections (blind spots, false positives, validation) to be written down rather than skipped.

Two principles ran through every phase:
- **Decide with evidence.** Before writing a rule I looked at the data. Before claiming anything about an API, a schema or a product, I checked the primary source.
- **Prove it works, then prove the proof works.** Every behaviour has a test. I then broke the code on purpose to check that the tests catch the breakage.

## Phase 1: Prepare (Part 1)

### First, turn the hypothesis into observable evidence
The hypothesis maps to MITRE ATT&CK **T1566.001** (Spearphishing Attachment) for delivery and **T1204.002** (User Execution: Malicious File) for the user opening it. On a Windows endpoint with Sysmon, the behaviour should leave three traces, linked by Sysmon's `ProcessGuid`:

1. an Office process starts (Event 1);
2. it resolves a domain (Event 22);
3. it connects to an address from that answer (Event 3).

Writing this chain down first told me exactly which fields I could not do without.

### Profile the data before parsing it
I profiled the raw file in plain Python before touching Spark:
- **Size:** 28,017 events from 2 hosts, a workstation (23,506 events) and a domain controller (4,511), over 15 minutes (11:19:47 to 11:34:46 UTC).
- **Event types:** 12. DNS (Event 22) is only 16 rows.
- **Shape:** each line is a Cribl JSON record. A few outer fields sit at the top, and the full Sysmon event is a JSON string inside `_raw`, holding 70 distinct fields.

Profiling paid off, because several fields are not what their names suggest:

| Trap | Why it matters | What I did |
|---|---|---|
| `UserID` is `S-1-5-18` (SYSTEM) on every event | it is the Sysmon service account, not the user | user comes from the process start (`User`) |
| the outer `host` field is one constant value | it is the Cribl worker, not the endpoint | host comes from `Computer` |
| DNS answers look like `::ffff:104.16.54.48;` | network events store plain `104.16.54.48`, so a naive join finds nothing | answers cleaned to a list of plain IPs |
| `<unknown process>` is XML-escaped; image paths change case | string comparisons silently fail | unescaped, and compared in lower case |
| Event 22 has no user, command line or hash | the analyst needs all three | joined to the process start on `ProcessGuid` |

I also learned the lab installed Office during the capture (11:22 to 11:28). That explains most of the registry, file and process-access noise, and it later explained the false positives of my experimental rules.

### Bronze and silver layers
I loaded the file into a **bronze** layer unchanged (PERMISSIVE mode, so a malformed line is kept and flagged rather than dropped) and did all cleaning in a **silver** layer. If I get the parsing wrong, I fix the code and re-run from bronze; nothing is lost. Both layers hold 28,017 rows.

### Choosing fields
I did not want a parser that only serves this one hypothesis, so I listed all 70 `_raw` fields and gave each a priority:
- **P0:** needed to prove the hypothesis.
- **P1:** needed to triage it.
- **P2:** what an analyst wants when hunting around it, such as LSASS access, registry autostart keys and named pipes.
- **P3:** Windows metadata and noise.

I parsed 38 fields, parked 17 that are useful but not needed now, and excluded 15. Adding a field is one line in a mapping. The extra context was useful straight away: the only processes touching LSASS were the Aurora agent and `svchost.exe`, so there is no sign of credential theft alongside the phishing activity.

### Quality gate
`validate_silver(strict=True)` checks the standard data-quality dimensions:
- **completeness:** required fields per event type;
- **validity:** JSON, timestamps, known event codes;
- **uniqueness:** no duplicate `computer + record id + event code`;
- **consistency:** no rows lost between layers;
- **timeliness:** every time in UTC.

On the sample it reports 0 problems. In strict mode any problem stops the notebook, because a detection built on silently broken data fails silently too.

## Phase 2: Execute (Part 2)

### Look before writing the rule
Two baseline queries came first:
- **DNS by process:** which programs looked up which domains. Word made 8 lookups: 7 to Microsoft services and one to `www.mediafire.com`. The only other non-Microsoft lookup in the data, `oneclient.sfx.ms`, came from `svchost.exe`, and Microsoft documents it as a OneDrive update address.
- **Timing:** how long after the Office process started each lookup happened. MediaFire came 2.7 s after Word started, among its first three lookups, while the document was still loading. Word's other seven lookups, all to Microsoft, were spread from 2.1 s to 54 s.

So in this data the rule should return exactly one result, and I could write that expectation down before writing the rule.

### The rule: detect the behaviour, not the domain
`det_001` alerts when an Office application resolves a domain that is not a Microsoft domain. MediaFire is never named in it. Domains cost an attacker almost nothing to change (the bottom of the Pyramid of Pain), so a rule keyed on the behaviour also catches domains nobody has seen before. The details that make it hold up:

| Choice | Reason |
|---|---|
| Office apps matched by file name **or** by `OriginalFileName` | a renamed `WINWORD.EXE` still carries its original name in the PE header |
| allowlist match = the domain itself or a true sub-domain (`endswith('.' + domain)`) | `notoffice.com` must not pass as `office.com` |
| `coalesce(..., false)` on the flags | a missing domain would otherwise be NULL, and a WHERE clause drops NULL rows silently |
| context joined on `computer + process_guid`, as a LEFT join | PIDs are reused; GUIDs are unique per host. A lookup whose process start predates logging still alerts, with blank context |
| no filter on `QueryStatus` | a failed lookup to an attacker domain is still worth seeing |
| user-content services (SharePoint, OneDrive) deliberately **not** allowlisted | attackers host payloads on trusted services |

### A proof step, and severity that follows it
A DNS lookup on its own is noisy; Splunk ships the basic version of this rule as a hunting query for that reason. My rule therefore looks for proof: the **same process** opening an **outbound** connection to an **IP that this lookup returned**, within 60 seconds. If that happened, `confirmed = true` and severity rises from Medium to High. Here it happened 5 ms after the lookup, and three connections followed.

The 60-second window and both severities live in the rule file, not in code.

### Rules as files: a small use-case library
Instead of leaving the query in a notebook cell, I made each rule a TOML file. One file holds:
- the SQL;
- the status, severity and ATT&CK ids;
- `expected_on_sample`, the number of alerts the rule must give on the sample;
- a short ADS write-up.

Logic that several rules share (process context, outbound connections, DNS with its allowlist flags) is written once, as views, in the same spirit as Splunk macros. Only `production` rules run by default.

I added two more rules to prove the structure generalises: autostart registry keys, and network connections from user-writable folders. On the sample they fire only on the Teams, OneDrive and Office installers, which is exactly why they are marked `experimental` and stay out of the default run.

Rules as files means they are reviewed in git like code, tested once, and the same file runs in the notebook, in the tests and in a scheduled job.

### Validation
The rule has to find the attack, find nothing else, and behave correctly in cases this 15-minute sample does not contain. The real sample must give exactly one alert, which the tests and a notebook assertion both check. Small example logs cover the edge cases:
- **Must alert:** a renamed Word, a missing process start, a connection at the exact end of the window, an IPv6 answer.
- **Must not alert, or must not count as proof:** look-alike domains, a non-Office process, a connection 1 ms too late or before the lookup, a connection to a different IP, an inbound connection, and the same GUID on another host.

### Response
Each alert carries its next steps:
- scope the user, host, document and time;
- block the domain if confirmed;
- pivot on the process to see everything else it did;
- check which other hosts looked up the domain;
- collect the document and the archive 7-Zip extracted.

The pivot on this process shows 46 connections to 17 IPs and no child processes. That points the investigation at the download, not at a macro launching a shell.

## Phase 3: Act (Part 3)

### Normalization: OCSF
I normalised every DNS lookup into an **OCSF 1.10.0 DNS Activity** event (class 4003). I compared three options:
- **ECS** fits an Elastic stack.
- **Splunk CIM** fits Splunk.
- **OCSF** is vendor-neutral (Linux Foundation; used by AWS Security Lake and Splunk) and has a class for the events and a class for the alerts, so one framework covers all of Part 3.

I checked every class id, field name and enum against OCSF's own schema files rather than from memory. Two details came from reading sources:
- **DNS errors:** Sysmon writes a failed query as the DNS error code + 9000 (9003 = NXDOMAIN), so I map it back to OCSF's `rcode_id` and keep the original value.
- **Time:** OCSF time is milliseconds since 1970, not seconds.

### The alert table
Each alert becomes an **OCSF Detection Finding** (class 2004) in the view `alert`. I also expose the same rows as a flat view, `alert_flat`, for the triage queue and dashboards: one row per alert, with the columns an analyst actually reads:
- **when, where, who:** event time, host, user, process and command line (which includes the document path);
- **why it fired:** the domain, ATT&CK techniques, severity and confidence with reasons;
- **what threat intel says;**
- **what to do next:** the rule's numbered response steps.

`alert_flat` is defined on top of `alert`, so the two can never disagree.

Alerts get a short, human-friendly id (`ALERT-000001`, numbered in event order). OCSF also keeps a second id in `finding_info.uid_alt`: a hash of rule, host and event record id, identical on every run. A scheduled job uses it to skip alerts it has already raised, so re-running the pipeline never duplicates an alert. In a real table, numbering would continue from the table's last number.

The dashboard I have in mind:
- open alerts by severity and status;
- alerts by rule (a noisy rule stands out);
- alerts by host and user;
- a timeline;
- the queue itself, sorted by severity and then confidence.

### Threat intelligence: URLhaus
I enrich the alert's domain with **URLhaus** from abuse.ch. It answers the question this alert raises: has this host served malware before, how much, how recently, and is it on a blocklist? I preferred it to VirusTotal's free tier (limited to a few requests a minute and non-commercial use) for this purpose.

The integration is deliberately defensive:
- **What is sent:** only evidence the rule file marks as a domain. Host names and user names never leave the environment.
- **Requests:** one lookup per distinct domain, with a timeout.
- **The key:** read from the environment (`.env` locally, ignored by git), never written in code or the notebook.
- **Failures:** no key, a network failure or an unexpected answer still produce the alert, marked `not_checked` or `error`, with the reason.

I treat threat intel as context. A clean answer is not evidence of safety: MediaFire is legitimate, and that is precisely why attackers use it.

### Confidence score
Severity says how bad an alert would be; it does not say how sure we are. I added a confidence score from 0 to 100, built the way Splunk's risk-based alerting builds risk: a base score plus additions, where every point carries its reason, so an analyst can see exactly why an alert scored what it did.

| Evidence | Points |
|---|---|
| the rule matched | base 30 (Low on its own, on purpose) |
| proof: the same process connected to a returned IP | +25 |
| timing: the lookup came within 10 s of the Office app starting | +10 |
| the domain is a public file-sharing service | +10 |
| URLhaus lists malware on the host | +25 × source reliability × shared-service factor |
| the host is on a blocklist (via URLhaus) | +10 × the same factors |
| no listing, no key, or an error | 0, never negative |

Two adjustments express how far to trust the outside source:
- **Source reliability:** each threat-intel source carries an Admiralty-code grade. URLhaus is B, "usually reliable", which I weight at 0.8.
- **Shared services:** a listing on a big shared service counts half, because it shows that someone once abused the service, not that this download is malicious.

Bands map to OCSF: under 40 Low, 40 to 69 Medium, 70 and above High. Without a threat-intel key the sample alert scores 75 (High). The rule's own checks live in its TOML file as SQL conditions, so tuning the score is a reviewed change to a file, not a code change.

## How I know it works

- **84 unit tests**, run on Python 3.10 (the devcontainer) and 3.13, with no network. They cover:
  - the parser and the quality gate;
  - every rule on the real sample, plus the edge-case logs;
  - the OCSF field values, the alert ids, the score bands and cap;
  - threat-intel handling with faked answers, including that the API key never appears in an error.
- **Planted bugs.** I broke the code one place at a time, 83 times, always after a clean baseline run. Every bug that applied made a test fail, but only after I added one test the first run showed was missing: a process start on a different host must not give a lookup its context.
- **Notebook assertions** stop the run if the detection result or the data-quality checks change.

## Limits and what I would do next

- **No baseline.** Fifteen minutes from two hosts cannot tell me the false-positive rate. Before production I would run the rule over several weeks of real telemetry, measure how often it fires and on what, and tune the allowlist and the score weights from that.
- **One attack.** The data contains one recorded attack. I would replay variants in a lab (Atomic Red Team for T1566.001 and T1204.002) to confirm the rule catches more than this example.
- **Blind spots,** each needing its own detection or data source:
  - a macro that hands the download to a child process (Word → PowerShell);
  - a connection straight to an IP with no lookup;
  - name resolution through DNS-over-HTTPS or a proxy;
  - a payload hosted on an allowlisted Microsoft service.
- **Missing log sources.** There are no email or proxy logs, so delivery by email is inferred rather than shown, and I cannot see the full URL that was downloaded.
- **Judgment calls.** The score weights and the file-sharing list are expert judgment, to be tuned on real alerts. I could not run a live URLhaus lookup from my build environment, so that path is tested with faked answers only.

## Use of AI

I used Claude (through Claude Code) throughout, as a pair programmer and research assistant. I set the direction and made the design decisions, and I asked it to research and verify before implementing, and to stop and ask me before any design choice. Examples of my instructions:
- "Before implementing anything, do research, verify, find the best option, then implement."
- "Ask me before changing which fields are parsed or any design decision. Say clearly what you changed and what you did not verify."
- "I must be able to explain every line in the interview."

**Where it helped:**
- researching how Splunk, Elastic and others detect this behaviour;
- checking claims against primary sources (the OCSF schema files, Sysmon's DNS status codes, the URLhaus API, Splunk and Elastic documentation);
- writing the PySpark and SQL, the tests and the planted-bug runs;
- drafting the notebook text.

**What it got wrong, and how each was caught:**
- **Planted-bug results.** It once reported "25 of 25 planted bugs caught" while its test runner was broken: every test failed on an import error, so every "bug" looked caught. Since then each run starts with a baseline that must pass, and the re-run exposed a real gap in the tests, which I closed.
- **A Spark NULL bug.** `least(100, NULL)` returns 100 in Spark, so rules without a score were briefly rated High. A test caught it.
- **A wrong claim.** It stated that Splunk CIM has no alert data model. It does, and I removed the claim.
- **Smaller slips:** a miscounted field total, a join that crashed on duplicate column names, and timestamps shown in my local time zone instead of UTC.

**What I verified myself:** the event counts, the Word timeline and every number quoted in this document, against the notebook output.
