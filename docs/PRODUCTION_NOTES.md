# From sample to production: known limits and how I'd close them

This repo is validated on **one** 40 MB, 15-minute, 2-host Sysmon sample. The detections and the Part 3
pipeline are correct on that data and unit-tested (`python -m unittest discover -s tests`, run in CI). But a
production deployment hits failure modes the sample can't show. This is the honest list — each with the
**failure**, the **impact**, and the **fix** (some already implemented). It's the "what it would take"
companion to the notebook, so the gaps aren't hidden in prose.

---

## 1. Temporal correlation breaks at batch boundaries (det_001 `confirmed`)

**What.** `det_001` confirms an alert by correlating a DNS lookup (Event 22) to a later outbound
connection (Event 3) within `window_seconds`, as a join *inside one silver DataFrame*.

**Failure.** In a batched or streaming pipeline, a lookup at `23:59:30` and its connection at `00:00:10`
land in **different input files** → they never join → the alert silently downgrades from High
(`confirmed = true`) to Medium. The attack isn't missed, but its severity is wrong exactly at shift/batch
boundaries — the worst time to under-prioritise.

**Fix.** The window, not the file boundary, must define correlation:
- **Overlap windows** — each batch also reads the trailing `window_seconds` of the previous batch for the
  `net_out` side of the join; or
- **Stateful stream join** — Spark Structured Streaming stream-stream join with a watermark equal to
  `window_seconds`. The 60 s window is already the natural watermark.

---

## 2. Global alert numbering — resolved (driver-side, not a Spark window)

**What (before).** `ALERT-000001…` was assigned with `row_number()` over `Window.orderBy(...)` with **no
`partitionBy`**, so Spark gathered *all* alerts onto one executor to produce a global sequence (it logged
"No Partition Defined for Window operation"). Fine for dozens, a shuffle-to-one bottleneck at fleet scale.

**Fix (implemented, `_alert_numbers`).** Alerts are few by design, so their keys are sorted and numbered
once on the driver and broadcast-joined back — like a database sequence assigning ids on insert. Same ids
(`ALERT-000001`), same `uid_alt`, no window warning.

**Still unbounded.** Collecting all keys to the driver assumes alert volume fits in driver memory — true for
a SOC's alert counts, not for arbitrary scale. For very high volumes, number in the sink instead (#3) or use
a per-batch date prefix (`ALERT-20230127-000001`). `uid_alt` (a content hash) is partition-free and is the
real idempotency key.

---

## 3. Idempotent alert sink — implemented (`append_new_alerts`)

**What (before).** `package_alerts` always numbers from 1 and re-emits every alert. On a schedule, that
re-raises the same events every run.

**Fix (implemented).** `alerting.append_new_alerts(spark, alerts, store_dir)` packages and appends to a
parquet store **only** the alerts whose `uid_alt` (SHA-256 of rule + host + event_record_id) is not already
stored, numbering the survivors after the store's current highest `ALERT-id`. Re-running the same input
appends nothing; a genuinely new alert continues the numbering. Tested in
`tests/test_alerting.py::test_append_new_alerts_is_idempotent_and_continues_numbering`.

---

## 4. `det_001`'s allowlist is a 4-entry starter → FP flood in production

**What.** `lookups/allowed_domains.txt` lists `office.com`, `office.net`, `microsoft.com`,
`microsoftonline.com`.

**Failure.** Real Office endpoints resolve **dozens** more Microsoft-owned domains: `azureedge.net`,
`msftauth.net`, `msauth.net`, `*.windows.net`, `office365.com`, `live.com`, `aria.microsoft.com`, plus
telemetry/CDN hosts. Without them, `det_001` fires on benign traffic — on real data it is **Hunting-tier,
not alert-tier, until baselined**.

**Fix.** Build the allowlist from a baseline (`hunt_dns_by_process` over weeks); add only Microsoft-owned
domains confirmed against Microsoft's published URL/IP lists; keep user-content services (SharePoint,
OneDrive, Dropbox, MediaFire) **out** on purpose (attackers host payloads there). `det_004`
(Office → script interpreter) does **not** depend on this list and is production-ready now.

---

## 5. Threat intel — now two sources, still enrich-and-note only

**What.** The confidence score now draws on **two** independent sources: URLhaus (malware-URL history) and
RDAP (domain registration age — `add_domain_age`). A newly-registered domain is a strong phishing signal
even when no malware has been reported yet.

**Still limited.**
- **Domain-only.** IP evidence (e.g. the Cloudflare-shared `104.16.54.48`) is not enriched — shared IPs say
  little. An IP-reputation or ASN source would be the next add.
- **Additive, never negative, never severity.** A clean or old domain is **not** proof of safety; it adds 0
  points. Threat intel changes confidence, never severity.
- **Live lookups.** URLhaus/RDAP are queried at run time. In production they must be **cached with a TTL**
  (the answer is "today", not the event's date — the lookup time is kept on each enrichment).

---

## Scope reminder

No email, proxy, or Windows Security logs; one source type; 2 hosts; 15 minutes (no baseline to measure a
false-alert rate). Confidence points are **expert judgment, not measured** — tune them on weeks of real
alerts (how many alerts at each score were truly positive).
