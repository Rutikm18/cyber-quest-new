"""One call to scope an alert: the response playbook (Part 2, R2).

    investigate(spark, alert)            alert = one row of run_detections(spark); or the whole
                                         DataFrame: then every alert, in event order

It runs the scoping hunts in the order an analyst works, each fed from the alert row, so nothing is
typed by hand. The SQL stays in the hunt files (hunts/*.toml); this module only chains them:

    1 process   hunt_process_activity  what did the alerted process do?
    2 files     hunt_process_files     which files did it create / delete (deletes carry the hash)?
    3 spread    hunt_ioc_ip_pivot      who else, on any host, connected to the domain's IPs?
    4 session   hunt_logon_session     what else did the same logon session run (how it got there)?
    5 host      hunt_time_window       what else happened on the host around the alert?
    6 coverage  hunt_log_coverage      which event types were logged (what "nothing" can mean)?

Rules: a step that cannot run (no domain, no logon id) is SKIPPED with the reason; a step that fails
is reported and the next steps still run. It only reads: block / isolate stays a human decision.
"""
import usecases as uc

BEFORE_MINUTES = 10     # look back: how did it get there (root cause)
AFTER_MINUTES = 30      # look ahead: what happened next (impact)
SHOW_ROWS = 50          # rows printed per step (the full result is in the returned DataFrame)


def _window(spark, alert, before, after):
    """The alert's own event time, and that time minus / plus the minutes, as UTC text: (at, start, end).
    Computed in Spark from the event itself (computer + event_record_id), never from a Python datetime:
    Python turns timestamps into the LAPTOP's time zone, so the window (and the printed time) would
    shift by hours on a machine not set to UTC."""
    row = spark.sql("""
        SELECT date_format(event_time, 'yyyy-MM-dd HH:mm:ss.SSS') AS at,
               date_format(event_time - make_dt_interval(0, 0, :before), 'yyyy-MM-dd HH:mm:ss.SSS') AS start,
               date_format(event_time + make_dt_interval(0, 0, :after),  'yyyy-MM-dd HH:mm:ss.SSS') AS end
        FROM sysmon_silver WHERE computer = :computer AND event_record_id = :rec
        ORDER BY event_time LIMIT 1""",
        args={"before": before, "after": after, "computer": alert.computer,
              "rec": alert.event_record_id}).first()
    return (row.at, row.start, row.end) if row else (None, None, None)


def _logon_id(spark, alert):
    """The logon session of the alerted process, from its process start (Event 1); None if not logged."""
    row = spark.sql("SELECT logon_id FROM proc_start WHERE computer = :c AND process_guid = :g",
                    args={"c": alert.computer, "g": alert.process_guid or ""}).first()
    return row.logon_id if row and row.logon_id else None


def plan(spark, alert, before_minutes=BEFORE_MINUTES, after_minutes=AFTER_MINUTES,
         detections_dir=uc.DETECTIONS_DIR):
    """The steps for one alert: {"alert_time": UTC text, "steps": [(step, question, hunt_id,
    params or None, reason if skipped)]}. Separate from running them, so it can be read and tested alone."""
    at, start, end = _window(spark, alert, before_minutes, after_minutes)
    window = {"computer": alert.computer, "start": start, "end": end}
    evidence_type = uc._get("detection", alert.rule_id, detections_dir).get(
        "evidence_type", uc.DEFAULT_EVIDENCE_TYPE)
    logon_id = _logon_id(spark, alert)
    process = {"computer": alert.computer, "process_guid": alert.process_guid} if alert.process_guid else None
    no_process = "the alert has no process_guid"
    no_window = "the alert's event was not found, so there is no time window"
    return {"alert_time": at, "steps": [
        ("1 process", "What did the alerted process do?", "hunt_process_activity",
         process, None if process else no_process),
        ("2 files", "Which files did it create or delete (deletes carry the SHA-256)?", "hunt_process_files",
         process, None if process else no_process),
        ("3 spread", "Who else, on any host, connected to the IPs this domain resolved to?", "hunt_ioc_ip_pivot",
         {"domain": alert.evidence} if evidence_type == "domain" else None,
         None if evidence_type == "domain" else f"evidence is '{evidence_type}', not a domain"),
        ("4 session", f"What else did logon session {logon_id} run, {before_minutes} min before to "
                      f"{after_minutes} min after?", "hunt_logon_session",
         {**window, "logon_id": logon_id} if logon_id and start else None,
         None if logon_id and start else ("the process start (Event 1) with its logon id was not logged"
                                          if not logon_id else no_window)),
        ("5 host", f"What else happened on {alert.computer}, {before_minutes} min before to "
                   f"{after_minutes} min after?", "hunt_time_window",
         window if start else None, None if start else no_window),
        ("6 coverage", "Which event types were logged in that window (what 'nothing found' can mean)?",
         "hunt_log_coverage", window if start else None, None if start else no_window),
    ]}


def investigate(spark, alert, before_minutes=BEFORE_MINUTES, after_minutes=AFTER_MINUTES,
                show=True, detections_dir=uc.DETECTIONS_DIR, hunts_dir=uc.HUNTS_DIR):
    """Run every scoping step for one alert (a Row), or for each alert of a DataFrame (in event order).
    Returns, per alert, a list of dicts: step, question, hunt_id, params, status (ran / skipped /
    failed), rows, result (DataFrame) or reason. show=True also prints each step as it runs."""
    if hasattr(alert, "collect"):                                     # a DataFrame: every alert
        rows = alert.orderBy("event_time", "rule_id", "computer", "event_record_id").collect()
        return [investigate(spark, a, before_minutes, after_minutes, show, detections_dir, hunts_dir)
                for a in rows]
    p = plan(spark, alert, before_minutes, after_minutes, detections_dir)
    if show:
        print(f"=== {alert.rule_id} | {alert.computer} | {p['alert_time']} UTC | evidence: {alert.evidence}")
    steps = []
    for step, question, hunt_id, params, reason in p["steps"]:
        out = {"step": step, "question": question, "hunt_id": hunt_id, "params": params}
        if params is None:
            out.update(status="skipped", reason=reason)
        else:
            try:
                df = uc.run_hunt(spark, hunt_id, params, folder=hunts_dir)
                out.update(status="ran", rows=df.count(), result=df)   # count() runs it: errors show here
            except Exception as e:          # noqa: BLE001  report it, keep going with the next step
                out.update(status="failed", reason=(str(e).strip().splitlines() or [type(e).__name__])[0][:300])
        steps.append(out)
        if show:
            _print_step(out)
    return steps


def _print_step(s):
    print(f"\n--- Step {s['step']}: {s['question']}  [{s['hunt_id']}]")
    if s["status"] != "ran":
        print(f"    {s['status'].upper()}: {s['reason']}")
        return
    print(f"    {s['rows']} row(s)")
    if s["rows"]:
        s["result"].drop(*[c for c in ("process_guid",) if c in s["result"].columns]) \
                   .show(SHOW_ROWS, truncate=70)


def summary(steps):
    """One line per step: what ran, how many rows, or why not. For the end of a long output."""
    return [f"{s['step']:<10} {s['status']:<8} " +
            (f"{s['rows']} row(s)" if s["status"] == "ran" else s["reason"]) for s in steps]
