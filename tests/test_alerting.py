"""Part 3 tests: OCSF mapping, alert packaging and threat intel. No network: URLhaus answers are faked.

Run: python -m unittest discover -s tests
"""
import datetime
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from helpers import REAL_DATA, SparkTestCase, ev1, ev22, GUID
import alerting as al
import usecases as uc

CREATED = datetime.datetime(2026, 12, 6, tzinfo=datetime.timezone.utc)
CREATED_MS = 1796515200000
MEDIAFIRE = "www.mediafire.com"
OK_ANSWER = {"query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/www.mediafire.com/",
             "host": MEDIAFIRE, "firstseen": "2022-09-01 10:00:00 UTC", "url_count": "1",
             "blacklists": {"spamhaus_dbl": "not listed", "surbl": "listed"},
             "urls": [{"url_status": "offline", "threat": "malware_download", "tags": ["ArkeiStealer"]}]}
# RDAP answers (events[].eventAction == "registration"): one old, one 16 days before CREATED
REGISTERED_OLD = {"events": [{"eventAction": "registration", "eventDate": "2006-03-01T00:00:00Z"}]}
REGISTERED_NEW = {"events": [{"eventAction": "registration", "eventDate": "2026-11-20T00:00:00Z"}]}


class OcsfDnsActivityTests(SparkTestCase):
    """Each test registers its own data, so these tests also cover small fake logs."""

    def test_every_dns_lookup_in_the_sample_becomes_one_ocsf_event(self):
        from sysmon_pipeline import load_bronze, parse_sysmon
        uc.register_building_blocks(self.spark, parse_sysmon(load_bronze(self.spark, REAL_DATA)))
        dns = al.register_ocsf_dns_activity(self.spark)
        self.assertEqual(dns.count(), 16)
        self.assertEqual({tuple(r) for r in dns.select("class_uid", "category_uid", "activity_id", "type_uid").collect()},
                         {(4003, 4, 1, 400301)})
        r = dns.where(f"query.hostname = '{MEDIAFIRE}'").first()
        self.assertEqual(r.time, 1674819014523)                    # 2023-01-27 11:30:14.523 UTC, in milliseconds
        self.assertEqual((r.actor.process.name, r.actor.process.pid, r.actor.process.uid),
                         ("WINWORD.EXE", 4200, "{72106695-B5C3-63D3-3D04-00000000BD02}"))
        self.assertEqual((r.actor.user.name, r.actor.user.domain), ("Administrator", "WIN-HOST-CTUS-A"))
        self.assertEqual([a.rdata for a in r.answers], ["104.16.54.48", "104.16.53.48"])
        self.assertEqual((r.rcode_id, r.status_id, r.metadata.uid, r.metadata.version), (0, 1, "342184", "1.10.0"))
        self.assertIn(("query.hostname", 1, MEDIAFIRE), [tuple(o) for o in r.observables])
        self.assertIn(("answers.rdata", 2, "104.16.54.48"), [tuple(o) for o in r.observables])
        self.assertIsNotNone(r.raw_data)

    def test_failed_lookup_status_maps_to_the_dns_rcode(self):
        lines = [ev1(1), ev22(2, "a.example", status="0"), ev22(3, "b.example", status="9003"),
                 ev22(4, "c.example", status="9501"), ev22(5, "d.example", guid="{NO-START}")]
        uc.register_building_blocks(self.spark, self.silver(lines))
        rows = {r.query.hostname: r for r in al.register_ocsf_dns_activity(self.spark).collect()}
        self.assertEqual((rows["a.example"].rcode_id, rows["a.example"].status), (0, "Success"))
        self.assertEqual((rows["b.example"].rcode_id, rows["b.example"].status), (3, "Failure"))   # NXDomain
        self.assertEqual((rows["c.example"].rcode_id, rows["c.example"].status_code), (99, "9501"))
        self.assertEqual((rows["a.example"].actor.user.name, rows["a.example"].actor.user.domain), ("Administrator", "LAB"))
        self.assertIsNone(rows["d.example"].actor.user)            # no process start: no user, nothing made up
        self.assertNotIn(4, [o.type_id for o in rows["d.example"].observables])

    def test_mixed_case_domain_still_gets_its_threat_intel(self):
        uc.register_building_blocks(self.spark, self.silver([ev1(1), ev22(2, "WWW.Evil.Example")]))
        findings = al.package_alerts(self.spark, uc.run_detections(self.spark)[0], created_time=CREATED)
        self.assertEqual(al.domains_to_check(findings), ["www.evil.example"])
        ti = al.lookup_domains(al.domains_to_check(findings), auth_key="k", lookup=lambda d, k: OK_ANSWER)
        enriched = al.add_threat_intel(self.spark, findings, ti).first()
        self.assertEqual(enriched.evidences[0].query.hostname, "WWW.Evil.Example")   # the alert keeps what was logged
        self.assertEqual([x.value for x in enriched.enrichments], ["www.evil.example"])


class AlertPackagingTests(SparkTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from sysmon_pipeline import load_bronze, parse_sysmon
        uc.register_building_blocks(cls.spark, parse_sysmon(load_bronze(cls.spark, REAL_DATA)))
        cls.alerts = uc.run_detections(cls.spark)[0]
        cls.findings = al.package_alerts(cls.spark, cls.alerts, created_time=CREATED)

    def test_the_sample_alert_is_an_ocsf_detection_finding(self):
        r = self.findings.first()
        self.assertEqual(self.findings.count(), 1)
        self.assertEqual((r.class_uid, r.category_uid, r.activity_id, r.type_uid), (2004, 2, 1, 200401))
        self.assertEqual((r.time, r.severity_id, r.severity, r.status_id, r.status), (CREATED_MS, 4, "High", 1, "New"))
        # 30 base + 25 proof + 10 timing + 10 file-sharing domain = 75 -> High
        self.assertEqual((r.confidence_score, r.confidence_id, r.confidence, r.is_alert), (75, 3, "High", True))
        a = r.finding_info.analytic
        self.assertEqual((a.uid, a.type_id, a.version, a.state_id), ("det_001_office_dns_non_ms", 1, "4", 1))
        self.assertEqual([(x.technique.uid, x.sub_technique.uid) for x in r.finding_info.attacks],
                         [("T1566", "T1566.001"), ("T1204", "T1204.002")])
        self.assertEqual(r.finding_info.first_seen_time, 1674819014523)
        e = r.evidences[0]
        self.assertEqual((e.query.hostname, e.device.hostname, e.user.name, e.process.name),
                         (MEDIAFIRE, "win-host-ctus-attack-range-212", "Administrator", "WINWORD.EXE"))
        self.assertEqual(json.loads(e.data)["confirmed"], True)
        self.assertEqual(r.enrichments, [])
        self.assertIn("hunt_process_activity", r.remediation.desc)
        self.assertEqual(json.loads(r.unmapped.rule_columns)["dest_port"], 443)
        self.assertEqual((r.unmapped.confidence.base, len(r.unmapped.confidence.points)), (30, 3))

    def test_alert_id_is_a_short_number_and_the_same_event_key_stays(self):
        later = al.package_alerts(self.spark, self.alerts, created_time=CREATED + datetime.timedelta(days=1)).first()
        key = hashlib.sha256(b"det_001_office_dns_non_ms|win-host-ctus-attack-range-212|342184").hexdigest()
        for r in (self.findings.first(), later):                    # same input -> same numbers, same key
            self.assertEqual((r.finding_info.uid, r.finding_info.uid_alt), ("ALERT-000001", key))
        nxt = al.package_alerts(self.spark, self.alerts, first_number=42).first()
        self.assertEqual(nxt.finding_info.uid, "ALERT-000042")       # a real table passes its last number + 1
        for bad in (0, -1, "1", True):
            with self.subTest(first_number=bad), self.assertRaises(ValueError):
                al.package_alerts(self.spark, self.alerts, first_number=bad)

    def test_only_domain_evidence_is_sent_to_threat_intel(self):
        self.assertEqual(al.domains_to_check(self.findings), [MEDIAFIRE])
        other = al.package_alerts(self.spark, uc.run_detections(
            self.spark, select=["det_002_run_key_write", "det_003_network_from_user_writable_dir"])[0])
        self.assertEqual(al.domains_to_check(other), [])            # registry keys and ip:port are never sent
        self.assertEqual({(r.severity_id, r.confidence_id, r.confidence_score) for r in other.collect()},
                         {(2, 0, None)})                            # no [confidence] in the file: Unknown
        rows = other.orderBy("finding_info.uid").collect()            # numbered 1..n in event order
        self.assertEqual([r.finding_info.uid for r in rows], [f"ALERT-{n:06d}" for n in range(1, len(rows) + 1)])
        times = [(r.finding_info.first_seen_time, r.finding_info.analytic.uid) for r in rows]
        self.assertEqual(times, sorted(times))
        self.assertEqual(other.select("finding_info.uid_alt").distinct().count(), other.count())

    def test_flat_view_reads_the_same_rows(self):
        flat = al.register_alert_table(self.spark, self.findings).first()
        self.assertEqual((flat.rule_id, flat.host, flat.user, flat.evidence, flat.severity),
                         ("det_001_office_dns_non_ms", "win-host-ctus-attack-range-212", "Administrator", MEDIAFIRE, "High"))
        self.assertEqual(flat.attack, ["T1566.001", "T1204.002"])
        self.assertIsNone(flat.ti_verdict)                          # no threat intel yet: NULL, not an error
        self.assertEqual(len(flat.next_steps), 5)
        self.assertTrue(flat.next_steps[0].startswith("1. scope:"))
        self.assertEqual((flat.confidence, flat.confidence_score), ("High", 75))
        self.assertEqual(flat.confidence_reasons[0], "30 base: the rule matched")
        self.assertTrue(flat.confidence_reasons[1].startswith("+25 proof:"))

    def test_append_new_alerts_is_idempotent_and_continues_numbering(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "alert_store.parquet")
            # first run: the 1 production alert is new -> ALERT-000001
            f1, skipped1, new1 = al.append_new_alerts(self.spark, self.alerts, store, created_time=CREATED)
            self.assertEqual((skipped1, new1), (0, 1))
            self.assertEqual(f1.first().finding_info.uid, "ALERT-000001")
            # second run: same input, nothing new, store unchanged
            f2, skipped2, new2 = al.append_new_alerts(self.spark, self.alerts, store, created_time=CREATED)
            self.assertEqual((f2, skipped2, new2), (None, 1, 0))
            self.assertEqual(self.spark.read.parquet(store).count(), 1)
            # a genuinely new set of alerts continues numbering from the store's max
            other = uc.run_detections(self.spark, select=["det_002_run_key_write"])[0]
            f3, skipped3, new3 = al.append_new_alerts(self.spark, other, store, created_time=CREATED)
            self.assertEqual((skipped3, new3), (0, 2))           # det_002 has 2 alerts on the sample
            self.assertEqual(sorted(r.finding_info.uid for r in f3.collect()), ["ALERT-000002", "ALERT-000003"])
            self.assertEqual(self.spark.read.parquet(store).count(), 3)

    def test_threat_intel_lands_on_the_matching_alert_only(self):
        ti = al.lookup_domains([MEDIAFIRE, "other.example"], auth_key="k", lookup=lambda d, k: OK_ANSWER, now=CREATED)
        enriched = al.add_threat_intel(self.spark, self.findings, ti)
        self.assertEqual(enriched.columns, self.findings.columns)
        r = enriched.first()
        self.assertEqual([(x.value, x.provider, x.created_time) for x in r.enrichments], [(MEDIAFIRE, "URLhaus", CREATED_MS)])
        self.assertEqual(al.register_alert_table(self.spark, enriched).first().ti_verdict, "listed")
        untouched = al.add_threat_intel(self.spark, self.findings, {"other.example": ti["other.example"]})
        self.assertEqual(untouched.first().enrichments, [])
        self.assertEqual(untouched.first().confidence_score, 75)       # no answer for this alert: score unchanged

    def test_domain_age_enriches_and_scores_and_stacks_with_threat_intel(self):
        ages_new = al.lookup_domain_ages([MEDIAFIRE], lookup=lambda d: REGISTERED_NEW, now=CREATED)
        # age alone: 75 + 20 (new domain, RDAP = A, x1.0) = 95, with a domain_age enrichment
        aged = al.add_domain_age(self.spark, self.findings, ages_new).first()
        self.assertEqual(aged.confidence_score, 95)
        self.assertEqual([e.type for e in aged.enrichments], ["domain_age"])
        # stack on top of URLhaus: 75 + 10 + 4 (shared) + 20 = 109 -> capped 100; both enrichments kept
        ti = al.lookup_domains([MEDIAFIRE], auth_key="k", lookup=lambda d, k: OK_ANSWER, now=CREATED)
        stacked = al.add_domain_age(self.spark, al.add_threat_intel(self.spark, self.findings, ti), ages_new).first()
        self.assertEqual(stacked.confidence_score, 100)
        self.assertEqual(sorted(e.type for e in stacked.enrichments), ["domain_age", "threat_intel"])

    def test_threat_intel_points_join_the_score_once(self):
        listed = al.lookup_domains([MEDIAFIRE], auth_key="k", lookup=lambda d, k: OK_ANSWER, now=CREATED)
        clean = al.lookup_domains([MEDIAFIRE], auth_key="k", lookup=lambda d, k: {"query_status": "no_results"})
        once = al.add_threat_intel(self.spark, self.findings, listed)
        twice = al.add_threat_intel(self.spark, once, listed)            # asked again: replaced, not added twice
        # MediaFire is a shared service: listed 25 x 0.8 x 0.5 = 10, blocklist (surbl) 10 x 0.8 x 0.5 = 4
        self.assertEqual([r.confidence_score for r in (once.first(), twice.first())], [89, 89])
        self.assertEqual([(p.points, p.source) for p in twice.first().unmapped.confidence.points][-2:],
                         [(10, "threat_intel"), (4, "threat_intel")])
        r = al.add_threat_intel(self.spark, once, clean).first()       # newer answer: not listed
        self.assertEqual((r.confidence_score, r.unmapped.confidence.points[-1].points), (75, 0))
        self.assertEqual(r.severity, "High")                            # threat intel never changes severity
        not_shared = al.add_threat_intel(self.spark, self.findings, listed, shared_services=[]).first()
        self.assertEqual(not_shared.confidence_score, 100)              # 75 + 20 + 8 = 103, capped at 100


class ConfidenceScoreTests(SparkTestCase):

    def test_bands_and_cap(self):
        rows = [(None, []), (0, []), (39, []), (40, []), (60, [9]), (69, [1]), (90, [25])]
        df = self.spark.createDataFrame(
            [(b, [(p, "r", "rule") for p in pts]) for b, pts in rows], f"base int, points {uc.CONFIDENCE_POINTS}")
        got = [tuple(r) for r in df.select(*[c.alias(n) for n, c in al._confidence_columns(
            df.base, df.points).items()]).collect()]
        self.assertEqual(got, [(0, "Unknown", None), (1, "Low", 0), (1, "Low", 39), (2, "Medium", 40),
                               (2, "Medium", 69), (3, "High", 70), (3, "High", 100)])


class ThreatIntelTests(unittest.TestCase):

    def test_ti_points_weigh_source_reliability_and_shared_services(self):
        listed = al.lookup_domains(["x.example"], auth_key="k", lookup=lambda d, k: OK_ANSWER)["x.example"]
        self.assertEqual(listed["blocklists"], ["surbl=listed"])
        self.assertEqual([p for p, _ in al.ti_points(listed)], [20, 8])                   # x 0.8 (URLhaus = B)
        self.assertEqual([p for p, _ in al.ti_points(listed, shared_service=True)], [10, 4])
        self.assertIn("source reliability B", al.ti_points(listed)[0][1])
        no_blocklist = dict(listed, blocklists=[])
        self.assertEqual([p for p, _ in al.ti_points(no_blocklist)], [20])
        for verdict in ("not_listed", "not_checked", "error"):
            with self.subTest(verdict=verdict):
                (points, reason), = al.ti_points(dict(listed, verdict=verdict))
                self.assertEqual(points, 0)                              # never minus, never plus
                self.assertIn("not proof of safety", reason)

    def test_no_key_means_not_checked_and_no_call(self):
        def must_not_call(*_):
            raise AssertionError("URLhaus was called without a key")
        with mock.patch.dict(os.environ, {al.URLHAUS_KEY_ENV: ""}):
            r = al.lookup_domains([MEDIAFIRE], lookup=must_not_call)[MEDIAFIRE]
        self.assertEqual(r["verdict"], "not_checked")
        self.assertIn(al.URLHAUS_KEY_ENV, r["summary"])

    def test_key_comes_from_the_environment(self):
        seen = []
        with mock.patch.dict(os.environ, {al.URLHAUS_KEY_ENV: "env-key"}):
            al.lookup_domains([MEDIAFIRE], lookup=lambda d, k: seen.append(k) or OK_ANSWER)
        self.assertEqual(seen, ["env-key"])

    def test_urlhaus_answer_becomes_a_verdict_and_summary(self):
        def verdict(answer):
            return al.lookup_domains([MEDIAFIRE], auth_key="k", lookup=lambda d, k: answer)[MEDIAFIRE]
        listed = verdict(OK_ANSWER)
        self.assertEqual(listed["verdict"], "listed")
        for text in ["1 malware URL(s)", "0 online", "2022-09-01", "ArkeiStealer", "surbl=listed"]:
            self.assertIn(text, listed["summary"])
        self.assertNotIn("spamhaus_dbl", listed["summary"])         # "not listed" is not reported as a listing
        self.assertEqual(listed["src_url"], OK_ANSWER["urlhaus_reference"])
        self.assertEqual(verdict({"query_status": "no_results"})["verdict"], "not_listed")
        self.assertEqual(verdict({"query_status": "unknown_auth_key"})["verdict"], "error")
        self.assertIn("0 malware URL(s)", verdict({"query_status": "ok"})["summary"])   # fields missing: no crash

    def test_a_failed_lookup_is_reported_and_hides_the_key(self):
        def fails(d, k):
            raise OSError(f"connection refused while sending {k}")
        r = al.lookup_domains([MEDIAFIRE], auth_key="secret123", lookup=fails)[MEDIAFIRE]
        self.assertEqual(r["verdict"], "error")
        self.assertIn("OSError", r["summary"])
        self.assertNotIn("secret123", r["summary"] + r["data"])

    def test_each_domain_is_asked_once_in_lower_case(self):
        asked = []
        al.lookup_domains(["WWW.MediaFire.com", "www.mediafire.com.", "", None], auth_key="k",
                          lookup=lambda d, k: asked.append(d) or OK_ANSWER)
        self.assertEqual(asked, [MEDIAFIRE])

    def test_request_matches_the_urlhaus_api(self):
        sent = {}

        class Answer:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self):
                return json.dumps({"query_status": "no_results"}).encode()

        def fake_urlopen(request, timeout):
            sent.update(url=request.full_url, method=request.get_method(), key=request.get_header("Auth-key"),
                        body=request.data, timeout=timeout)
            return Answer()
        with mock.patch("urllib.request.urlopen", fake_urlopen):
            answer = al.urlhaus_host(MEDIAFIRE, "k123")
        self.assertEqual(answer, {"query_status": "no_results"})
        self.assertEqual(sent, {"url": "https://urlhaus-api.abuse.ch/v1/host/", "method": "POST", "key": "k123",
                                "body": b"host=www.mediafire.com", "timeout": 10})


class DomainAgeTests(unittest.TestCase):
    """RDAP domain-age source (no network: RDAP answers are faked)."""

    def test_rdap_age_verdict_and_summary(self):
        new = al.lookup_domain_ages(["evil.example"], lookup=lambda d: REGISTERED_NEW, now=CREATED)["evil.example"]
        self.assertEqual((new["verdict"], new["age_days"]), ("new", 16))
        self.assertIn("registered 2026-11-20", new["summary"])
        old = al.lookup_domain_ages([MEDIAFIRE], lookup=lambda d: REGISTERED_OLD, now=CREATED)[MEDIAFIRE]
        self.assertEqual(old["verdict"], "established")

    def test_age_points_only_for_new_domains(self):
        new = al.lookup_domain_ages(["evil.example"], lookup=lambda d: REGISTERED_NEW, now=CREATED)["evil.example"]
        self.assertEqual([p for p, _ in al.age_points(new)], [20])          # 20 x 1.0 (RDAP = A)
        self.assertIn("source reliability A", al.age_points(new)[0][1])
        old = al.lookup_domain_ages([MEDIAFIRE], lookup=lambda d: REGISTERED_OLD, now=CREATED)[MEDIAFIRE]
        self.assertEqual([p for p, _ in al.age_points(old)], [0])

    def test_missing_date_and_errors_are_handled(self):
        unknown = al.lookup_domain_ages(["x.example"], lookup=lambda d: {"events": []}, now=CREATED)["x.example"]
        self.assertEqual(unknown["verdict"], "unknown")

        def fails(d):
            raise OSError("boom")
        err = al.lookup_domain_ages(["x.example"], lookup=fails, now=CREATED)["x.example"]
        self.assertEqual((err["verdict"], [p for p, _ in al.age_points(err)]), ("error", [0]))


if __name__ == "__main__":
    unittest.main()
