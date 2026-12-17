import copy
import unittest

from helpers import Harness, stage3_export_doc


class Stage4Case(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()
        self.h.reset()
        self.n = 0
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.1.0", 0)
        self.release("libz", "1.2.0", 0)

    def tearDown(self):
        self.h.stop()

    def req(self, method, path, body=None, token="ops-one", idem=None):
        self.n += 1
        if idem is None and method == "POST":
            idem = "s4-%d" % self.n
        return self.h.request(method, path, body=body, token=token, idem=idem)

    def release(self, package, version, day=0, ecosystem="plain"):
        body = {"package": package, "version": version, "day": day}
        if ecosystem != "plain":
            body["ecosystem"] = ecosystem
        s, b = self.req("POST", "/releases", body=body, token="feed-one")
        self.assertEqual(s, 201, b)

    def scan(self, day, version="1.0.0", dep="d1", idem=None):
        return self.req(
            "POST",
            "/deployments/%s/scans" % dep,
            body={"day": day, "packages": [{"package": "libz", "version": version}]},
            token="scan-one",
            idem=idem,
        )

    def advisory(self, day=6, ranges=None, severity=80, adv_id="A1"):
        return self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": adv_id,
                "package": "libz",
                "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": severity,
                "likelihood": 500,
                "day": day,
            },
            token="feed-one",
        )

    def exposures(self, query="", token="ops-one"):
        return self.req("GET", "/exposures" + query, token=token)

    def summary(self, query="", token="ops-one"):
        return self.req("GET", "/summary" + query, token=token)

    def test_amendment_withdrawal_dynamic_rule5(self):
        self.assertEqual(self.scan(5)[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        s, b = self.exposures("?as_of=6")
        self.assertEqual((s, b["exposures"][0]["fix_by"]), (200, 36))
        s, b = self.req(
            "POST", "/advisories/A1/amendments",
            body={"day": 10, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50},
            token="feed-one",
        )
        self.assertEqual(s, 200, b)
        self.assertEqual((b["advisory"]["amended_day"], b["advisory"]["severity"]), (10, 50))
        s, b = self.exposures("?as_of=9")
        self.assertEqual(b["exposures"][0]["fix_by"], 36)
        s, b = self.exposures("?as_of=10")
        self.assertEqual((len(b["exposures"]), b["exposures"][0]["fix_by"]), (1, 96))
        s, b = self.exposures("?limit=5")
        self.assertEqual(b["exposures"][0]["fix_by"], 96)
        s, b = self.summary("?as_of=10")
        self.assertEqual(s, 200)
        # withdrawal
        s, b = self.req("POST", "/advisories/A1/withdrawal", body={"day": 12}, token="feed-one")
        self.assertEqual(s, 200, b)
        self.assertEqual(b["advisory"]["withdrawn_day"], 12)
        self.assertEqual(len(self.exposures("?as_of=11")[1]["exposures"]), 1)
        self.assertEqual(len(self.exposures("?as_of=12")[1]["exposures"]), 0)
        for path, body in [
            ("/advisories/A1/amendments", {"day": 13, "severity": 10}),
            ("/advisories/A1/withdrawal", {"day": 13}),
            ("/advisories/A1/exploited", {"day": 13}),
        ]:
            s, b = self.req("POST", path, body=body, token="feed-one")
            self.assertEqual((s, b["error"]["code"]), (409, "withdrawn"))

    def test_amendment_validation_and_exploit_since(self):
        self.assertEqual(self.scan(5)[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        s, b = self.req("POST", "/advisories/A1/amendments", body={"day": 7}, token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.req("POST", "/advisories/A1/amendments", body={"day": 7, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, token="feed-one")
        self.assertEqual(s, 200, b)
        s, b = self.exposures("?as_of=7")
        self.assertEqual(len(b["exposures"]), 1)  # 1.0.0 still in amended range
        # exploit late, since before publication
        s, b = self.req("POST", "/advisories/A1/exploited", body={"day": 9, "since": 5}, token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (409, "before_publication"))
        s, b = self.req("POST", "/advisories/A1/exploited", body={"day": 9, "since": -4}, token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.req("POST", "/advisories/A1/exploited", body={"day": 9, "since": 7}, token="feed-one")
        self.assertEqual(s, 200, b)
        self.assertEqual(b["advisory"]["exploited_day"], 7)
        s, b = self.exposures("?as_of=6")
        self.assertEqual(b["exposures"][0]["exploited"], False)
        s, b = self.exposures("?as_of=7")
        self.assertEqual(b["exposures"][0]["exploited"], True)
        s, b = self.exposures("?as_of=8")
        self.assertEqual(b["exposures"][0]["exploited"], True)
        s, b = self.req("POST", "/advisories/A1/exploited", body={"day": 10}, token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (409, "already_exploited"))

    def test_late_scans_bounds_and_retroactive(self):
        self.assertEqual(self.scan(5, "1.1.0")[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        self.assertEqual(self.scan(10, "1.1.0")[0], 200)
        self.assertEqual(len(self.exposures()[1]["exposures"]), 0)
        # late scan reveals exposure on days it actually held
        s, b = self.scan(8, "1.0.0")
        self.assertEqual(s, 200, b)
        self.assertEqual(b["deployment"]["last_scan_day"], 10)
        self.assertEqual(len(self.exposures("?as_of=7")[1]["exposures"]), 0)
        s, b = self.exposures("?as_of=8")
        self.assertEqual((len(b["exposures"]), b["exposures"][0]["opened_day"]), (1, 8))
        s, b = self.exposures("?as_of=9")
        self.assertEqual(len(b["exposures"]), 1)
        self.assertEqual(len(self.exposures("?as_of=10")[1]["exposures"]), 0)
        # advance high to 20 and bound stale at 6
        self.assertEqual(self.scan(20, "1.1.0")[0], 200)
        s, b = self.scan(5, "1.0.0")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        s, b = self.scan(6, "1.0.0")
        self.assertEqual(s, 200, b)

    def test_acceptances_coverage_expiry_and_summary(self):
        self.assertEqual(self.scan(5)[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}, token="team-one")
        self.assertEqual((s, b), (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}))
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}, token="team-one", idem="same-key")
        # new key allowed while exposure open; replay same key verbatim
        s2, b2 = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}, token="team-one", idem="same-key")
        self.assertEqual((s2, b2), (s, b))
        # until < day validation, unknown/not exposed errors (before advancing high)
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "A1", "until": 11, "day": 12}, token="team-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "nope", "advisory_id": "A1", "until": 20, "day": 12}, token="team-one")
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 12}, token="team-one")
        self.assertEqual((s, b["error"]["code"]), (409, "not_exposed"))
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12}, token="team-two")
        self.assertEqual(s, 401)
        self.assertEqual(self.scan(40, "1.0.0")[0], 200)
        s, b = self.req("GET", "/exposures?as_of=40")
        self.assertEqual((b["exposures"][0]["accepted_until"], b["exposures"][0]["overdue"]), (40, False))
        self.assertEqual(self.scan(41, "1.0.0")[0], 200)
        s, b = self.req("GET", "/exposures?as_of=41")
        self.assertEqual((b["exposures"][0]["accepted_until"], b["exposures"][0]["overdue"]), (None, True))
        s, b = self.exposures("?as_of=11")
        self.assertEqual((b["exposures"][0]["accepted_until"], b["exposures"][0]["overdue"]), (None, False))
        s, b = self.exposures("?as_of=12")
        self.assertEqual((b["exposures"][0]["accepted_until"], b["exposures"][0]["overdue"]), (40, False))
        s, b = self.summary("?as_of=12")
        self.assertEqual((b["open_exposures"], b["overdue"], b["risk"]), (1, 0, 0))
        s, b = self.exposures("?as_of=39")
        self.assertEqual((b["exposures"][0]["accepted_until"], b["exposures"][0]["overdue"]), (40, False))
        s, b = self.exposures("?as_of=40")
        self.assertEqual((b["exposures"][0]["accepted_until"], b["exposures"][0]["overdue"]), (40, False))
        s, b = self.summary("?as_of=41")
        self.assertEqual((b["open_exposures"], b["overdue"]), (1, 1))
    def test_known_and_export_import_roundtrip(self):
        self.assertEqual(self.scan(5, "1.1.0")[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        self.assertEqual(self.scan(10, "1.1.0")[0], 200)
        self.assertEqual(self.scan(8, "1.0.0")[0], 200)
        # known=7 should not see late scan accepted at high 10
        s, b = self.exposures("?as_of=8&known=9")
        self.assertEqual((s, len(b["exposures"])), (200, 0))
        s, b = self.exposures("?as_of=8&known=10")
        self.assertEqual(len(b["exposures"]), 1)
        for q in ["?known=8", "?as_of=8&known=4", "?as_of=8&known=11", "?as_of=x"]:
            s, b = self.exposures(q)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), q)
        s, b = self.summary("?as_of=8&known=10")
        self.assertEqual((s, b["open_exposures"]), (200, 1))
        s, b = self.req("GET", "/deployments/d1?as_of=5&known=10", token="team-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        # export/import roundtrip exactly
        s, doc = self.req("GET", "/_test/export")
        self.assertEqual((s, doc["format"], doc["version"]), (200, "exposure-stage4-export", 4))
        before = copy.deepcopy(doc["data"])
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=doc)
        self.assertEqual((s, b), (204, None))
        s, doc2 = self.req("GET", "/_test/export")
        self.assertEqual(doc2["data"], before)
        s, b = self.exposures("?as_of=8&known=9")
        self.assertEqual(len(b["exposures"]), 0)
        s, b = self.exposures("?as_of=8&known=10")
        self.assertEqual(len(b["exposures"]), 1)

    def test_stage3_import_preserves_history_and_bounds(self):
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=stage3_export_doc())
        self.assertEqual((s, b), (204, None))
        expected = {
            5: [],
            6: [("1.0.0", 36)],
            9: [("1.0.0", 36)],
            10: [],
        }
        for as_of, items in expected.items():
            s, b = self.exposures("?as_of=%d" % as_of)
            self.assertEqual(s, 200, b)
            self.assertEqual(
                [(e["version"], e["fix_by"]) for e in b["exposures"]], items, as_of
            )
        s, b = self.summary("?as_of=6")
        self.assertEqual((s, b["risk"], b["open_exposures"]), (200, 240, 1))
        s, b = self.scan(9, "1.1.0")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        s, b = self.exposures("?as_of=8&known=9")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.exposures("?as_of=8&known=10")
        self.assertEqual((s, len(b["exposures"])), (200, 1))
        s, doc = self.req("GET", "/_test/export")
        meta = doc["data"]
        self.assertEqual(
            (meta["min_known"], meta["min_scan_day"], meta["base_day"], meta["has_base"]),
            (10, 10, 10, True),
        )
        before = copy.deepcopy(meta)
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=doc)
        self.assertEqual((s, b), (204, None))
        s, doc2 = self.req("GET", "/_test/export")
        self.assertEqual(doc2["data"], before)

    def test_acceptance_until_eq_day_export_import(self):
        self.assertEqual(self.scan(5)[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        s, b = self.req(
            "POST",
            "/acceptances",
            body={
                "deployment_id": "d1",
                "advisory_id": "A1",
                "until": 6,
                "day": 6,
            },
            token="team-one",
        )
        self.assertEqual((s, b["acceptance"]["until"]), (201, 6))
        s, doc = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=doc)
        self.assertEqual((s, b), (204, None))

    def test_known_via_excludes_late_scan(self):
        self.h.reset()
        for name, requires in [("lib", []), ("app", [{"package": "lib", "range": {"introduced": "1.0.0", "fixed": None}}])]:
            s, b = self.req(
                "POST",
                "/releases",
                body={
                    "ecosystem": "wren",
                    "package": name,
                    "version": "1.0.0",
                    "day": 0,
                    "requires": requires,
                },
                token="feed-one",
            )
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A-VIA",
                "ecosystem": "wren",
                "package": "lib",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 70,
                "likelihood": 100,
                "day": 1,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201, b)
        body = {
            "day": 5,
            "packages": [
                {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "lib", "version": "1.0.0"},
            ],
        }
        s, b = self.req("POST", "/deployments/d1/scans", body=body, token="scan-one")
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/deployments/d1/changes", body={"day": 15, "criticality": 3}, token="ops-one")
        self.assertEqual(s, 200, b)
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 6,
                "packages": [{"ecosystem": "wren", "package": "lib", "version": "1.0.0"}],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.exposures("?as_of=10")
        self.assertEqual((s, b["exposures"][0]["via"]), (200, ["lib"]))
        s, b = self.exposures("?as_of=10&known=12")
        self.assertEqual((s, b["exposures"][0]["via"]), (200, ["app"]))

    def test_yank_invalidates_dependency_plan_cache(self):
        self.h.reset(
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}
            ]
        )
        for name, version, requires in [
            ("lib", "1.0.0", []),
            ("lib", "2.0.0", []),
            ("app", "1.0.0", [{"package": "lib", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ]:
            s, b = self.req(
                "POST",
                "/releases",
                body={
                    "ecosystem": "wren",
                    "package": name,
                    "version": version,
                    "day": 0,
                    "requires": requires,
                },
                token="feed-one",
            )
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A-YK",
                "ecosystem": "wren",
                "package": "lib",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 0,
                "likelihood": 0,
                "day": 1,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 1, "slots": 1})
        self.assertEqual((s, b["plan"]["upgrades"][0]["version"]), (201, "2.0.0"))
        s, b = self.req(
            "POST",
            "/yanks",
            body={"ecosystem": "wren", "package": "lib", "version": "2.0.0", "day": 2},
            token="feed-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 2, "slots": 1})
        self.assertEqual((s, b["plan"]["upgrades"]), (201, []))

    def test_withdrawn_advisory_does_not_penalize_plan(self):
        self.h.reset(
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": list(range(7))},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": list(range(7))},
            ]
        )
        for pkg in ("p1", "p2"):
            self.release(pkg, "1.0.0", 0)
            self.release(pkg, "2.0.0", 0)
        advisories = [
            ("A1", "p1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 50, 100, 1),
            ("A2-WD", "p1", [{"introduced": "2.0.0", "fixed": None}], 100, 1000, 1),
            ("A3-TINY", "p2", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 5, 0, 1),
        ]
        for adv_id, pkg, ranges, severity, likelihood, day in advisories:
            s, b = self.req(
                "POST",
                "/advisories",
                body={
                    "advisory_id": adv_id,
                    "package": pkg,
                    "ranges": ranges,
                    "severity": severity,
                    "likelihood": likelihood,
                    "day": day,
                },
                token="feed-one",
            )
            self.assertEqual(s, 201, b)
        s, b = self.req("POST", "/advisories/A2-WD/exploited", body={"day": 1}, token="feed-one")
        self.assertEqual(s, 200, b)
        for dep_id, pkg in (("d1", "p1"), ("d2", "p2")):
            s, b = self.req(
                "POST",
                "/deployments/%s/scans" % dep_id,
                body={"day": 1, "packages": [{"package": pkg, "version": "1.0.0"}]},
                token="scan-one",
            )
            self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/advisories/A2-WD/withdrawal", body={"day": 2}, token="feed-one")
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 2, "slots": 1})
        self.assertEqual((s, b["plan"]["upgrades"][0]["deployment_id"]), (201, "d1"))

    def test_plan_sequence_reliability_survives_export_import(self):
        self.h.reset(
            teams=[
                {"team_id": "t1", "token": "team-one"},
                {"team_id": "t2", "token": "team-two"},
            ],
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": list(range(7))},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": list(range(7))},
            ],
        )
        self.release("libz", "1.0.0", 0)
        self.release("libz", "1.1.0", 0)
        self.advisory(day=1, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=80)
        for dep_id in ("d1", "d2"):
            s, b = self.req(
                "POST",
                "/deployments/%s/scans" % dep_id,
                body={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token="scan-one",
            )
            self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 1, "slots": 1})
        self.assertEqual((s, b["plan"]["upgrades"][0]["deployment_id"]), (201, "d1"))
        # The planned upgrade for team t1 did not take effect: p_hat(t1)=666.
        s, b = self.scan(2, "1.0.0", dep="d1")
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 3, "slots": 1})
        self.assertEqual((s, b["plan"]["upgrades"][0]["deployment_id"]), (201, "d2"))
        s, doc = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        seqs = [plan["seq"] for plan in doc["data"]["plans"]]
        self.assertEqual(len(seqs), 2)
        self.assertTrue(all(seq > 0 for seq in seqs))
        self.assertEqual(seqs, sorted(seqs))
        before = copy.deepcopy(doc["data"])
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=doc)
        self.assertEqual((s, b), (204, None))
        s, doc2 = self.req("GET", "/_test/export")
        self.assertEqual(doc2["data"], before)
        self.assertEqual(
            self.h.service._team_reliability(self.h.store.conn, 4),
            {"t1": 666, "t2": 666},
        )
        s, b = self.req("POST", "/plans", body={"day": 4, "slots": 1})
        self.assertEqual((s, b["plan"]["upgrades"][0]["deployment_id"]), (201, "d1"))

    def test_policy_excludes_plan_day_acceptance(self):
        self.assertEqual(self.scan(5)[0], 200)
        self.assertEqual(self.advisory(6)[0], 201)
        s, b = self.req("POST", "/acceptances", body={"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 10}, token="team-one")
        self.assertEqual(s, 201, b)
        self.release("libz", "1.3.0", 10)
        # accepted on plan day 10 and through the window: no value, and Rule 4 excludes it
        s, b = self.req("POST", "/plans", body={"day": 10, "slots": 1})
        self.assertEqual(s, 201, b)
        self.assertEqual(len(b["plan"]["upgrades"]), 0)
        # after acceptance expiry the exposure is unaccepted and overdue, so Rule 4 must upgrade
        s, b = self.req("POST", "/plans", body={"day": 45, "slots": 1})
        self.assertEqual(s, 201, b)
        self.assertEqual(len(b["plan"]["upgrades"]), 1)


if __name__ == "__main__":
    unittest.main()
