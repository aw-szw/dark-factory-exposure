import copy
import hashlib
import json
import unittest

from app.validation import canonical_json
from tests.helpers import Harness


def sign(doc):
    data = doc["data"]
    doc["checksum"] = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
    return doc


class TestExportImport(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()
        self.build_state()

    def tearDown(self):
        self.h.stop()

    def req(self, method, path, body=None, token=None, idem=None, raw_body=None):
        return self.h.request(method, path, body=body, token=token, idem=idem, raw_body=raw_body)

    def build_state(self):
        s, _ = self.req("POST", "/_test/reset", body={
            "teams": [
                {"team_id": "t1", "token": "team-one"},
                {"team_id": "t2", "token": "team-two-old"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
            "feed_token": "feed-one",
            "scanner_token": "scan-one",
            "ops_token": "ops-one",
        })
        self.assertEqual(s, 204)
        for pkg, ver, day, key in [
            ("libz", "1.0.0", 0, "r1"),
            ("libz", "1.1.0", 0, "r2"),
            ("libz", "1.2.0", 0, "r3"),
            ("libq", "1.0.0", 0, "r4"),
            ("libq", "1.1.0", 0, "r5"),
        ]:
            s, _ = self.req("POST", "/releases", body={"package": pkg, "version": ver, "day": day}, token="feed-one", idem=key)
            self.assertEqual(s, 201)
        s, _ = self.req("POST", "/deployments/d1/scans", body={
            "day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}]
        }, token="scan-one", idem="s1")
        self.assertEqual(s, 200)
        s, _ = self.req("POST", "/deployments/d2/scans", body={
            "day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]
        }, token="scan-one", idem="s2")
        self.assertEqual(s, 200)
        for aid, pkg, ranges, sev, like in [
            ("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 75, 120),
            ("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 95, 500),
            ("A3", "libq", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 50, 50),
        ]:
            s, _ = self.req("POST", "/advisories", body={
                "advisory_id": aid, "package": pkg, "ranges": ranges,
                "severity": sev, "likelihood": like, "day": 2,
            }, token="feed-one", idem="a-" + aid)
            self.assertEqual(s, 201)
        s, _ = self.req("POST", "/advisories/A1/exploited", body={"day": 3}, token="feed-one", idem="exp")
        self.assertEqual(s, 200)
        s, _ = self.req("POST", "/deployments/d1/changes", body={"day": 4, "criticality": 5}, token="ops-one", idem="chg")
        self.assertEqual(s, 200)
        s, self.plan5 = self.req("POST", "/plans", body={"day": 5, "slots": 2}, token="ops-one", idem="plan5")
        self.assertEqual(s, 201)
        s, _ = self.req("POST", "/deployments/d1/scans", body={
            "day": 6, "packages": [{"package": "libz", "version": "1.2.0"}, {"package": "libq", "version": "1.0.0"}]
        }, token="scan-one", idem="s3")
        self.assertEqual(s, 200)
        # recorded state refusals
        s, self.bad_scan = self.req("POST", "/deployments/d2/scans", body={
            "day": 6, "packages": [{"package": "libz", "version": "9.0.0"}]
        }, token="scan-one", idem="scan-bad")
        self.assertEqual(s, 409)
        self.assertEqual(self.bad_scan["error"]["code"], "unknown_release")
        # token rotations
        s, _ = self.req("POST", "/tokens", body={"role": "feed", "token": "feed-two", "day": 7}, token="ops-one", idem="rot-feed")
        self.assertEqual(s, 200)
        s, _ = self.req("POST", "/tokens", body={"role": "scanner", "token": "scan-two", "day": 7}, token="ops-one", idem="rot-scan")
        self.assertEqual(s, 200)
        s, _ = self.req("POST", "/tokens", body={"team_id": "t2", "token": "team-two-new", "day": 7}, token="ops-one", idem="rot-t2")
        self.assertEqual(s, 200)
        s, self.plan7 = self.req("POST", "/plans", body={"day": 7, "slots": 1}, token="ops-one", idem="plan7")
        self.assertEqual(s, 201)
        s, self.plan7dup = self.req("POST", "/plans", body={"day": 7, "slots": 1}, token="ops-one", idem="plan7dup")
        self.assertEqual(s, 409)
        self.assertEqual(self.plan7dup["error"]["code"], "already_planned")
        s, self.stale = self.req("POST", "/releases", body={"package": "zz", "version": "1.0.0", "day": 6}, token="feed-two", idem="stale-key")
        self.assertEqual(s, 409)
        self.assertEqual(self.stale["error"]["code"], "stale_time")
        self.pre_summary = self.req("GET", "/summary", token="ops-one")[1]
        self.pre_exports = self.req("GET", "/exposures?limit=500", token="ops-one")[1]
        self.pre_d1 = self.req("GET", "/deployments/d1", token="team-one")[1]
        self.pre_d2 = self.req("GET", "/deployments/d2", token="team-two-new")[1]

    def export(self):
        s, doc = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        return doc

    def test_roundtrip_and_behavior(self):
        doc = self.export()
        self.assertEqual(doc["format"], "exposure-stage4-export")
        self.assertEqual(doc["version"], 4)
        self.assertEqual(len(doc["checksum"]), 64)
        # mutate state completely
        s, _ = self.req("POST", "/_test/reset", body={
            "teams": [{"team_id": "other", "token": "other-tok"}],
            "deployments": [],
            "feed_token": "f2", "scanner_token": "s2", "ops_token": "o2",
        })
        self.assertEqual(s, 204)
        s, _ = self.req("POST", "/releases", body={"package": "junk", "version": "1.0.0", "day": 0}, token="f2", idem="junk")
        self.assertEqual(s, 201)
        # import restores
        s, b = self.req("POST", "/_test/import", body=doc)
        self.assertEqual((s, b), (204, None))
        self.assertEqual(self.export()["data"], doc["data"])
        # restored reads
        self.assertEqual(self.req("GET", "/summary", token="ops-one")[1], self.pre_summary)
        self.assertEqual(self.req("GET", "/exposures?limit=500", token="ops-one")[1], self.pre_exports)
        self.assertEqual(self.req("GET", "/deployments/d1", token="team-one")[1], self.pre_d1)
        self.assertEqual(self.req("GET", "/deployments/d2", token="team-two-new")[1], self.pre_d2)
        # old/new tokens
        self.assertEqual(self.req("GET", "/summary", token="ops-one")[0], 200)
        for tok in ("feed-one", "scan-one", "team-two-old"):
            s, b = self.req("POST", "/releases", body={"package": "a", "version": "1.0.0", "day": 8}, token=tok, idem="tok-" + tok)
            self.assertEqual(s, 401, tok)
        s, b = self.req("GET", "/deployments/d2", token="team-two-old")
        self.assertEqual(s, 401)
        s, b = self.req("GET", "/deployments/d2", token="team-two-new")
        self.assertEqual(s, 200)
        s, b = self.req("GET", "/exposures", token="team-two-new")
        self.assertEqual(s, 200)
        # historical/current tokens are taken
        for tok, key in [("feed-one", "tk1"), ("feed-two", "tk2"), ("scan-one", "tk3"), ("team-two-old", "tk4"), ("team-two-new", "tk5")]:
            body = {"team_id": "t1", "token": tok, "day": 8} if tok.startswith("team") else {"role": "feed" if "feed" in tok else "scanner", "token": tok, "day": 8}
            s, b = self.req("POST", "/tokens", body=body, token="ops-one", idem=key)
            self.assertEqual((s, b["error"]["code"]), (409, "token_taken"), tok)
        # idempotency replay after import
        s, b = self.req("POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token="feed-two", idem="r1")
        self.assertEqual(s, 201)
        self.assertEqual(b["release"], {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": "plain", "requires": []})
        s, b = self.req("POST", "/plans", body={"day": 5, "slots": 2}, token="ops-one", idem="plan5")
        self.assertEqual((s, b), (201, self.plan5))
        s, b = self.req("POST", "/plans", body={"day": 7, "slots": 1}, token="ops-one", idem="plan7")
        self.assertEqual((s, b), (201, self.plan7))
        s, b = self.req("POST", "/plans", body={"day": 7, "slots": 1}, token="ops-one", idem="plan7dup")
        self.assertEqual((s, b), (409, self.plan7dup))
        s, b = self.req("POST", "/releases", body={"package": "zz", "version": "1.0.0", "day": 6}, token="feed-two", idem="stale-key")
        self.assertEqual((s, b), (409, self.stale))
        s, b = self.req("POST", "/deployments/d2/scans", body={"day": 6, "packages": [{"package": "libz", "version": "9.0.0"}]}, token="scan-two", idem="scan-bad")
        self.assertEqual((s, b), (409, self.bad_scan))
        # advance day and verify stale replay before stale check
        s, b = self.req("POST", "/releases", body={"package": "newpkg", "version": "1.0.0", "day": 10}, token="feed-two", idem="adv10")
        self.assertEqual(s, 201)
        s, b = self.req("POST", "/deployments/d2/scans", body={"day": 6, "packages": [{"package": "libz", "version": "9.0.0"}]}, token="scan-two", idem="scan-bad")
        self.assertEqual((s, b), (409, self.bad_scan))
        s, b = self.req("POST", "/plans", body={"day": 7, "slots": 1}, token="ops-one", idem="plan7dup")
        self.assertEqual((s, b), (409, self.plan7dup))
        s, b = self.req("POST", "/plans", body={"day": 7, "slots": 2}, token="ops-one", idem="new-day7")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        # release libz 9.0.0 then replay old unknown_release refusal still returns refusal
        s, _ = self.req("POST", "/releases", body={"package": "libz", "version": "9.0.0", "day": 11}, token="feed-two", idem="rel9")
        self.assertEqual(s, 201)
        s, b = self.req("POST", "/deployments/d2/scans", body={"day": 6, "packages": [{"package": "libz", "version": "9.0.0"}]}, token="scan-two", idem="scan-bad")
        self.assertEqual((s, b), (409, self.bad_scan))

    def test_invalid_imports_change_nothing(self):
        before = self.export()["data"]
        bads = [
            {},
            {"format": "other", "version": 1, "checksum": "0" * 64, "data": {}},
            {"format": "exposure-stage2-export", "version": 1, "checksum": "0" * 64, "data": {}},
            {"format": "exposure-stage2-export", "version": 2, "checksum": "short", "data": {}},
            {"format": "exposure-stage2-export", "version": 2, "checksum": "0" * 64, "data": before},
            {"format": "exposure-stage2-export", "version": 2, "checksum": "0" * 64, "data": before, "x": 1},
            [],
            "hello",
        ]
        doc = self.export()
        tampered = copy.deepcopy(doc)
        tampered["data"]["highest_day"] = 99
        bads.append(tampered)
        signed_bad = copy.deepcopy(doc)
        signed_bad["data"]["highest_day"] = -1
        bads.append(sign(signed_bad))
        signed_bad2 = copy.deepcopy(doc)
        signed_bad2["data"]["teams"].append({"team_id": "t1"})
        bads.append(sign(signed_bad2))
        signed_bad3 = copy.deepcopy(doc)
        signed_bad3["data"]["releases"].append({"package": "Bad Pkg", "version": "1.0.0", "day": 0})
        bads.append(sign(signed_bad3))
        signed_bad4 = copy.deepcopy(doc)
        signed_bad4["data"]["deployment_base"].append(copy.deepcopy(signed_bad4["data"]["deployment_base"][0]))
        # duplicate open pair would violate unique index; expect validation 422
        bads.append(sign(signed_bad4))
        signed_bad5 = copy.deepcopy(doc)
        del signed_bad5["data"]["plans"]
        bads.append(sign(signed_bad5))
        for idx, bad in enumerate(bads):
            s, b = self.req("POST", "/_test/import", body=bad)
            self.assertEqual(s, 422, (idx, s, b, str(bad)[:160]))
            self.assertEqual(b["error"]["code"], "validation_failed", idx)
        for raw in [b"", b"{", b"null", b"[]", b"123"]:
            s, b = self.req("POST", "/_test/import", raw_body=raw)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), raw)
        self.assertEqual(self.export()["data"], before)


if __name__ == "__main__":
    unittest.main()
