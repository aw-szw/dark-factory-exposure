import threading
import unittest

from tests.helpers import Harness


class BaseCase(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()
        self.reset()

    def tearDown(self):
        self.h.stop()

    def reset(self, teams=None, deployments=None, tokens=None):
        return self.h.reset(teams=teams, deployments=deployments, tokens=tokens)

    def release(self, pkg, ver, day=0, key=None, token="feed-one"):
        if key is None:
            key = "rel-%s-%s-%s" % (pkg, ver, day)
        return self.h.request(
            "POST",
            "/releases",
            body={"package": pkg, "version": ver, "day": day},
            token=token,
            idem=key,
        )

    def advisory(self, adv_id, pkg, ranges, sev=75, like=120, day=0, key=None):
        if key is None:
            key = "adv-" + adv_id
        return self.h.request(
            "POST",
            "/advisories",
            body={
                "advisory_id": adv_id,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": like,
                "day": day,
            },
            token="feed-one",
            idem=key,
        )

    def scan(self, dep, packages, day, key=None):
        if key is None:
            key = "scan-%s-%s-%s" % (dep, day, len(packages))
        return self.h.request(
            "POST",
            "/deployments/%s/scans" % dep,
            body={"day": day, "packages": packages},
            token="scan-one",
            idem=key,
        )

    def change(self, dep, day, key=None, **kwargs):
        if key is None:
            key = "chg-%s-%s-%s" % (dep, day, repr(sorted(kwargs.items())))
        body = {"day": day}
        body.update(kwargs)
        return self.h.request(
            "POST",
            "/deployments/%s/changes" % dep,
            body=body,
            token="ops-one",
            idem=key,
        )

    def plan(self, day, slots, key=None):
        if key is None:
            key = "plan-%s-%s" % (day, slots)
        return self.h.request(
            "POST", "/plans", body={"day": day, "slots": slots}, token="ops-one", idem=key
        )


class TestHealthResetValidation(BaseCase):
    def test_health(self):
        s, b = self.h.request("GET", "/health")
        self.assertEqual(s, 200)

    def test_reset_validation_and_atomicity(self):
        self.release("libz", "1.0.0")
        bad_bodies = [
            {},
            {"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "a", "ops_token": "c"},
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t9", "criticality": 1, "windows": [0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0, 0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [7]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
                "extra": 1,
            },
            {
                "teams": [{"team_id": "t1", "token": "x", "extra": 1}],
                "deployments": [],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "x"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": []}
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "bad id", "token": "x"}],
                "deployments": [],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
        ]
        for body in bad_bodies:
            s, b = self.h.request("POST", "/_test/reset", body=body)
            self.assertEqual(s, 422, body)
            self.assertEqual(b["error"]["code"], "validation_failed")
        # prior state preserved: original release still exists under old token
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(s, 200)
        s, b = self.release("libz", "1.0.0", key="after-bad")
        self.assertEqual(s, 409)
        self.assertEqual(b["error"]["code"], "already_released")
        s, b = self.h.request("POST", "/_test/reset", raw_body=b"{nope")
        self.assertEqual(s, 422)

    def test_reset_clears_all_and_day_zero(self):
        self.release("libz", "1.0.0", day=5)
        self.reset()
        s, b = self.release("libz", "1.0.0", day=0)
        self.assertEqual(s, 201)
        self.assertEqual(b["release"]["day"], 0)


class TestPrecedenceAndAuth(BaseCase):
    def test_auth_and_role_matrix(self):
        s, b = self.h.request("GET", "/summary")
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        s, b = self.h.request("GET", "/summary", token="nope")
        self.assertEqual(s, 401)
        s, b = self.h.request("GET", "/summary", token="invalid")
        self.assertEqual(s, 401)
        s, b = self.h.request("GET", "/summary", token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(s, 200)
        # team cannot do ops / feed / scanner calls
        for method, path, body in [
            ("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}),
            ("POST", "/plans", {"day": 0, "slots": 0}),
            ("GET", "/summary", None),
            ("GET", "/advisories/A1", None),
        ]:
            s, b = self.h.request(method, path, body=body, token="team-one", idem="k1")
            self.assertEqual((s, b["error"]["code"]), (403, "forbidden"), path)
            s, b = self.h.request(method, path, body=body, token="scan-one", idem="k1")
            self.assertEqual((s, b["error"]["code"]), (403, "forbidden"), path)

    def test_permission_before_path(self):
        s, b = self.h.request(
            "POST", "/deployments/missing/scans", body={}, token="team-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.h.request(
            "POST", "/deployments/missing/scans", body={}, token="scan-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.h.request(
            "POST", "/advisories/missing/exploited", body={}, token="feed-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))

    def test_team_deployment_isolation(self):
        self.reset(
            teams=[
                {"team_id": "t1", "token": "team-one"},
                {"team_id": "t2", "token": "team-two"},
            ],
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0]},
            ],
        )
        s, b = self.h.request("GET", "/deployments/d2", token="team-one")
        self.assertEqual(s, 404)
        s, b = self.h.request("GET", "/deployments/d2", token="team-two")
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/deployments/d2", token="ops-one")
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/exposures?deployment_id=d2", token="team-one")
        self.assertEqual(s, 404)
        s, b = self.h.request("GET", "/exposures?deployment_id=d2", token="team-two")
        self.assertEqual(s, 200)

    def test_path_id_before_body(self):
        s, b = self.h.request(
            "POST", "/deployments/nope/scans", raw_body=b"not json", token="scan-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.h.request(
            "POST", "/deployments/nope/changes", raw_body=b"not json", token="ops-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.h.request(
            "POST", "/deployments/d1/changes", raw_body=b"not json", token="ops-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.h.request(
            "POST", "/advisories/nope/exploited", raw_body=b"not json", token="feed-one", idem="k"
        )
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        self.release("libz", "1.0.0")
        s, b = self.h.request(
            "POST", "/deployments/d1/scans", body={"day": 0, "packages": [{"package": "bad P", "version": "1.0.0"}]},
            token="scan-one",
            idem="k",
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.h.request(
            "POST", "/deployments/nope/scans",
            body={"day": 0, "packages": [{"package": "bad P", "version": "1.0.0"}]},
            token="scan-one",
            idem="k",
        )
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))

    def test_body_before_idempotency_replay(self):
        s, _ = self.release("libz", "1.0.0", key="same")
        self.assertEqual(s, 201)
        s, b = self.h.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0, "x": 1},
            token="feed-one", idem="same",
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        # validation failure with a fresh key is not recorded
        s, b = self.h.request(
            "POST", "/releases", body={"package": "libz", "version": "2.0.0", "day": 0, "x": 1},
            token="feed-one", idem="fresh",
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.release("libz", "2.0.0", key="fresh")
        self.assertEqual(s, 201)

    def test_idempotency_reuse_and_replay_before_stale(self):
        s, _ = self.release("libz", "1.0.0", day=5, key="k1")
        self.assertEqual(s, 201)
        # same key different body or path -> 409 reuse
        s, b = self.release("libz", "2.0.0", day=5, key="k1")
        self.assertEqual((s, b["error"]["code"]), (409, "idempotency_key_reuse"))
        s, b = self.h.request(
            "POST", "/advisories",
            body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 5},
            token="feed-one", idem="k1",
        )
        self.assertEqual((s, b["error"]["code"]), (409, "idempotency_key_reuse"))
        # advance day
        s, _ = self.release("libq", "1.0.0", day=10, key="k2")
        self.assertEqual(s, 201)
        # replay earlier request returns original despite stale day
        s, b = self.release("libz", "1.0.0", day=5, key="k1")
        self.assertEqual(s, 201)
        self.assertEqual(b["release"]["version"], "1.0.0")
        # stale_time with new key is recorded and replayed
        s, b = self.release("libz", "3.0.0", day=5, key="stale1")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        s, b = self.release("libz", "3.0.0", day=5, key="stale1")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        # eventually replay still stale refusal after day 10
        s, b = self.release("libz", "3.0.0", day=5, key="stale1")
        self.assertEqual(s, 409)
        # different body with stale key -> reuse not recomputed
        s, b = self.release("libz", "4.0.0", day=5, key="stale1")
        self.assertEqual((s, b["error"]["code"]), (409, "idempotency_key_reuse"))

    def test_missing_and_invalid_idem_header(self):
        for key in [None, "", "x" * 201]:
            s, b = self.h.request(
                "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0},
                token="feed-one", idem=key,
            )
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.release("libz", "1.0.0", key="x" * 200)
        self.assertEqual(s, 201)


class TestValidationStrictness(BaseCase):
    def test_version_and_range_edges(self):
        valid = ["0.0.0", "1.2.3", "999999999.999999999.999999999", "1.10.0"]
        for i, v in enumerate(valid):
            s, b = self.release("p%d" % i, v)
            self.assertEqual(s, 201, v)
        invalid = ["01.0.0", "1.02.0", "1.0.03", "1000000000.0.0", "1.2", "1.2.3.4", "1.2.3-rc1", " 1.2.3", "1.2.3 "]
        for v in invalid:
            s, b = self.release("pbad", v, key="bad-" + v)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), v)
        # numeric comparison release/advisory/enumeration
        self.release("libz", "1.9.0")
        self.release("libz", "1.10.0")
        s, _ = self.scan("d1", [{"package": "libz", "version": "1.9.0"}], 0)
        self.assertEqual(s, 200)
        # opened at day0 severity 100 -> fix_by 7
        s, _ = self.advisory(
            "A1", "libz", [{"introduced": "1.9.0", "fixed": "1.10.0"}], sev=100, day=0
        )
        self.assertEqual(s, 201)
        s, b = self.h.request("GET", "/exposures", token="ops-one")
        self.assertEqual(len(b["exposures"]), 1)
        # v == introduced inside, v == fixed outside (1.10.0 not exposed)
        s, b = self.advisory(
            "A2", "libz", [{"introduced": "1.10.0", "fixed": None}], sev=10, day=0
        )
        self.assertEqual(s, 201)
        s, b = self.h.request("GET", "/exposures", token="ops-one")
        self.assertEqual([e["advisory_id"] for e in b["exposures"]], ["A1"])

    def test_trailing_newline_rejected(self):
        bad_releases = [("libv", "1.2.3\n"), ("libv\n", "1.2.3"), ("libv", "1.2.3\r")]
        for i, (pkg, ver) in enumerate(bad_releases):
            s, b = self.h.request(
                "POST",
                "/releases",
                body={"package": pkg, "version": ver, "day": 0},
                token="feed-one",
                idem="nl-rel-%d" % i,
            )
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), (pkg, ver))
        for i, (payload, field, value) in enumerate(
            [
                ({"advisory_id": "A1\n"}, "advisory_id", "A1\n"),
                ({"advisory_id": "A1\r"}, "advisory_id", "A1\r"),
                ({"package": "libv\n"}, "package", "libv\n"),
            ]
        ):
            body = {
                "advisory_id": "A1",
                "package": "libv",
                "ranges": [{"introduced": None, "fixed": None}],
                "severity": 50,
                "likelihood": 50,
                "day": 0,
            }
            body.update(payload)
            s, b = self.h.request("POST", "/advisories", body=body, token="feed-one", idem="nl-adv-%d" % i)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), value)
        for path in [
            "/exposures?limit=10%0A",
            "/exposures?after=d1/A1%0A",
            "/exposures?after=d1%0A/A1",
            "/exposures?deployment_id=d1%0A",
        ]:
            s, b = self.h.request("GET", path, token="ops-one")
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), path)
        reset_base = {
            "teams": [{"team_id": "t1", "token": "team-one"}],
            "deployments": [],
            "feed_token": "feed-one",
            "scanner_token": "scan-one",
            "ops_token": "ops-one",
        }
        reset_bad_cases = [
            {"teams": [{"team_id": "t1\n", "token": "team-one"}]},
            {"teams": [{"team_id": "t1", "token": "team-one\n"}]},
            {"feed_token": "feed-one\n"},
            {"scanner_token": "scan-one\r"},
            {"ops_token": "ops-one\x00"},
        ]
        for i, patch in enumerate(reset_bad_cases):
            body = dict(reset_base)
            body.update(patch)
            s, b = self.h.request("POST", "/_test/reset", body=body)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), i)
        s, b = self.h.request(
            "POST",
            "/tokens",
            body={"role": "feed", "token": "feed-new\n", "day": 0},
            token="ops-one",
            idem="nl-new-token",
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.h.service.handle(
            "POST",
            "/releases",
            {"authorization": "Bearer feed-one", "idempotency-key": "key\n"},
            "",
            b'{"package":"libv","version":"1.2.3","day":0}',
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.h.service.handle(
            "POST",
            "/releases",
            {"authorization": "Bearer feed-one\x7f", "idempotency-key": "key-ok"},
            "",
            b'{"package":"libv","version":"1.2.3","day":0}',
        )
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))

    def test_range_validation(self):
        cases = [
            [],
            [{"introduced": "1.0.0"}],
            [{"fixed": "1.0.0"}],
            [{"introduced": "1.0.0", "fixed": "1.0.0"}],
            [{"introduced": "2.0.0", "fixed": "1.0.0"}],
            [{"introduced": None, "fixed": None, "x": 1}],
            [{"introduced": None, "fixed": None}] * 11,
        ]
        for i, ranges in enumerate(cases):
            s, b = self.advisory("B%d" % i, "libz", ranges)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), ranges)
        s, b = self.advisory("OK", "libz", [{"introduced": None, "fixed": None}])
        self.assertEqual(s, 201)

    def test_scalar_types_and_unknown_fields(self):
        bad_bodies = [
            {"package": "libz", "version": "1.0.0", "day": True},
            {"package": "libz", "version": "1.0.0", "day": 1.0},
            {"package": "libz", "version": "1.0.0", "day": "1"},
            {"package": "libz", "version": "1.0.0", "day": -1},
            {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
            {"package": "Libz", "version": "1.0.0", "day": 0},
            {"package": "-libz", "version": "1.0.0", "day": 0},
            {"package": "lib z", "version": "1.0.0", "day": 0},
            {"package": "a" * 65, "version": "1.0.0", "day": 0},
        ]
        for i, body in enumerate(bad_bodies):
            s, b = self.h.request("POST", "/releases", body=body, token="feed-one", idem="b%d" % i)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        self.release("libz", "1.0.0")
        adv_bad = [
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": True, "likelihood": 100, "day": 0},
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 101, "likelihood": 100, "day": 0},
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 1001, "day": 0},
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": -1, "day": 0},
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 500.0, "day": 0},
            {"advisory_id": "bad id", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 100, "day": 0},
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 100, "day": 0, "extra": 0},
        ]
        for i, body in enumerate(adv_bad):
            s, b = self.h.request("POST", "/advisories", body=body, token="feed-one", idem="ab%d" % i)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        # malformed / NaN
        for raw in [b"", b"{", b"{}{}", b'{"day": NaN}', b"\xff"]:
            s, b = self.h.request("POST", "/releases", raw_body=raw, token="feed-one", idem="raw")
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), raw)

    def test_scan_body_validation(self):
        self.release("libz", "1.0.0")
        self.release("libq", "1.0.0")
        cases = [
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]},
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]},
            {"day": 0, "packages": "nope"},
            {"day": 0},
            {"packages": []},
            {"day": 0, "packages": [], "x": 1},
        ]
        for i, body in enumerate(cases):
            s, b = self.h.request("POST", "/deployments/d1/scans", body=body, token="scan-one", idem="sv%d" % i)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        # unreleased -> 409, changes nothing
        s, b = self.scan("d1", [{"package": "libz", "version": "2.0.0"}], 0, key="ur")
        self.assertEqual((s, b["error"]["code"]), (409, "unknown_release"))
        s, b = self.h.request("GET", "/deployments/d1", token="ops-one")
        self.assertEqual(b["deployment"]["packages"], [])
        self.assertIsNone(b["deployment"]["last_scan_day"])
        # empty scan allowed
        s, b = self.scan("d1", [], 0, key="empty")
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"]["packages"], [])
        self.assertEqual(b["deployment"]["last_scan_day"], 0)

    def test_change_body_validation(self):
        cases = [
            {"day": 0},
            {"day": 0, "criticality": 0},
            {"day": 0, "criticality": 6},
            {"day": 0, "criticality": True},
            {"day": 0, "windows": []},
            {"day": 0, "windows": [1, 1]},
            {"day": 0, "windows": [8]},
            {"day": 0, "criticality": 2, "x": 1},
            {"criticality": 2},
        ]
        for i, body in enumerate(cases):
            s, b = self.h.request("POST", "/deployments/d1/changes", body=body, token="ops-one", idem="cb%d" % i)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        s, b = self.change("d1", 0, criticality=5)
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"]["criticality"], 5)
        self.assertEqual(b["deployment"]["windows"], [0, 3])


class TestExposureLifecycleAndSummary(BaseCase):
    def test_lifecycle_pagination_summary(self):
        self.reset(
            teams=[
                {"team_id": "t1", "token": "team-one"},
                {"team_id": "t2", "token": "team-two"},
            ],
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [1]},
            ],
        )
        for pkg, ver in [
            ("libz", "1.0.0"),
            ("libz", "1.1.0"),
            ("libz", "1.2.0"),
            ("libq", "1.0.0"),
        ]:
            self.assertEqual(self.release(pkg, ver, day=0)[0], 201)
        self.assertEqual(self.scan("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}], 0)[0], 200)
        self.assertEqual(self.scan("d2", [{"package": "libz", "version": "1.0.0"}], 0)[0], 200)
        s, b = self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=75, like=120, day=3)
        self.assertEqual(s, 201)
        s, b = self.h.request("GET", "/exposures", token="ops-one")
        self.assertEqual(s, 200)
        self.assertFalse(b["has_more"])
        exps = b["exposures"]
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in exps], [("d1", "A1"), ("d2", "A1")])
        self.assertEqual(exps[0], {
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
            "package": "libz", "version": "1.0.0", "opened_day": 3, "fix_by": 33,
            "exploited": False, "overdue": False, "accepted_until": None, "via": ["libz"],
        })
        # team isolation
        s, b = self.h.request("GET", "/exposures", token="team-one")
        self.assertEqual([e["deployment_id"] for e in b["exposures"]], ["d1"])
        s, b = self.h.request("GET", "/exposures", token="team-two")
        self.assertEqual([e["deployment_id"] for e in b["exposures"]], ["d2"])
        # deployment filter
        s, b = self.h.request("GET", "/exposures?deployment_id=d1", token="team-two")
        self.assertEqual(s, 404)
        s, b = self.h.request("GET", "/exposures?deployment_id=nope", token="ops-one")
        self.assertEqual(s, 404)
        s, b = self.h.request("GET", "/exposures?deployment_id=d1", token="ops-one")
        self.assertEqual([e["deployment_id"] for e in b["exposures"]], ["d1"])
        # pagination
        s, b = self.h.request("GET", "/exposures?limit=1", token="ops-one")
        self.assertEqual([e["deployment_id"] for e in b["exposures"]], ["d1"])
        self.assertTrue(b["has_more"])
        s, b = self.h.request("GET", "/exposures?limit=1&after=d1/A1", token="ops-one")
        self.assertEqual([e["deployment_id"] for e in b["exposures"]], ["d2"])
        self.assertFalse(b["has_more"])
        s, b = self.h.request("GET", "/exposures?after=d2/A1", token="ops-one")
        self.assertEqual(b["exposures"], [])
        self.assertFalse(b["has_more"])
        s, b = self.h.request("GET", "/exposures?after=d0/A0", token="ops-one")
        self.assertEqual(len(b["exposures"]), 2)
        # invalid query params
        for q in [
            "limit=0", "limit=501", "limit=-1", "limit=1.0", "limit=01", "limit=abc",
            "after=bad", "after=a/b/c", "after=bad%20id/x", "after=/x", "after=x/",
            "foo=1", "limit=1&limit=2", "limit=", "after=",
        ]:
            s, b = self.h.request("GET", "/exposures?" + q, token="ops-one")
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), q)
        # version update while still exposed preserves opened/fix_by
        s, b = self.scan("d1", [{"package": "libz", "version": "1.1.0"}, {"package": "libq", "version": "1.0.0"}], 4)
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/exposures?deployment_id=d1", token="ops-one")
        e = b["exposures"][0]
        self.assertEqual((e["version"], e["opened_day"], e["fix_by"]), ("1.1.0", 3, 33))
        # close
        s, b = self.scan("d1", [{"package": "libz", "version": "1.2.0"}, {"package": "libq", "version": "1.0.0"}], 5)
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/exposures?deployment_id=d1", token="ops-one")
        self.assertEqual(b["exposures"], [])
        # reopen new exposure with new opened_day/fix_by
        s, b = self.scan("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}], 6)
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/exposures?deployment_id=d1", token="ops-one")
        e = b["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (6, 36))
        # exploit
        s, b = self.h.request("POST", "/advisories/A1/exploited", body={"day": 9}, token="feed-one", idem="exp-1")
        self.assertEqual(s, 200)
        self.assertEqual(b["advisory"]["exploited_day"], 9)
        s, b = self.advisory_get("A1")
        self.assertEqual(s, 200)
        self.assertEqual(b["advisory"]["exploited_day"], 9)
        s, b = self.h.request("POST", "/advisories/A1/exploited", body={"day": 9}, token="feed-one", idem="exp-2")
        self.assertEqual((s, b["error"]["code"]), (409, "already_exploited"))
        # summary as of day9
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b, {
            "day": 9, "open_exposures": 2, "overdue": 0,
            "exploited_open": 2, "risk": 3 * 75 * 10 + 2 * 75 * 10,
        })
        # criticality change updates weight but not fix_by
        s, b = self.change("d1", 10, criticality=5)
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/exposures?deployment_id=d1", token="ops-one")
        self.assertEqual((b["exposures"][0]["opened_day"], b["exposures"][0]["fix_by"]), (6, 36))
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b["risk"], 5 * 75 * 10 + 2 * 75 * 10)
        # day 37 overdue both (fix_by 36 and 33)
        s, _ = self.scan("d2", [{"package": "libz", "version": "1.0.0"}], 37)
        self.assertEqual(s, 200)
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b["day"], 37)
        self.assertEqual(b["overdue"], 2)
        self.assertEqual(b["risk"], 5 * 75 * 10 * 5 + 2 * 75 * 10 * 5)
        s, b = self.h.request("GET", "/exposures", token="ops-one")
        self.assertTrue(all(e["overdue"] for e in b["exposures"]))

    def advisory_get(self, adv_id):
        return self.h.request("GET", "/advisories/" + adv_id, token="ops-one")

    def test_sla_boundaries_and_zero_severity(self):
        self.reset(
            deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}]
        )
        severities = [0, 39, 40, 69, 70, 89, 90, 100]
        expected_fix = [185, 185, 95, 95, 35, 35, 12, 12]
        packages = []
        for i, sev in enumerate(severities):
            pkg = "p%d" % i
            self.assertEqual(self.release(pkg, "1.0.0", day=0)[0], 201)
            packages.append({"package": pkg, "version": "1.0.0"})
        self.assertEqual(self.scan("d1", packages, 0)[0], 200)
        for i, sev in enumerate(severities):
            s, b = self.advisory("A%d" % i, "p%d" % i, [{"introduced": None, "fixed": None}], sev=sev, like=0, day=5)
            self.assertEqual(s, 201)
        s, b = self.h.request("GET", "/exposures?limit=500", token="ops-one")
        self.assertEqual(len(b["exposures"]), 8)
        by_adv = {e["advisory_id"]: e for e in b["exposures"]}
        for i, fix in enumerate(expected_fix):
            self.assertEqual(by_adv["A%d" % i]["fix_by"], fix)
            self.assertEqual(by_adv["A%d" % i]["opened_day"], 5)
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b["open_exposures"], 8)
        self.assertEqual(b["overdue"], 0)
        self.assertEqual(b["risk"], 3 * sum(severities))
        # fix_by boundary: day == fix_by not overdue, day == fix_by+1 overdue
        s, _ = self.release("tick", "1.0.0", day=12)
        self.assertEqual(s, 201)
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b["overdue"], 0)
        s, b = self.h.request("GET", "/exposures", token="ops-one")
        a7 = [e for e in b["exposures"] if e["advisory_id"] == "A7"][0]
        self.assertFalse(a7["overdue"])
        # move to day 13 -> A7 overdue; A6 fix_by 12 also overdue at 13
        s, _ = self.release("tick", "2.0.0", day=13)
        self.assertEqual(s, 201)
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b["overdue"], 2)
        expected = 0
        for i, sev in enumerate(severities):
            mult = 5 if 13 > expected_fix[i] else 1
            expected += 3 * sev * mult
        self.assertEqual(b["risk"], expected)


class TestTokens(BaseCase):
    def test_rotation_and_idempotency_scope(self):
        self.reset()
        # feed publishes before rotation with key k-feed
        s, first = self.release("libz", "1.0.0", day=0, key="k-feed")
        self.assertEqual(s, 201)
        # rotate feed
        s, b = self.h.request(
            "POST", "/tokens", body={"role": "feed", "token": "feed-two", "day": 1},
            token="ops-one", idem="rot-feed",
        )
        self.assertEqual((s, b), (200, {"token": {"role": "feed", "day": 1}}))
        self.assertNotIn("token", b["token"])
        s, b = self.h.request("POST", "/releases", body={"package": "libz", "version": "2.0.0", "day": 1}, token="feed-one", idem="old-feed")
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        # replay pre-rotation key with new token
        s, b = self.release("libz", "1.0.0", day=0, key="k-feed", token="feed-two")
        self.assertEqual(s, 201)
        self.assertEqual(b, first)
        # replay token rotation itself with new ops token / same key
        s, b = self.h.request(
            "POST", "/tokens", body={"role": "feed", "token": "feed-two", "day": 1},
            token="ops-one", idem="rot-feed",
        )
        self.assertEqual(s, 200)
        # token history taken
        for tok in ("feed-one", "feed-two", "ops-one", "scan-one", "team-one"):
            s, b = self.h.request(
                "POST", "/tokens", body={"role": "feed", "token": tok, "day": 1},
                token="ops-one", idem="take-" + tok,
            )
            self.assertEqual((s, b["error"]["code"]), (409, "token_taken"), tok)
        # scanner rotation
        self.release("libq", "1.0.0", day=1, token="feed-two")
        s, scan_first = self.scan("d1", [{"package": "libq", "version": "1.0.0"}], 2, key="k-scan")
        self.assertEqual(s, 200)
        s, b = self.h.request(
            "POST", "/tokens", body={"role": "scanner", "token": "scan-two", "day": 2},
            token="ops-one", idem="rot-scan",
        )
        self.assertEqual((s, b), (200, {"token": {"role": "scanner", "day": 2}}))
        s, b = self.h.request("POST", "/deployments/d1/scans", body={"day": 2, "packages": []}, token="scan-one", idem="old-scan")
        self.assertEqual(s, 401)
        s, b = self.h.request(
            "POST", "/deployments/d1/scans", body={"day": 2, "packages": [{"package": "libq", "version": "1.0.0"}]},
            token="scan-two", idem="k-scan",
        )
        self.assertEqual(s, 200)
        self.assertEqual(b, scan_first)
        # new scanner token works for new key
        s, b = self.h.request(
            "POST", "/deployments/d1/scans", body={"day": 3, "packages": []},
            token="scan-two", idem="new-scan",
        )
        self.assertEqual(s, 200)
        # team rotation
        s, b = self.h.request(
            "POST", "/tokens", body={"team_id": "t1", "token": "team-two", "day": 3},
            token="ops-one", idem="rot-team",
        )
        self.assertEqual((s, b), (200, {"token": {"team_id": "t1", "day": 3}}))
        s, b = self.h.request("GET", "/deployments/d1", token="team-one")
        self.assertEqual(s, 401)
        s, b = self.h.request("GET", "/deployments/d1", token="team-two")
        self.assertEqual(s, 200)

    def test_token_validation(self):
        cases = [
            {"role": "feed", "team_id": "t1", "token": "x", "day": 0},
            {"token": "x", "day": 0},
            {"role": "ops", "token": "x", "day": 0},
            {"role": "feed", "token": "x", "day": True},
            {"role": "feed", "token": "", "day": 0},
            {"team_id": "t9", "token": "x", "day": 0},  # unknown team -> 404
            {"team_id": "bad id", "token": "x", "day": 0},
            {"role": "feed", "token": "x", "day": 0, "extra": 1},
            {"team_id": "t1", "token": "x", "day": 0, "extra": 1},
        ]
        for i, body in enumerate(cases):
            s, b = self.h.request("POST", "/tokens", body=body, token="ops-one", idem="tv%d" % i)
            if body.get("team_id") == "t9":
                self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
            else:
                self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        # highest day not advanced by failed token requests
        s, b = self.h.request("POST", "/tokens", body={"role": "feed", "token": "feed-new", "day": 0}, token="ops-one", idem="tv-ok")
        self.assertEqual(s, 200)
        # no token value in response
        self.assertNotIn("feed-new", str(b))


class TestIdempotencyRefusals(BaseCase):
    def test_refusals_replayed_and_recorded(self):
        # unknown_release refusal
        s, b = self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 5, key="scan-unknown")
        self.assertEqual((s, b["error"]["code"]), (409, "unknown_release"))
        # highest day did not advance on refusal
        s, b = self.h.request("GET", "/summary", token="ops-one")
        self.assertEqual(b["day"], 0)
        self.release("libz", "1.0.0", day=5)
        # replay original refusal even though release now exists
        s, b = self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 5, key="scan-unknown")
        self.assertEqual((s, b["error"]["code"]), (409, "unknown_release"))
        # new key now succeeds
        s, b = self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 5, key="scan-new")
        self.assertEqual(s, 200)
        # advisory / plan refusal
        s, b = self.advisory("A1", "libz", [{"introduced": None, "fixed": None}], sev=10, day=5)
        self.assertEqual(s, 201)
        s, plan_first = self.plan(5, 1, key="plan-first")
        self.assertEqual(s, 201)
        s, b = self.plan(5, 1, key="plan-dup")
        self.assertEqual((s, b["error"]["code"]), (409, "already_planned"))
        # advance to day 10
        s, _ = self.release("libq", "1.0.0", day=10)
        self.assertEqual(s, 201)
        # replay duplicate plan refusal still 409 already_planned, not stale_time
        s, b = self.plan(5, 1, key="plan-dup")
        self.assertEqual((s, b["error"]["code"]), (409, "already_planned"))
        # new key for day5 is stale_time (stale check before state already_planned)
        s, b = self.plan(5, 1, key="plan-stale")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        # replay accepted plan after day advanced returns 201 original body
        s, b = self.plan(5, 1, key="plan-first")
        self.assertEqual(s, 201)
        self.assertEqual(b, plan_first)
        # replay stale refusal
        s, b = self.plan(5, 1, key="plan-stale")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        # different body with stale key -> reuse
        s, b = self.plan(5, 2, key="plan-stale")
        self.assertEqual((s, b["error"]["code"]), (409, "idempotency_key_reuse"))
        # replay unknown_release after day advanced
        s, b = self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 5, key="scan-unknown")
        self.assertEqual((s, b["error"]["code"]), (409, "unknown_release"))
        # missing/invalid key is 422 and not recorded; then valid key works
        s, b = self.h.request("POST", "/releases", body={"package": "z", "version": "1.0.0", "day": 10}, token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.release("z", "1.0.0", day=10, key="z-ok")
        self.assertEqual(s, 201)

    def test_keys_scoped_to_caller(self):
        # Same key used by feed and scanner and ops on different operations
        s, _ = self.release("libz", "1.0.0", day=0, key="shared")
        self.assertEqual(s, 201)
        s, _ = self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0, key="shared")
        self.assertEqual(s, 200)
        s, _ = self.plan(0, 0, key="shared")
        self.assertEqual(s, 201)
        # ops and feed token rotation: keys scoped caller not token
        s, _ = self.h.request(
            "POST", "/advisories", body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 1},
            token="feed-one", idem="shared-adv",
        )
        self.assertEqual(s, 201)


class TestPlansApi(BaseCase):
    def test_plan_invariants_and_no_state_mutation(self):
        self.reset(
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0]},
            ]
        )
        for pkg, ver in [
            ("libq", "1.0.0"), ("libq", "1.1.0"),
            ("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"), ("libz", "2.0.0"),
        ]:
            self.assertEqual(self.release(pkg, ver, day=0)[0], 201)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}], 0)
        self.scan("d2", [{"package": "libz", "version": "1.0.0"}], 0)
        self.scan("d3", [{"package": "libz", "version": "1.0.0"}], 0)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=100, like=100, day=0)
        self.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=90, like=100, day=0)
        self.advisory("A3", "libq", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=10, like=100, day=0)
        self.advisory("A4", "libz", [{"introduced": "2.0.0", "fixed": None}], sev=100, like=100, day=0)
        before_exposures = self.h.request("GET", "/exposures?limit=500", token="ops-one")[1]
        before_deps = [self.h.request("GET", "/deployments/%s" % d, token="ops-one")[1] for d in ("d1", "d2", "d3")]
        s, b = self.plan(0, 100, key="p0")
        self.assertEqual(s, 201)
        upgrades = b["plan"]["upgrades"]
        pairs = {(u["deployment_id"], u["package"]) for u in upgrades}
        self.assertEqual(pairs, {("d1", "libz"), ("d1", "libq"), ("d3", "libz")})
        self.assertEqual(len(upgrades), len(pairs))
        # validate every upgrade
        releases = {("libq", "1.0.0"), ("libq", "1.1.0"), ("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"), ("libz", "2.0.0")}
        for u in upgrades:
            self.assertIn((u["package"], u["version"]), releases)
        # d1 libz must not choose 2.0.0 trap if choosing 1.2.0 closes both; all choices must close >=1
        d1z = [u for u in upgrades if u["deployment_id"] == "d1" and u["package"] == "libz"][0]
        self.assertEqual(d1z["version"], "1.2.0")
        # INV-1 exposure state unchanged
        after_exposures = self.h.request("GET", "/exposures?limit=500", token="ops-one")[1]
        self.assertEqual(before_exposures, after_exposures)
        after_deps = [self.h.request("GET", "/deployments/%s" % d, token="ops-one")[1] for d in ("d1", "d2", "d3")]
        self.assertEqual(before_deps, after_deps)
        # duplicate plan
        s, b = self.plan(0, 1, key="p0-dup")
        self.assertEqual((s, b["error"]["code"]), (409, "already_planned"))
        # day7 (same weekday) slot 1 selects best single pair
        s, b = self.plan(7, 1, key="p7")
        self.assertEqual(s, 201)
        self.assertEqual(len(b["plan"]["upgrades"]), 1)
        u = b["plan"]["upgrades"][0]
        self.assertEqual((u["deployment_id"], u["package"], u["version"]), ("d1", "libz", "1.2.0"))
        # day8 is Tuesday: d2 eligible (windows [1]), others not
        s, b = self.plan(8, 10, key="p8")
        self.assertEqual(s, 201)
        self.assertEqual([(u["deployment_id"], u["package"]) for u in b["plan"]["upgrades"]], [("d2", "libz")])
        self.assertIn(b["plan"]["upgrades"][0]["version"], ("1.1.0", "1.2.0"))

    def test_plan_slots_zero_multi_bundle_rule4_unfixable_offwindow(self):
        # Multi-advisory bundle beats single higher single weight with slots 1
        self.reset(
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
            ]
        )
        for pkg, ver in [("libq", "1.0.0"), ("libq", "1.1.0"), ("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0")]:
            self.release(pkg, ver, day=0)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)
        self.scan("d2", [{"package": "libq", "version": "1.0.0"}], 0)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=60, like=500, day=0)
        self.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=60, like=500, day=0)
        self.advisory("A3", "libq", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=90, like=500, day=0)
        s, b = self.plan(0, 1, key="bundle")
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])

        # slots 0
        self.reset(
            deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}]
        )
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=100, day=0)
        s, b = self.plan(0, 0, key="zero")
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [])

        # severity 0 closing upgrade still required by Rule 4 while slot remains
        self.reset(
            deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}]
        )
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)
        self.advisory("A0", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=0, day=0)
        self.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=100, day=0)
        s, b = self.plan(0, 10, key="sev0")
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}])

        # unfixable only -> fewer than slots allowed
        self.reset(
            deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}]
        )
        self.release("libz", "1.0.0", day=0)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], sev=100, day=0)
        s, b = self.plan(0, 5, key="unfix")
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [])

        # off-window deployment cannot be planned even if eligible
        self.reset(
            deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2]}]
        )
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.scan("d1", [{"package": "libz", "version": "1.0.0"}], 0)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=100, day=0)
        s, b = self.plan(0, 5, key="offwin")
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [])
        s, b = self.plan(2, 5, key="inwin")
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}])


if __name__ == "__main__":
    unittest.main()
