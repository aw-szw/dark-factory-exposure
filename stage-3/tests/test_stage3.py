import copy
import hashlib
import json
import unittest

from helpers import Harness
from app.policy import PlanningContext, candidate_policy, reference_policy
from app.validation import canonical_json
from app.versions import version_key


def vk(v):
    return version_key("plain", v)


class Stage3Case(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()
        self.h.reset(
            deployments=[
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                }
            ]
        )
        self.n = 0

    def tearDown(self):
        self.h.stop()

    def req(self, method, path, body=None, token="ops-one", idem=None):
        self.n += 1
        if idem is None and method == "POST":
            idem = "k-%d" % self.n
        return self.h.request(method, path, body=body, token=token, idem=idem)

    def release(self, package, version, day=0, ecosystem="plain", requires=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem != "plain":
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return self.req("POST", "/releases", body=body, token="feed-one")


class TestRequiresAndVia(Stage3Case):
    def test_requires_shape_and_validation(self):
        s, b = self.release(
            "api",
            "1.0.0",
            requires=[
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
            ],
        )
        self.assertEqual(s, 201, b)
        self.assertEqual(
            b["release"]["requires"],
            [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        )
        bads = [
            ("bad0", "x"),
            ("api", [{"package": "api", "range": {"introduced": None, "fixed": None}}]),
            ("bad2", [{"package": "libz", "range": {"introduced": None, "fixed": None}}] * 2),
            ("bad3", [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}]),
            ("bad4", [{"package": "libz", "range": {"introduced": "1.0.0"}}]),
            ("bad5", [{"package": "libz", "range": {"introduced": None, "fixed": None}, "x": 1}]),
            ("bad6", [{"package": "Bad Pkg", "range": {"introduced": None, "fixed": None}}]),
        ]
        for pkg, reqs in bads:
            s, b = self.req(
                "POST",
                "/releases",
                body={
                    "package": pkg,
                    "version": "1.0.0",
                    "day": 0,
                    "requires": reqs,
                },
                token="feed-one",
            )
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), reqs)
        too_many = [
            {"package": "p%d" % i, "range": {"introduced": None, "fixed": None}}
            for i in range(11)
        ]
        s, b = self.req(
            "POST",
            "/releases",
            body={
                "package": "many",
                "version": "1.0.0",
                "day": 0,
                "requires": too_many,
            },
            token="feed-one",
        )
        self.assertEqual(s, 422)

    def test_via_topology_and_historical_versions(self):
        self.assertEqual(self.release("libz", "1.0.0")[0], 201)
        self.assertEqual(self.release("libz", "1.1.0")[0], 201)
        self.assertEqual(self.release("libz", "2.0.0")[0], 201)
        self.assertEqual(
            self.release(
                "api",
                "1.0.0",
                requires=[
                    {"package": "libz", "range": {"introduced": None, "fixed": None}}
                ],
            )[0],
            201,
        )
        self.assertEqual(
            self.release(
                "worker",
                "1.0.0",
                requires=[
                    {"package": "libz", "range": {"introduced": None, "fixed": None}}
                ],
            )[0],
            201,
        )
        self.assertEqual(
            self.release(
                "app",
                "1.0.0",
                requires=[
                    {"package": "api", "range": {"introduced": None, "fixed": None}}
                ],
            )[0],
            201,
        )
        s, _ = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "api", "version": "1.0.0"},
                    {"package": "worker", "version": "1.0.0"},
                    {"package": "app", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200)
        s, _ = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201)
        s, b = self.req("GET", "/exposures", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual(b["exposures"][0]["via"], ["app", "worker"])

    def test_rule3_example_and_rule4(self):
        releases = {
            ("plain", "libz"): [(vk(v), v) for v in ("1.0.0", "1.1.0", "2.0.0")],
            ("plain", "api"): [(vk(v), v) for v in ("1.0.0", "2.0.0")],
            ("plain", "worker"): [(vk(v), v) for v in ("1.0.0", "2.0.0")],
        }
        requires = {
            ("plain", "api", vk("1.0.0")): (
                ("libz", [(vk("1.0.0"), vk("1.1.0"))]),
            ),
            ("plain", "api", vk("2.0.0")): (
                ("libz", [(vk("1.1.0"), None)]),
            ),
            ("plain", "worker", vk("1.0.0")): (
                ("libz", [(vk("1.0.0"), vk("1.1.0"))]),
            ),
            ("plain", "worker", vk("2.0.0")): (
                ("libz", [(vk("1.1.0"), vk("2.0.0"))]),
            ),
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {
                    ("plain", "libz"): "1.0.0",
                    ("plain", "api"): "1.0.0",
                    ("plain", "worker"): "1.0.0",
                },
            }
        }
        advisories = {
            "A1": {
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "ranges": [(vk("1.0.0"), vk("1.1.0"))],
                "severity": 50,
                "likelihood": 100,
                "published_day": 0,
                "exploited_day": None,
            }
        }
        exposures = [
            {
                "deployment_id": "d1",
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "version": "1.0.0",
                "opened_day": 0,
                "fix_by": 10,
            }
        ]
        ctx = PlanningContext(
            0, 3, deployments, releases, advisories, exposures, requires=requires
        )
        for policy in (reference_policy, candidate_policy):
            ups = policy(ctx)
            self.assertEqual(
                [(u["package"], u["version"]) for u in ups],
                [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")],
            )
        ctx2 = PlanningContext(
            0, 2, deployments, releases, advisories, exposures, requires=requires
        )
        self.assertEqual(reference_policy(ctx2), [])
        self.assertEqual(candidate_policy(ctx2), [])

    def test_plan_requires_closure_blocks_unsafe_singleton(self):
        for pkg, ver, reqs in [
            ("libz", "1.0.0", None),
            ("libz", "2.0.0", None),
            (
                "api",
                "1.0.0",
                [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            ),
            (
                "api",
                "2.0.0",
                [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": None}}],
            ),
        ]:
            s, b = self.release(pkg, ver, requires=reqs)
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "api", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201, b)
        s, b = self.req("POST", "/plans", body={"day": 3, "slots": 1}, token="ops-one")
        self.assertEqual(s, 201, b)
        self.assertEqual(b["plan"]["upgrades"], [])
        s, b = self.req("POST", "/plans", body={"day": 4, "slots": 2}, token="ops-one")
        self.assertEqual(s, 201, b)
        self.assertEqual(
            [(u["package"], u["version"]) for u in b["plan"]["upgrades"]],
            [("api", "2.0.0"), ("libz", "2.0.0")],
        )

    def test_via_cycle_top_level_and_cross_ecosystem(self):
        for pkg, ver, reqs, eco in [
            ("alpha", "1.0.0", [{"package": "beta", "range": {"introduced": None, "fixed": None}}], "plain"),
            ("beta", "1.0.0", [{"package": "alpha", "range": {"introduced": None, "fixed": None}}], "plain"),
            ("top", "1.0.0", None, "plain"),
            ("flat", "1.0.0", None, "plain"),
            ("solo", "1.0.0", [{"package": "ghost", "range": {"introduced": None, "fixed": None}}], "plain"),
        ]:
            s, b = self.release(pkg, ver, requires=reqs, ecosystem=eco)
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"package": "alpha", "version": "1.0.0"},
                    {"package": "beta", "version": "1.0.0"},
                    {"package": "top", "version": "1.0.0"},
                    {"package": "flat", "version": "1.0.0"},
                    {"package": "solo", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        for i, pkg in enumerate(["alpha", "beta", "top", "flat", "solo"]):
            s, b = self.req(
                "POST",
                "/advisories",
                body={
                    "advisory_id": "A%d" % i,
                    "package": pkg,
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 2,
                },
                token="feed-one",
            )
            self.assertEqual(s, 201, b)
        s, b = self.req("GET", "/exposures", token="ops-one")
        self.assertEqual(s, 200)
        vias = {e["package"]: e["via"] for e in b["exposures"]}
        self.assertEqual(
            vias,
            {"alpha": [], "beta": [], "top": ["top"], "flat": ["flat"], "solo": ["solo"]},
        )

    def test_policy_incoming_and_mutual_requirement_closures(self):
        req = lambda pkg: [{"package": pkg, "range": {"introduced": None, "fixed": None}}]
        releases = {
            ("plain", "libz"): [(vk(v), v) for v in ("1.0.0", "2.0.0")],
            ("plain", "app"): [(vk(v), v) for v in ("1.0.0", "2.0.0")],
        }
        requires = {
            ("plain", "app", vk("1.0.0")): (("libz", [(vk("1.0.0"), vk("2.0.0"))]),),
            ("plain", "app", vk("2.0.0")): (("libz", [(vk("2.0.0"), None)]),),
            ("plain", "libz", vk("1.0.0")): (),
            ("plain", "libz", vk("2.0.0")): (),
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {("plain", "libz"): "1.0.0", ("plain", "app"): "1.0.0"},
            }
        }
        advisories = {
            "A1": {
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "ranges": [(vk("1.0.0"), vk("2.0.0"))],
                "severity": 50,
                "likelihood": 100,
                "published_day": 0,
                "exploited_day": None,
            }
        }
        exposures = [
            {
                "deployment_id": "d1",
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "version": "1.0.0",
                "opened_day": 0,
                "fix_by": 10,
            }
        ]
        for slots, expected in [
            (1, []),
            (2, [("app", "2.0.0"), ("libz", "2.0.0")]),
        ]:
            ctx = PlanningContext(
                0, slots, deployments, releases, advisories, exposures, requires=requires
            )
            for policy in (reference_policy, candidate_policy):
                self.assertEqual(
                    [(u["package"], u["version"]) for u in policy(ctx)], expected
                )
        mutual_releases = {
            ("plain", "liba"): [(vk(v), v) for v in ("1.0.0", "2.0.0")],
            ("plain", "libb"): [(vk(v), v) for v in ("1.0.0", "2.0.0")],
        }
        mutual_requires = {
            ("plain", "liba", vk("1.0.0")): (("libb", [(vk("1.0.0"), vk("2.0.0"))]),),
            ("plain", "liba", vk("2.0.0")): (("libb", [(vk("2.0.0"), None)]),),
            ("plain", "libb", vk("1.0.0")): (("liba", [(vk("1.0.0"), vk("2.0.0"))]),),
            ("plain", "libb", vk("2.0.0")): (("liba", [(vk("2.0.0"), None)]),),
        }
        mutual_deps = {
            "d1": {
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {("plain", "liba"): "1.0.0", ("plain", "libb"): "1.0.0"},
            }
        }
        mutual_adv = {
            "A1": dict(advisories["A1"], package="liba")
        }
        mutual_exp = [
            dict(exposures[0], package="liba")
        ]
        for slots, expected in [
            (1, []),
            (2, [("liba", "2.0.0"), ("libb", "2.0.0")]),
        ]:
            ctx = PlanningContext(
                0,
                slots,
                mutual_deps,
                mutual_releases,
                mutual_adv,
                mutual_exp,
                requires=mutual_requires,
            )
            for policy in (reference_policy, candidate_policy):
                self.assertEqual(
                    [(u["package"], u["version"]) for u in policy(ctx)], expected
                )

    def test_plan_pre_existing_broken_nonupgraded_does_not_block(self):
        for pkg, ver, reqs in [
            ("libz", "1.0.0", None),
            ("libz", "2.0.0", None),
            (
                "app",
                "1.0.0",
                [{"package": "ghost", "range": {"introduced": None, "fixed": None}}],
            ),
        ]:
            s, b = self.release(pkg, ver, requires=reqs)
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "app", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201, b)
        s, b = self.req("POST", "/plans", body={"day": 3, "slots": 1}, token="ops-one")
        self.assertEqual(s, 201, b)
        self.assertEqual(
            [(u["package"], u["version"]) for u in b["plan"]["upgrades"]],
            [("libz", "2.0.0")],
        )


class TestAsOfAndTransfer(Stage3Case):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.release("libz", "1.0.0")[0], 201)
        self.assertEqual(self.release("libz", "1.1.0")[0], 201)
        self.assertEqual(
            self.release(
                "api",
                "1.0.0",
                requires=[
                    {"package": "libz", "range": {"introduced": None, "fixed": None}}
                ],
            )[0],
            201,
        )
        s, _ = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "api", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200)
        s, _ = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 2,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201)
        s, _ = self.req(
            "POST",
            "/deployments/d1/changes",
            body={"day": 3, "criticality": 5},
            token="ops-one",
        )
        self.assertEqual(s, 200)
        s, _ = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 4,
                "packages": [
                    {"package": "libz", "version": "1.1.0"},
                    {"package": "api", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200)

    def test_historical_exposures_summary_deployment(self):
        s, b = self.req("GET", "/exposures?as_of=0", token="ops-one")
        self.assertEqual((s, b["exposures"]), (200, []))
        s, b = self.req("GET", "/exposures?as_of=2", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual(len(b["exposures"]), 1)
        e = b["exposures"][0]
        self.assertEqual(
            (e["advisory_id"], e["version"], e["via"], e["overdue"]), ("A1", "1.0.0", ["api"], False)
        )
        s, b = self.req("GET", "/exposures?as_of=4", token="ops-one")
        self.assertEqual((s, b["exposures"]), (200, []))
        s, b = self.req("GET", "/summary?as_of=2", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual(b["day"], 2)
        self.assertEqual((b["open_exposures"], b["risk"]), (1, b["risk"]))
        s, b3 = self.req("GET", "/summary?as_of=3", token="ops-one")
        self.assertEqual(s, 200)
        self.assertGreater(b3["risk"], b["risk"])
        s, b = self.req("GET", "/deployments/d1?as_of=0", token="team-one")
        self.assertEqual(s, 200)
        self.assertEqual(
            (
                b["deployment"]["packages"],
                b["deployment"]["last_scan_day"],
                b["deployment"]["criticality"],
            ),
            ([], None, 3),
        )
        s, b = self.req("GET", "/deployments/d1?as_of=3", token="team-one")
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"]["criticality"], 5)
        self.assertEqual(b["deployment"]["last_scan_day"], 1)
        self.assertEqual(
            [p["version"] for p in b["deployment"]["packages"]], ["1.0.0", "1.0.0"]
        )
        s, b = self.req("GET", "/deployments/d1?as_of=4", token="team-one")
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"]["last_scan_day"], 4)
        self.assertEqual(
            sorted((p["package"], p["version"]) for p in b["deployment"]["packages"]),
            [("api", "1.0.0"), ("libz", "1.1.0")],
        )
        for path in (
            "/exposures?as_of=-1",
            "/exposures?as_of=01",
            "/exposures?as_of=x",
            "/exposures?as_of=5",
            "/summary?as_of=5",
            "/deployments/d1?as_of=5",
        ):
            s, b = self.req("GET", path, token="ops-one")
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), path)

    def test_stage2_import_closed_exposure_reimports_as_stage3(self):
        data = {
            "highest_day": 3,
            "teams": [{"team_id": "t1"}],
            "tokens": [
                {"token": "tok-ops", "caller": "ops", "current": True, "day": 0},
                {"token": "tok-feed", "caller": "feed", "current": True, "day": 0},
                {"token": "tok-scan", "caller": "scanner", "current": True, "day": 0},
                {"token": "tok-team", "caller": "team:t1", "current": True, "day": 0},
            ],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": [0, 1, 2, 3, 4, 5, 6],
                    "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
                    "last_scan_day": 1,
                }
            ],
            "releases": [
                {
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.0.0",
                    "day": 0,
                    "yanked_day": None,
                }
            ],
            "advisories": [
                {
                    "advisory_id": "A1",
                    "ecosystem": "plain",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "published_day": 0,
                    "exploited_day": None,
                }
            ],
            "scans": [],
            "changes": [],
            "exposures": [
                {
                    "deployment_id": "d1",
                    "advisory_id": "A1",
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.0.0",
                    "opened_day": 1,
                    "fix_by": 91,
                    "closed_day": 2,
                }
            ],
            "plans": [],
            "idempotency": [],
            "freezes": [],
        }
        doc = {
            "format": "exposure-stage2-export",
            "version": 2,
            "checksum": hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest(),
            "data": data,
        }
        s, b = self.req("POST", "/_test/import", body=doc, token="ops-one")
        self.assertEqual((s, b), (204, None))
        s, b = self.req("GET", "/summary?as_of=3", token="tok-ops")
        self.assertEqual((s, b["day"], b["open_exposures"]), (200, 3, 0))
        s, doc3 = self.req("GET", "/_test/export", token="tok-ops")
        self.assertEqual(s, 200)
        self.assertEqual(doc3["data"]["min_as_of"], 3)
        self.assertEqual(doc3["data"]["exposure_versions"], [])
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=doc3, token="ops-one")
        self.assertEqual((s, b), (204, None))
        self.assertEqual(self.req("GET", "/_test/export", token="ops-one")[1]["data"], doc3["data"])

    def test_historical_reopen_and_via_change(self):
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 5,
                "packages": [{"package": "api", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("GET", "/exposures?as_of=5", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual(len(b["exposures"]), 1)
        self.assertEqual((b["exposures"][0]["version"], b["exposures"][0]["via"]), ("1.0.0", ["api"]))
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 6,
                "packages": [{"package": "api", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("GET", "/exposures?as_of=6", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual([(e["version"], e["via"]) for e in b["exposures"]], [("1.0.0", ["api"])])
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 6,
                "packages": [{"package": "libz", "version": "1.0.0"}],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("GET", "/exposures?as_of=6", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual([(e["version"], e["via"]) for e in b["exposures"]], [("1.0.0", ["libz"])])
        s, b = self.req("GET", "/exposures?as_of=4", token="ops-one")
        self.assertEqual((s, b["exposures"]), (200, []))

    def test_as_of_validation_precedence(self):
        s, b = self.req("GET", "/deployments/missing?as_of=bad", token="team-one")
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.req("GET", "/deployments/d1?as_of=bad", token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.req("GET", "/exposures?limit=bad&as_of=bad", token="ops-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))

    def test_stage3_export_import_roundtrip_preserves_history(self):
        s, doc = self.req("GET", "/_test/export", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual((doc["format"], doc["version"]), ("exposure-stage3-export", 3))
        before_exp = self.req("GET", "/exposures?as_of=2", token="ops-one")[1]
        before_dep = self.req("GET", "/deployments/d1?as_of=3", token="team-one")[1]
        self.h.reset()
        s, b = self.req("POST", "/_test/import", body=doc, token="ops-one")
        self.assertEqual((s, b), (204, None))
        self.assertEqual(
            self.req("GET", "/exposures?as_of=2", token="ops-one")[1], before_exp
        )
        self.assertEqual(
            self.req("GET", "/deployments/d1?as_of=3", token="team-one")[1],
            before_dep,
        )
        tampered = copy.deepcopy(doc)
        tampered["data"]["deployment_history"][0]["criticality"] = 2
        s, b = self.req("POST", "/_test/import", body=tampered, token="ops-one")
        self.assertEqual(s, 422)


if __name__ == "__main__":
    unittest.main()
