import copy
import hashlib
import json
import time
import unittest

from helpers import Harness
from app.policy import (
    PlanningContext,
    _DependencyModel,
    candidate_policy,
    reference_policy,
    sla_days,
)
from app.validation import canonical_json
from app.versions import ECOSYSTEMS, version_key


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


def _banded_version(eco, index):
    if eco in ("plain", "wren"):
        return "1.%d.0" % index
    if eco == "heron":
        return "1.%d" % index
    return "1.%d-0" % index


def build_banded_max_scale_doc():
    teams = [{"team_id": "team-%02d" % i} for i in range(20)]
    tokens = [
        {"token": "ops-one", "caller": "ops", "current": True, "day": 0},
        {"token": "feed-one", "caller": "feed", "current": True, "day": 0},
        {"token": "scan-one", "caller": "scanner", "current": True, "day": 0},
    ]
    packages = []
    releases = []
    releases_by_key = {}
    advisories = []
    advisories_by_pkg = {}
    for ei, eco in enumerate(ECOSYSTEMS):
        for pi in range(25):
            pkg = "pkg-%d-%02d" % (ei, pi)
            packages.append((eco, pkg))
            for vi in range(30):
                ver = _banded_version(eco, vi)
                reqs = []
                if pi >= 10:
                    target = "pkg-%d-%02d" % (ei, pi - 10)
                    bound = _banded_version(eco, 15)
                    if vi < 15:
                        reqs.append({"package": target, "range": {"introduced": None, "fixed": bound}})
                    else:
                        reqs.append({"package": target, "range": {"introduced": bound, "fixed": None}})
                releases.append(
                    {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "day": 0,
                        "yanked_day": None,
                        "requires": reqs,
                    }
                )
                releases_by_key[(eco, pkg, ver)] = reqs
    for idx, (eco, pkg) in enumerate(packages):
        advisories_by_pkg[(eco, pkg)] = []
        for ai in range(6):
            hi = _banded_version(eco, 10 + ai * 2)
            severity = 30 + ((idx + ai) % 7) * 11
            commitment = 2 + sla_days(severity)
            aid = "MADV-%03d-%d" % (idx, ai)
            advisories.append(
                {
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": [{"introduced": None, "fixed": hi}],
                    "severity": severity,
                    "likelihood": 100 + ((idx * 37 + ai * 19) % 800),
                    "published_day": 1,
                    "exploited_day": 20 if idx == 0 and ai == 0 else None,
                }
            )
            advisories_by_pkg[(eco, pkg)].append((aid, commitment))
    deployments = []
    history = []
    exposures = []
    history_rows = []
    exposure_versions = []
    exp_id = 0
    for di in range(300):
        dep_id = "dep-%03d" % di
        base_eco = di % 4
        chosen = set()
        dep_packages = []
        for k in range(15):
            eco = ECOSYSTEMS[(base_eco + (k // 5)) % 4]
            ei = ECOSYSTEMS.index(eco)
            leaf_idx = (di + k) % 10
            for p_i in (leaf_idx, leaf_idx + 10):
                pk = (eco, "pkg-%d-%02d" % (ei, p_i))
                if pk not in chosen:
                    chosen.add(pk)
                    dep_packages.append(
                        {"ecosystem": eco, "package": pk[1], "version": _banded_version(eco, 0)}
                    )
        dep_packages.sort(key=lambda item: (item["ecosystem"], item["package"]))
        crit = 5 if di == 0 else (di % 5) + 1
        dep = {
            "deployment_id": dep_id,
            "team_id": "team-%02d" % (di % 20),
            "criticality": crit,
            "windows": [0, 1, 2, 3, 4, 5, 6],
            "packages": dep_packages,
            "last_scan_day": 2,
        }
        deployments.append(dep)
        history_rows.append(
            {
                "deployment_id": dep_id,
                "effective_day": 20,
                "criticality": crit,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": copy.deepcopy(dep_packages),
                "last_scan_day": 2,
            }
        )
        for pkg in dep_packages:
            eco = pkg["ecosystem"]
            key = (eco, pkg["package"])
            for aid, commitment in advisories_by_pkg[key]:
                exp_id += 1
                exposures.append(
                    {
                        "id": exp_id,
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg["package"],
                        "version": pkg["version"],
                        "opened_day": 2,
                        "fix_by": commitment,
                        "closed_day": None,
                    }
                )
                exposure_versions.append(
                    {"exposure_id": exp_id, "effective_day": 20, "version": pkg["version"]}
                )
    data = {
        "highest_day": 20,
        "min_as_of": 20,
        "teams": teams,
        "tokens": tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "scans": [],
        "changes": [],
        "exposures": exposures,
        "plans": [],
        "freezes": [],
        "idempotency": [],
        "deployment_history": history_rows,
        "exposure_versions": exposure_versions,
    }
    doc = {
        "format": "exposure-stage3-export",
        "version": 3,
        "checksum": hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest(),
        "data": data,
    }
    return doc, releases_by_key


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


class TestClosureDedupEdgeCases(Stage3Case):
    def test_paid_slot_dedup_rule4(self):
        self.h.reset(
            teams=[{"team_id": "t1", "token": "team-one"}],
            deployments=[
                {"deployment_id": "dep0", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "dep1", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
        )
        for body in [
            {"ecosystem": "wren", "package": "lib-b", "version": "0.9.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-b", "version": "1.0.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-b", "version": "2.0.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-b", "version": "2.1.0", "day": 0},
            {
                "ecosystem": "wren",
                "package": "app-a",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "lib-b", "range": {"introduced": "0.9.0", "fixed": "2.0.0"}}],
            },
            {
                "ecosystem": "wren",
                "package": "app-a",
                "version": "2.0.0",
                "day": 0,
                "requires": [{"package": "lib-b", "range": {"introduced": "2.0.0", "fixed": None}}],
            },
        ]:
            s, b = self.req("POST", "/releases", body=body, token="feed-one")
            self.assertEqual(s, 201, b)
        for body in [
            {
                "advisory_id": "ADV-B",
                "ecosystem": "wren",
                "package": "lib-b",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.1.0"}],
                "severity": 100,
                "likelihood": 100,
                "day": 1,
            },
            {
                "advisory_id": "ADV-A",
                "ecosystem": "wren",
                "package": "app-a",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 10,
                "likelihood": 10,
                "day": 1,
            },
        ]:
            s, b = self.req("POST", "/advisories", body=body, token="feed-one")
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/dep0/scans",
            body={"day": 1, "packages": [{"ecosystem": "wren", "package": "lib-b", "version": "1.0.0"}]},
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req(
            "POST",
            "/deployments/dep1/scans",
            body={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "app-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib-b", "version": "0.9.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 1, "slots": 2}, token="ops-one")
        self.assertEqual(s, 201, b)
        got = {
            (u["deployment_id"], u["ecosystem"], u["package"], u["version"])
            for u in b["plan"]["upgrades"]
        }
        self.assertEqual(
            got,
            {
                ("dep0", "wren", "lib-b", "2.1.0"),
                ("dep1", "wren", "app-a", "2.0.0"),
                ("dep1", "wren", "lib-b", "2.1.0"),
            },
        )

    def test_diamond_future_incoming_rule4(self):
        self.h.reset(
            deployments=[
                {"deployment_id": "dep0", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
            ]
        )
        for body in [
            {"ecosystem": "wren", "package": "lib-b", "version": "1.0.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-b", "version": "2.0.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-b", "version": "2.1.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-c", "version": "1.0.0", "day": 0},
            {
                "ecosystem": "wren",
                "package": "lib-c",
                "version": "2.0.0",
                "day": 0,
                "requires": [{"package": "lib-b", "range": {"introduced": "2.1.0", "fixed": None}}],
            },
            {"ecosystem": "wren", "package": "app-a", "version": "1.0.0", "day": 0},
            {
                "ecosystem": "wren",
                "package": "app-a",
                "version": "2.0.0",
                "day": 0,
                "requires": [
                    {"package": "lib-b", "range": {"introduced": "2.0.0", "fixed": None}},
                    {"package": "lib-c", "range": {"introduced": "2.0.0", "fixed": None}},
                ],
            },
        ]:
            s, b = self.req("POST", "/releases", body=body, token="feed-one")
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/advisories",
            body={
                "advisory_id": "ADV-DIA",
                "ecosystem": "wren",
                "package": "app-a",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 90,
                "likelihood": 100,
                "day": 1,
            },
            token="feed-one",
        )
        self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/dep0/scans",
            body={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "app-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib-b", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib-c", "version": "1.0.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 1, "slots": 3}, token="ops-one")
        self.assertEqual(s, 201, b)
        got = {
            (u["deployment_id"], u["ecosystem"], u["package"], u["version"])
            for u in b["plan"]["upgrades"]
        }
        self.assertEqual(
            got,
            {
                ("dep0", "wren", "app-a", "2.0.0"),
                ("dep0", "wren", "lib-b", "2.1.0"),
                ("dep0", "wren", "lib-c", "2.0.0"),
            },
        )

    def test_node_limit_non_exhaustive_result_not_cached(self):
        def wvk(v):
            return version_key("wren", v)

        deps = ["lib-0", "lib-1", "lib-2", "lib-3", "lib-4", "lib-5"]
        releases = {
            ("wren", "app-a"): [(wvk("1.0.0"), "1.0.0"), (wvk("2.0.0"), "2.0.0")]
        }
        requires = {}
        for dep in deps:
            releases[("wren", dep)] = [(wvk("1.0.0"), "1.0.0")] + [
                (wvk("2.%d.0" % i), "2.%d.0" % i) for i in range(6)
            ]
        requires[("wren", "app-a", wvk("2.0.0"))] = tuple(
            (dep, ((wvk("2.0.0"), None),)) for dep in deps
        )
        packages = {("wren", "app-a"): "1.0.0"}
        packages.update({("wren", dep): "1.0.0" for dep in deps})
        ctx = PlanningContext(
            1,
            20,
            {
                "dep0": {
                    "criticality": 5,
                    "windows": list(range(7)),
                    "packages": packages,
                    "freezes": [],
                    "frozen": False,
                }
            },
            releases,
            {},
            [],
            yanked=set(),
            requires=requires,
        )
        data = _DependencyModel(ctx).for_dep("dep0")
        capped = {}
        sol = data.solve_closure(
            {},
            {("wren", "app-a"): wvk("2.0.0")},
            set(),
            20,
            node_limit=5,
            status=capped,
        )
        self.assertIsNone(sol)
        self.assertFalse(capped["exhaustive"])
        full = {}
        sol = data.solve_closure(
            {},
            {("wren", "app-a"): wvk("2.0.0")},
            set(),
            20,
            node_limit=20000,
            status=full,
        )
        self.assertIsNotNone(sol)
        self.assertTrue(full["exhaustive"])
        closure, cost = sol
        self.assertEqual(cost, 7)
        self.assertEqual(
            set(closure), {("wren", "app-a")} | {("wren", dep) for dep in deps}
        )

    def test_eval_cache_multi_package_distinct_co_dependency_states(self):
        self.h.reset(
            deployments=[
                {"deployment_id": "dep0", "team_id": "t1", "criticality": 5, "windows": [4]},
                {"deployment_id": "dep1", "team_id": "t1", "criticality": 5, "windows": [4]},
            ]
        )
        for body in [
            {"ecosystem": "wren", "package": "lib-b", "version": "0.9.0", "day": 0},
            {"ecosystem": "wren", "package": "lib-b", "version": "2.0.0", "day": 0},
            {
                "ecosystem": "wren",
                "package": "app-a",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "lib-b", "range": {"introduced": "0.9.0", "fixed": "2.0.0"}}],
            },
            {
                "ecosystem": "wren",
                "package": "app-a",
                "version": "2.0.0",
                "day": 0,
                "requires": [{"package": "lib-b", "range": {"introduced": "2.0.0", "fixed": None}}],
            },
        ]:
            s, b = self.req("POST", "/releases", body=body, token="feed-one")
            self.assertEqual(s, 201, b)
        for body in [
            {
                "advisory_id": "ADV-A",
                "ecosystem": "wren",
                "package": "app-a",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 100,
                "likelihood": 100,
                "day": 0,
            },
            {
                "advisory_id": "ADV-B",
                "ecosystem": "wren",
                "package": "lib-b",
                "ranges": [{"introduced": "0.9.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 50,
                "day": 0,
            },
        ]:
            s, b = self.req("POST", "/advisories", body=body, token="feed-one")
            self.assertEqual(s, 201, b)
        s, b = self.req(
            "POST",
            "/deployments/dep0/scans",
            body={
                "day": 1,
                "packages": [{"ecosystem": "wren", "package": "app-a", "version": "1.0.0"}],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req(
            "POST",
            "/deployments/dep1/scans",
            body={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "app-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib-b", "version": "0.9.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req(
            "POST",
            "/deployments/dep0/scans",
            body={
                "day": 3,
                "packages": [
                    {"ecosystem": "wren", "package": "app-a", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib-b", "version": "0.9.0"},
                ],
            },
            token="scan-one",
        )
        self.assertEqual(s, 200, b)
        s, b = self.req("POST", "/plans", body={"day": 4, "slots": 2}, token="ops-one")
        self.assertEqual(s, 201, b)
        got = {
            (u["deployment_id"], u["ecosystem"], u["package"], u["version"])
            for u in b["plan"]["upgrades"]
        }
        self.assertEqual(
            got,
            {
                ("dep0", "wren", "app-a", "2.0.0"),
                ("dep0", "wren", "lib-b", "2.0.0"),
                ("dep1", "wren", "app-a", "2.0.0"),
                ("dep1", "wren", "lib-b", "2.0.0"),
            },
        )

class TestBandedMaxScale(Stage3Case):
    def _assert_plan_rules(self, upgrades, base, releases_by_key):
        plain_slots = 0
        shared_slots = set()
        seen = set()
        by_dep = {}
        for u in upgrades:
            dep_id = u["deployment_id"]
            eco = u["ecosystem"]
            pkg = u["package"]
            ver = u["version"]
            key = (dep_id, eco, pkg)
            self.assertNotIn(key, seen)
            seen.add(key)
            self.assertIn((eco, pkg, ver), releases_by_key)
            old = base[dep_id][(eco, pkg)]
            self.assertGreater(version_key(eco, ver), version_key(eco, old))
            if eco == "plain":
                plain_slots += 1
            else:
                shared_slots.add((eco, pkg, version_key(eco, ver)))
            by_dep.setdefault(dep_id, {})[(eco, pkg)] = ver
        slots_used = plain_slots + len(shared_slots)
        self.assertLessEqual(slots_used, 1000)
        self.assertEqual(slots_used, 1000)
        for dep_id, changes in by_dep.items():
            state = dict(base[dep_id])
            state.update(changes)
            for (eco, pkg), ver in state.items():
                for req in releases_by_key[(eco, pkg, ver)]:
                    target = (eco, req["package"])
                    self.assertIn(target, state)
                    target_key = version_key(eco, state[target])
                    rng = req["range"]
                    if rng["introduced"] is not None:
                        self.assertGreaterEqual(target_key, version_key(eco, rng["introduced"]))
                    if rng["fixed"] is not None:
                        self.assertLess(target_key, version_key(eco, rng["fixed"]))

    def test_banded_max_scale_plans_valid_and_fast(self):
        doc, releases_by_key = build_banded_max_scale_doc()
        s, b = self.req("POST", "/_test/import", body=doc, token="ops-one")
        self.assertEqual((s, b), (204, None))
        base = {
            dep["deployment_id"]: {
                (p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]
            }
            for dep in doc["data"]["deployments"]
        }
        latencies = []
        for day in range(21, 26):
            t0 = time.perf_counter()
            s, b = self.req(
                "POST", "/plans", body={"day": day, "slots": 1000}, token="ops-one"
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
            self.assertEqual(s, 201, b)
            upgrades = b["plan"]["upgrades"]
            self.assertTrue(upgrades)
            self._assert_plan_rules(upgrades, base, releases_by_key)
        self.assertLess(max(latencies), 500.0, latencies)


if __name__ == "__main__":
    unittest.main()
