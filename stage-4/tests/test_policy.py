import random
import unittest

from app.policy import (
    PlanningContext,
    candidate_policy,
    exposure_weight,
    reference_policy,
    sla_days,
    version_in_ranges,
)
from app.versions import version_key


def vk(ecosystem, text):
    return version_key(ecosystem, text)


def make_ctx(day, slots, deployments, releases, advisories, exposures):
    return PlanningContext(day, slots, deployments, releases, advisories, exposures)


def ranges(ecosystem, pairs):
    return [
        (
            None if intro is None else vk(ecosystem, intro),
            None if fixed is None else vk(ecosystem, fixed),
        )
        for intro, fixed in pairs
    ]


def adv(aid, ecosystem, pkg, version_pairs, severity, likelihood=100, exploited_day=None):
    return {
        "advisory_id": aid,
        "ecosystem": ecosystem,
        "package": pkg,
        "ranges": ranges(ecosystem, version_pairs),
        "severity": severity,
        "likelihood": likelihood,
        "published_day": 0,
        "exploited_day": exploited_day,
    }


def exp(dep, aid, ecosystem, pkg, version, opened_day, fix_by):
    return {
        "deployment_id": dep,
        "advisory_id": aid,
        "ecosystem": ecosystem,
        "package": pkg,
        "version": version,
        "opened_day": opened_day,
        "fix_by": fix_by,
    }


def release_list(ecosystem, versions):
    return [(vk(ecosystem, v), v) for v in versions]


def closing_exists(ctx, dep_id, ecosystem, pkg):
    dep = ctx.deployments[dep_id]
    cur = dep["packages"].get((ecosystem, pkg))
    if cur is None:
        return False
    cur_key = vk(ecosystem, cur)
    for e in ctx.open_exposures:
        if (
            e["deployment_id"] != dep_id
            or e["ecosystem"] != ecosystem
            or e["package"] != pkg
        ):
            continue
        adv_obj = ctx.advisories[e["advisory_id"]]
        for rel_key, _text in ctx.releases.get((ecosystem, pkg), []):
            if rel_key > cur_key and not version_in_ranges(rel_key, adv_obj["ranges"]):
                return True
    return False


def check_invariants(test, ctx, upgrades):
    used = set()
    slot_versions = set()
    slots_used = 0
    for u in upgrades:
        eco = u["ecosystem"]
        pkg = u["package"]
        dep = ctx.deployments[u["deployment_id"]]
        test.assertFalse(dep.get("frozen", False))
        test.assertIn(ctx.day % 7, dep["windows"])
        test.assertIn((eco, pkg), dep["packages"])
        cur = dep["packages"][(eco, pkg)]
        rel = {
            text: key for key, text in ctx.releases.get((eco, pkg), [])
        }
        test.assertIn(u["version"], rel)
        target_key = rel[u["version"]]
        test.assertGreater(target_key, vk(eco, cur))
        pair = (u["deployment_id"], eco, pkg)
        test.assertNotIn(pair, used)
        used.add(pair)
        closes = False
        for e in ctx.open_exposures:
            if (
                e["deployment_id"] == u["deployment_id"]
                and e["ecosystem"] == eco
                and e["package"] == pkg
            ):
                adv_obj = ctx.advisories[e["advisory_id"]]
                if not version_in_ranges(target_key, adv_obj["ranges"]):
                    closes = True
                    break
        test.assertTrue(closes, u)
        if eco == "plain":
            slots_used += 1
        else:
            sk = (eco, pkg, target_key)
            if sk not in slot_versions:
                slot_versions.add(sk)
                slots_used += 1
    test.assertLessEqual(slots_used, ctx.slots)
    if slots_used < ctx.slots:
        for e in ctx.open_exposures:
            dep = ctx.deployments[e["deployment_id"]]
            if dep.get("frozen", False) or ctx.day % 7 not in dep["windows"]:
                continue
            pair = (e["deployment_id"], e["ecosystem"], e["package"])
            if pair in used:
                continue
            if closing_exists(ctx, e["deployment_id"], e["ecosystem"], e["package"]):
                test.fail("Rule 4 violated: slot remains and %r can close" % (pair,))


class TestBasics(unittest.TestCase):
    def test_sla_and_weight(self):
        self.assertEqual(
            [sla_days(s) for s in (0, 39, 40, 69, 70, 89, 90, 100)],
            [180, 180, 90, 90, 30, 30, 7, 7],
        )
        self.assertEqual(exposure_weight(3, 75, None, 30, 30), 225)
        self.assertEqual(exposure_weight(3, 75, None, 30, 31), 1125)
        self.assertEqual(exposure_weight(3, 75, 20, 30, 29), 2250)
        self.assertEqual(exposure_weight(3, 75, 30, 30, 30), 2250)
        self.assertEqual(exposure_weight(3, 75, 31, 30, 30), 225)
        self.assertEqual(exposure_weight(3, 0, 0, 30, 1000), 0)

    def test_version_ranges_plain(self):
        r = ranges("plain", [("1.0.0", "1.2.0"), ("2.0.0", None)])
        self.assertFalse(version_in_ranges(vk("plain", "0.9.9"), r))
        self.assertTrue(version_in_ranges(vk("plain", "1.0.0"), r))
        self.assertFalse(version_in_ranges(vk("plain", "1.2.0"), r))
        self.assertFalse(version_in_ranges(vk("plain", "1.2.1"), r))
        self.assertFalse(version_in_ranges(vk("plain", "1.99.0"), r))
        self.assertTrue(version_in_ranges(vk("plain", "2.0.0"), r))
        self.assertTrue(version_in_ranges(vk("plain", "999.0.0"), r))


class TestReferencePolicy(unittest.TestCase):
    def test_reference_rank_and_oldest_fixing(self):
        releases = {
            ("plain", "libz"): release_list(
                "plain", ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]
            ),
        }
        deployments = {
            "d2": {"criticality": 3, "windows": [0], "packages": {("plain", "libz"): "1.0.0"}},
            "d1": {"criticality": 3, "windows": [0], "packages": {("plain", "libz"): "1.0.0"}},
        }
        advisories = {
            "A2": adv("A2", "plain", "libz", [("1.0.0", "1.2.0")], severity=50),
            "A1": adv("A1", "plain", "libz", [("1.0.0", "1.2.0")], severity=50),
            "A3": adv("A3", "plain", "libz", [("1.0.0", "1.1.0")], severity=50),
        }
        exposures = [
            exp("d2", "A2", "plain", "libz", "1.0.0", 0, 30),
            exp("d1", "A2", "plain", "libz", "1.0.0", 0, 30),
            exp("d1", "A1", "plain", "libz", "1.0.0", 0, 30),
            exp("d1", "A3", "plain", "libz", "1.0.0", 0, 30),
        ]
        ctx = make_ctx(0, 2, deployments, releases, advisories, exposures)
        out = reference_policy(ctx)
        self.assertEqual(
            out,
            [
                {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"},
                {"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "1.2.0"},
            ],
        )

    def test_reference_unfixable_skipped(self):
        releases = {("plain", "libz"): release_list("plain", ["1.0.0"])}
        deployments = {
            "d1": {"criticality": 3, "windows": [0], "packages": {("plain", "libz"): "1.0.0"}}
        }
        advisories = {"A1": adv("A1", "plain", "libz", [("1.0.0", None)], 100)}
        exposures = [exp("d1", "A1", "plain", "libz", "1.0.0", 0, 7)]
        ctx = make_ctx(0, 5, deployments, releases, advisories, exposures)
        self.assertEqual(reference_policy(ctx), [])

    def test_reference_shared_slot(self):
        releases = {
            ("wren", "libz"): release_list("wren", ["1.0.0", "1.1.0"]),
            ("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0],
                "packages": {("wren", "libz"): "1.0.0", ("plain", "libz"): "1.0.0"},
            },
            "d2": {"criticality": 2, "windows": [0], "packages": {("wren", "libz"): "1.0.0"}},
        }
        advisories = {
            "W": adv("W", "wren", "libz", [("1.0.0", "1.1.0")], 50),
            "P": adv("P", "plain", "libz", [("1.0.0", "1.1.0")], 50),
        }
        exposures = [
            exp("d1", "W", "wren", "libz", "1.0.0", 0, 30),
            exp("d1", "P", "plain", "libz", "1.0.0", 0, 30),
            exp("d2", "W", "wren", "libz", "1.0.0", 0, 30),
        ]
        ctx = make_ctx(0, 2, deployments, releases, advisories, exposures)
        ref = reference_policy(ctx)
        # wren d2 weight 100, plain d1 150, wren d1 150. wren slot paid once; sorted by weight then dep id.
        self.assertEqual(len(ref), 3)
        # Two slots used: one wren, one plain
        self.assertIn(
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            ref,
        )
        self.assertIn(
            {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
            ref,
        )
        self.assertIn(
            {"deployment_id": "d2", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
            ref,
        )


class TestCandidatePolicy(unittest.TestCase):
    def test_window_gap_lookahead_beats_current_weight(self):
        releases = {
            ("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"]),
            ("plain", "libq"): release_list("plain", ["1.0.0", "1.1.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {("plain", "libz"): "1.0.0"},
            },
            "d2": {
                "criticality": 1,
                "windows": [0],
                "packages": {("plain", "libq"): "1.0.0"},
            },
        }
        advisories = {
            "A": adv("A", "plain", "libz", [("1.0.0", "1.1.0")], severity=90, likelihood=0),
            "B": adv("B", "plain", "libq", [("1.0.0", "1.1.0")], severity=20, likelihood=0),
        }
        exposures = [
            exp("d1", "A", "plain", "libz", "1.0.0", 0, 7),
            exp("d2", "B", "plain", "libq", "1.0.0", 0, 180),
        ]
        ctx = make_ctx(0, 1, deployments, releases, advisories, exposures)
        ref = reference_policy(ctx)
        self.assertEqual(ref[0]["deployment_id"], "d1")
        cand = candidate_policy(ctx)
        self.assertEqual(
            cand,
            [{"deployment_id": "d2", "ecosystem": "plain", "package": "libq", "version": "1.1.0"}],
        )
        check_invariants(self, ctx, cand)

    def test_bundling_and_new_exposure_avoidance(self):
        releases = {
            ("plain", "libz"): release_list(
                "plain", ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
            )
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {("plain", "libz"): "1.0.0"},
            }
        }
        advisories = {
            "A1": adv("A1", "plain", "libz", [("1.0.0", "1.1.0")], severity=100),
            "A2": adv("A2", "plain", "libz", [("1.0.0", "1.2.0")], severity=90),
            "A4": adv("A4", "plain", "libz", [("2.0.0", None)], severity=100),
        }
        exposures = [
            exp("d1", "A1", "plain", "libz", "1.0.0", 0, 7),
            exp("d1", "A2", "plain", "libz", "1.0.0", 0, 7),
        ]
        ctx = make_ctx(0, 1, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        self.assertEqual(
            cand,
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}],
        )
        check_invariants(self, ctx, cand)

    def test_overdue_stepup_changes_priority(self):
        releases = {
            ("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"]),
            ("plain", "libq"): release_list("plain", ["1.0.0", "1.1.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {("plain", "libz"): "1.0.0"},
            },
            "d2": {
                "criticality": 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {("plain", "libq"): "1.0.0"},
            },
        }
        advisories = {
            "A": adv("A", "plain", "libz", [("1.0.0", "1.1.0")], severity=100, likelihood=0),
            "B": adv("B", "plain", "libq", [("1.0.0", "1.1.0")], severity=40, likelihood=0),
        }
        exposures = [
            exp("d1", "A", "plain", "libz", "1.0.0", 0, 7),
            exp("d2", "B", "plain", "libq", "1.0.0", 0, 1000),
        ]
        ctx = make_ctx(100, 1, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        self.assertEqual(cand[0]["deployment_id"], "d1")
        check_invariants(self, ctx, cand)

    def test_severity_zero_still_included_for_rule4(self):
        releases = {("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"])}
        deployments = {
            "d1": {"criticality": 3, "windows": [0], "packages": {("plain", "libz"): "1.0.0"}}
        }
        advisories = {
            "A0": adv("A0", "plain", "libz", [("1.0.0", "1.1.0")], severity=0),
            "A2": adv("A2", "plain", "libz", [("1.0.0", "2.0.0")], severity=100),
        }
        exposures = [
            exp("d1", "A0", "plain", "libz", "1.0.0", 0, 180),
            exp("d1", "A2", "plain", "libz", "1.0.0", 0, 7),
        ]
        ctx = make_ctx(0, 10, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        self.assertEqual(
            cand,
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )
        check_invariants(self, ctx, cand)

    def test_shared_slot_multi_ecosystem(self):
        releases = {
            ("wren", "libz"): release_list("wren", ["1.0.0", "1.1.0"]),
            ("heron", "libz"): release_list("heron", ["1.0", "1.1"]),
            ("crane", "libz"): release_list("crane", ["1.0-1", "1.0-2"]),
            ("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0],
                "packages": {
                    ("wren", "libz"): "1.0.0",
                    ("heron", "libz"): "1.0",
                    ("crane", "libz"): "1.0-1",
                    ("plain", "libz"): "1.0.0",
                },
            },
            "d2": {
                "criticality": 3,
                "windows": [0],
                "packages": {
                    ("wren", "libz"): "1.0.0",
                    ("heron", "libz"): "1.0",
                    ("crane", "libz"): "1.0-1",
                },
            },
        }
        advisories = {}
        exposures = []
        for eco, versions in [
            ("wren", ("1.0.0", "1.1.0")),
            ("heron", ("1.0", "1.1")),
            ("crane", ("1.0-1", "1.0-2")),
            ("plain", ("1.0.0", "1.1.0")),
        ]:
            aid = "A-" + eco
            advisories[aid] = adv(aid, eco, "libz", [versions], severity=100)
            exposures.append(exp("d1", aid, eco, "libz", versions[0], 0, 7))
            if eco != "plain":
                exposures.append(exp("d2", aid, eco, "libz", versions[0], 0, 7))
        # 4 slots: all four ecosystems get one shared/plain slot; wren/heron/crane cover both deployments at no extra cost
        ctx = make_ctx(0, 4, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        check_invariants(self, ctx, cand)
        self.assertEqual(len(cand), 7)
        # with 3 slots, plain is dropped (all equal weight; tie keeps lexicographic dep/advisory order)
        ctx3 = make_ctx(0, 3, deployments, releases, advisories, exposures)
        cand3 = candidate_policy(ctx3)
        check_invariants(self, ctx3, cand3)
        self.assertEqual(len(cand3), 6)
        # with 1 slot a shared ecosystem covers two deployments for one slot, beats plain covering one
        ctx1 = make_ctx(0, 1, deployments, releases, advisories, exposures)
        cand1 = candidate_policy(ctx1)
        check_invariants(self, ctx1, cand1)
        self.assertEqual(len(cand1), 2)
        self.assertNotEqual(cand1[0]["ecosystem"], "plain")

    def test_freeze_lookahead_skips_deployment(self):
        releases = {
            ("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"]),
            ("plain", "libq"): release_list("plain", ["1.0.0", "1.1.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0],
                "packages": {("plain", "libz"): "1.0.0"},
                "freezes": [(1, 7)],
                "frozen": False,
            },
            "d2": {
                "criticality": 2,
                "windows": [0],
                "packages": {("plain", "libq"): "1.0.0"},
                "freezes": [],
                "frozen": False,
            },
        }
        advisories = {
            "A": adv("A", "plain", "libz", [("1.0.0", "1.1.0")], severity=90, likelihood=0),
            "B": adv("B", "plain", "libq", [("1.0.0", "1.1.0")], severity=20, likelihood=0),
        }
        exposures = [
            exp("d1", "A", "plain", "libz", "1.0.0", 0, 7),
            exp("d2", "B", "plain", "libq", "1.0.0", 0, 180),
        ]
        ctx = make_ctx(0, 1, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        # The freeze delays d1's next window, increasing the cost of waiting for d1.
        self.assertEqual(cand[0]["deployment_id"], "d1")
        # frozen today -> ineligible entirely
        deployments["d2"]["frozen"] = True
        deployments["d2"]["freezes"] = [(0, 3)]
        cand = candidate_policy(ctx)
        self.assertEqual([u["deployment_id"] for u in cand], ["d1"])
        check_invariants(self, ctx, cand)

    def test_freeze_lookahead_capped_and_fully_frozen_gap(self):
        releases = {
            ("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"]),
            ("plain", "libq"): release_list("plain", ["1.0.0", "1.1.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 3,
                "windows": [0],
                "packages": {("plain", "libz"): "1.0.0"},
                "freezes": [(1, 100)],
                "frozen": False,
            },
            "d2": {
                "criticality": 1,
                "windows": [0],
                "packages": {("plain", "libq"): "1.0.0"},
                "freezes": [],
                "frozen": False,
            },
        }
        advisories = {
            "A": adv("A", "plain", "libz", [("1.0.0", "1.1.0")], severity=1, likelihood=0),
            "B": adv("B", "plain", "libq", [("1.0.0", "1.1.0")], severity=1, likelihood=0),
        }
        exposures = [
            exp("d1", "A", "plain", "libz", "1.0.0", 0, 0),
            exp("d2", "B", "plain", "libq", "1.0.0", 0, 0),
        ]
        ctx = make_ctx(0, 1, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        # d1 gap is capped at 28; d2 gap 1 -> d1 chosen despite freeze gap
        self.assertEqual([u["deployment_id"] for u in cand], ["d1"])
        check_invariants(self, ctx, cand)

    def test_multi_ecosystem_ordering_and_rule4(self):
        releases = {
            ("wren", "libz"): release_list("wren", ["1.0.0-alpha", "1.0.0", "1.0.0+build"]),
            ("heron", "libz"): release_list("heron", ["1.0.dev0", "1.0a1", "1.0"]),
            ("crane", "libz"): release_list("crane", ["1.0-1", "1.0-2"]),
        }
        deployments = {
            "d1": {
                "criticality": 2,
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": {
                    ("wren", "libz"): "1.0.0-alpha",
                    ("heron", "libz"): "1.0.dev0",
                    ("crane", "libz"): "1.0-1",
                },
            }
        }
        advisories = {
            "W": adv("W", "wren", "libz", [("1.0.0-alpha", "1.0.0")], 0),
            "H": adv("H", "heron", "libz", [("1.0.dev0", "1.0a1")], 0),
            "C": adv("C", "crane", "libz", [("1.0-1", "1.0-2")], 0),
        }
        exposures = [
            exp("d1", "W", "wren", "libz", "1.0.0-alpha", 0, 30),
            exp("d1", "H", "heron", "libz", "1.0.dev0", 0, 30),
            exp("d1", "C", "crane", "libz", "1.0-1", 0, 30),
        ]
        ctx = make_ctx(0, 10, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        check_invariants(self, ctx, cand)
        versions = {(u["ecosystem"], u["version"]) for u in cand}
        # zero-value closing upgrades fill available slots; wren build metadata equals 1.0.0
        self.assertIn(("wren", "1.0.0"), versions)
        self.assertIn(("heron", "1.0"), versions)
        self.assertIn(("crane", "1.0-2"), versions)
        self.assertEqual(len(cand), 3)

    def test_yanked_release_excluded_by_context(self):
        # Policy only sees releases passed in the context; a yanked release is absent.
        releases = {("plain", "libz"): release_list("plain", ["1.0.0"])}
        deployments = {
            "d1": {"criticality": 3, "windows": [0], "packages": {("plain", "libz"): "1.0.0"}}
        }
        advisories = {
            "A": adv("A", "plain", "libz", [("1.0.0", "1.2.0")], severity=100)
        }
        exposures = [exp("d1", "A", "plain", "libz", "1.0.0", 0, 7)]
        ctx = make_ctx(0, 5, deployments, releases, advisories, exposures)
        self.assertEqual(candidate_policy(ctx), [])
        self.assertEqual(reference_policy(ctx), [])

    def test_wildcard_and_strict_incoming_requirement_closure(self):
        ec = "wren"
        wild = [None, None]
        lib_b_high = [("2.1.0", None)]
        app_new = [
            ("lib-b", [("2.0.0", None)]),
            ("lib-c", [("2.0.0", None)]),
        ]
        releases = {
            ("wren", "lib-b"): release_list(ec, ["1.0.0", "2.0.0", "2.1.0"]),
            ("wren", "lib-c"): release_list(ec, ["1.0.0", "2.0.0"]),
            ("wren", "app-a"): release_list(ec, ["1.0.0", "2.0.0"]),
        }
        deployments = {
            "d1": {
                "criticality": 5,
                "windows": list(range(7)),
                "packages": {
                    ("wren", "app-a"): "1.0.0",
                    ("wren", "lib-b"): "1.0.0",
                    ("wren", "lib-c"): "1.0.0",
                },
            }
        }
        advisories = {
            "A-WILD": adv(
                "A-WILD",
                ec,
                "app-a",
                [("1.0.0", "2.0.0")],
                severity=95,
                likelihood=500,
            )
        }
        exposures = [exp("d1", "A-WILD", ec, "app-a", "1.0.0", 1, 31)]
        requires = {
            (ec, "lib-c", vk(ec, "2.0.0")): (
                ("lib-b", ranges(ec, lib_b_high)),
            ),
            (ec, "app-a", vk(ec, "1.0.0")): (
                ("lib-b", [tuple(None if x is None else vk(ec, x) for x in wild)]),
            ),
            (ec, "app-a", vk(ec, "2.0.0")): tuple(
                (name, ranges(ec, pairs)) for name, pairs in app_new
            ),
        }
        ctx = PlanningContext(
            1,
            3,
            deployments,
            releases,
            advisories,
            exposures,
            requires=requires,
        )
        upgrades = candidate_policy(ctx)
        got = {(u["ecosystem"], u["package"]): u["version"] for u in upgrades}
        self.assertEqual(
            got,
            {
                ("wren", "app-a"): "2.0.0",
                ("wren", "lib-b"): "2.1.0",
                ("wren", "lib-c"): "2.0.0",
            },
        )

    def test_random_contexts_invariants_and_determinism(self):
        rng = random.Random(20261218)
        catalog = {
            "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0"],
            "wren": ["1.0.0-alpha", "1.0.0", "1.0.0+build", "1.1.0", "2.0.0"],
            "heron": ["1.0.dev0", "1.0a1", "1.0", "1.1.post1", "2.0"],
            "crane": ["1.0-1", "1.0-2", "1.1-1", "2.0-1"],
        }
        for trial in range(120):
            day = rng.randint(0, 180)
            slots = rng.randint(0, 10)
            eco_pkgs = []
            for eco in catalog:
                for suffix in ("a", "b"):
                    if rng.random() < 0.8:
                        eco_pkgs.append((eco, "lib" + suffix))
            if not eco_pkgs:
                eco_pkgs.append(("plain", "liba"))
            releases = {}
            for eco, pkg in eco_pkgs:
                vers = catalog[eco]
                selected = sorted(set(rng.sample(vers, rng.randint(2, len(vers)))), key=lambda v: vk(eco, v))
                releases[(eco, pkg)] = release_list(eco, selected)
            advisories = {}
            for a in range(rng.randint(1, 8)):
                eco, pkg = rng.choice(eco_pkgs)
                rel = releases[(eco, pkg)]
                if len(rel) < 2:
                    continue
                # Build a range that contains at least one release.
                intro_i = rng.randint(0, len(rel) - 2)
                fixed_i = rng.randint(intro_i + 1, len(rel) - 1)
                pairs = [(rel[intro_i][1], rel[fixed_i][1])]
                if rng.random() < 0.3 and fixed_i + 1 < len(rel):
                    pairs.append((rel[fixed_i][1], rel[-1][1]))
                advisories["A%d" % a] = adv(
                    "A%d" % a,
                    eco,
                    pkg,
                    pairs,
                    severity=rng.choice([0, 1, 20, 39, 40, 69, 70, 89, 90, 100]),
                    likelihood=rng.randint(0, 1000),
                    exploited_day=(None if rng.random() < 0.7 else rng.randint(0, day)),
                )
            deployments = {}
            exposures = []
            for i in range(rng.randint(1, 6)):
                dep_id = "d%d" % i
                windows = sorted(rng.sample(range(7), rng.randint(1, 7)))
                frozen = rng.random() < 0.15
                freezes = []
                if frozen:
                    freezes.append((day, day + rng.randint(0, 3)))
                elif rng.random() < 0.3:
                    freezes.append((day + 1, day + rng.randint(1, 40)))
                dep_pkgs = {}
                for eco, pkg in rng.sample(eco_pkgs, rng.randint(1, len(eco_pkgs))):
                    rel_text = rng.choice(releases[(eco, pkg)])[1]
                    dep_pkgs[(eco, pkg)] = rel_text
                    for aid, a in advisories.items():
                        if a["ecosystem"] != eco or a["package"] != pkg:
                            continue
                        if version_in_ranges(vk(eco, rel_text), a["ranges"]):
                            exposures.append(
                                exp(
                                    dep_id,
                                    aid,
                                    eco,
                                    pkg,
                                    rel_text,
                                    rng.randint(0, day),
                                    rng.randint(0, day + 200),
                                )
                            )
                deployments[dep_id] = {
                    "criticality": rng.randint(1, 5),
                    "windows": windows,
                    "packages": dep_pkgs,
                    "freezes": freezes,
                    "frozen": frozen,
                }
            ctx = make_ctx(day, slots, deployments, releases, advisories, exposures)
            cand = candidate_policy(ctx)
            check_invariants(self, ctx, cand)
            self.assertEqual(cand, candidate_policy(ctx))
            ref = reference_policy(ctx)
            check_invariants(self, ctx, ref)

    def test_shared_slot_multi_package_closure_bundles_across_deployments(self):
        releases = {
            ("wren", "wapp"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wlib"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("plain", "papp"): release_list("plain", ["1.0.0", "2.0.0"]),
            ("plain", "plib"): release_list("plain", ["1.0.0", "2.0.0"]),
        }
        deployments = {}
        exposures = []
        for i in range(6):
            dep_id = "w%d" % i
            deployments[dep_id] = {
                "criticality": 3,
                "windows": list(range(7)),
                "packages": {
                    ("wren", "wapp"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            }
            exposures.append(
                exp(
                    dep_id,
                    "A-WAPP",
                    "wren",
                    "wapp",
                    "1.0.0",
                    0,
                    31,
                )
            )
        deployments["p0"] = {
            "criticality": 3,
            "windows": list(range(7)),
            "packages": {
                ("plain", "papp"): "1.0.0",
                ("plain", "plib"): "1.0.0",
            },
        }
        exposures.append(exp("p0", "A-PAPP", "plain", "papp", "1.0.0", 0, 31))
        advisories = {
            "A-WAPP": adv(
                "A-WAPP",
                "wren",
                "wapp",
                [("1.0.0", "2.0.0")],
                severity=80,
                likelihood=100,
            ),
            "A-PAPP": adv(
                "A-PAPP",
                "plain",
                "papp",
                [("1.0.0", "2.0.0")],
                severity=90,
                likelihood=100,
            ),
        }
        requires = {
            ("wren", "wapp", vk("wren", "1.0.0")): (
                ("wlib", ranges("wren", [(None, None)])),
            ),
            ("wren", "wapp", vk("wren", "2.0.0")): (
                ("wlib", ranges("wren", [("2.0.0", None)])),
            ),
            ("plain", "papp", vk("plain", "1.0.0")): (
                ("plib", ranges("plain", [(None, None)])),
            ),
            ("plain", "papp", vk("plain", "2.0.0")): (
                ("plib", ranges("plain", [("2.0.0", None)])),
            ),
        }
        ctx = PlanningContext(
            1,
            2,
            deployments,
            releases,
            advisories,
            exposures,
            requires=requires,
        )
        upgrades = candidate_policy(ctx)
        self.assertEqual(len(upgrades), 12)
        self.assertTrue(all(u["ecosystem"] == "wren" for u in upgrades))
        by_dep = {}
        for u in upgrades:
            by_dep.setdefault(u["deployment_id"], set()).add(
                (u["package"], u["version"])
            )
        self.assertEqual(set(by_dep), {"w%d" % i for i in range(6)})
        for pkgs in by_dep.values():
            self.assertEqual(pkgs, {("wapp", "2.0.0"), ("wlib", "2.0.0")})

    def test_multi_bundle_dedups_repeated_closure_roots_per_deployment(self):
        releases = {
            ("wren", "wapp"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wlib"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("plain", "papp"): release_list("plain", ["1.0.0", "2.0.0"]),
            ("plain", "plib"): release_list("plain", ["1.0.0", "2.0.0"]),
        }
        deployments = {
            "a": {
                "criticality": 3,
                "windows": [1],
                "packages": {
                    ("wren", "wapp"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            },
            "p0": {
                "criticality": 5,
                "windows": [1],
                "packages": {
                    ("plain", "papp"): "1.0.0",
                    ("plain", "plib"): "1.0.0",
                },
            },
        }
        exposures = [
            exp("a", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
            exp("a", "A-WLIB", "wren", "wlib", "1.0.0", 0, 30),
            exp("p0", "A-PAPP", "plain", "papp", "1.0.0", 0, 30),
        ]
        advisories = {
            "A-WAPP": adv("A-WAPP", "wren", "wapp", [("1.0.0", "2.0.0")], severity=80),
            "A-WLIB": adv("A-WLIB", "wren", "wlib", [("1.0.0", "2.0.0")], severity=80),
            "A-PAPP": adv("A-PAPP", "plain", "papp", [("1.0.0", "2.0.0")], severity=100),
        }
        requires = {
            ("wren", "wapp", vk("wren", "1.0.0")): (
                ("wlib", ranges("wren", [(None, "2.0.0")])),
            ),
            ("wren", "wapp", vk("wren", "2.0.0")): (
                ("wlib", ranges("wren", [("2.0.0", None)])),
            ),
            ("plain", "papp", vk("plain", "1.0.0")): (
                ("plib", ranges("plain", [(None, "2.0.0")])),
            ),
            ("plain", "papp", vk("plain", "2.0.0")): (
                ("plib", ranges("plain", [("2.0.0", None)])),
            ),
        }
        ctx = PlanningContext(
            1,
            2,
            deployments,
            releases,
            advisories,
            exposures,
            requires=requires,
        )
        upgrades = candidate_policy(ctx)
        self.assertEqual(len(upgrades), 2)
        self.assertTrue(all(u["deployment_id"] == "p0" for u in upgrades))
        self.assertTrue(all(u["ecosystem"] == "plain" for u in upgrades))

    def test_multi_bundle_piggybacks_on_already_paid_shared_slot(self):
        releases = {
            ("wren", "wapp"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wmid"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wlib"): release_list("wren", ["1.0.0", "2.0.0"]),
        }
        deployments = {}
        for dep_id, pkg in (("d0", "wapp"), ("d1", "wapp"), ("d2", "wmid"), ("d3", "wmid")):
            deployments[dep_id] = {
                "criticality": 3,
                "windows": [1],
                "packages": {
                    ("wren", pkg): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            }
        exposures = [
            exp("d0", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
            exp("d1", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
            exp("d2", "A-WMID", "wren", "wmid", "1.0.0", 0, 30),
            exp("d3", "A-WMID", "wren", "wmid", "1.0.0", 0, 30),
        ]
        advisories = {
            "A-WAPP": adv("A-WAPP", "wren", "wapp", [("1.0.0", "2.0.0")], severity=80),
            "A-WMID": adv("A-WMID", "wren", "wmid", [("1.0.0", "2.0.0")], severity=80),
        }
        requires = {}
        for pkg in ("wapp", "wmid"):
            requires[("wren", pkg, vk("wren", "1.0.0"))] = (
                ("wlib", ranges("wren", [(None, "2.0.0")])),
            )
            requires[("wren", pkg, vk("wren", "2.0.0"))] = (
                ("wlib", ranges("wren", [("2.0.0", None)])),
            )
        ctx = PlanningContext(
            1,
            3,
            deployments,
            releases,
            advisories,
            exposures,
            requires=requires,
        )
        upgrades = candidate_policy(ctx)
        self.assertEqual(len(upgrades), 8)
        by_dep = {}
        for u in upgrades:
            by_dep.setdefault(u["deployment_id"], set()).add(
                (u["package"], u["version"])
            )
        self.assertEqual(
            by_dep,
            {
                "d0": {("wapp", "2.0.0"), ("wlib", "2.0.0")},
                "d1": {("wapp", "2.0.0"), ("wlib", "2.0.0")},
                "d2": {("wmid", "2.0.0"), ("wlib", "2.0.0")},
                "d3": {("wmid", "2.0.0"), ("wlib", "2.0.0")},
            },
        )

    def test_multi_bundle_filters_jointly_invalid_plans_and_repushes_live(self):
        releases = {
            ("wren", "wapp"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wmid"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wlib"): release_list("wren", ["1.0.0", "2.0.0"]),
        }
        deployments = {
            "d0": {
                "criticality": 5,
                "windows": [1],
                "packages": {
                    ("wren", "wapp"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                    ("wren", "wmid"): "1.0.0",
                },
            },
            "d1": {
                "criticality": 3,
                "windows": [1],
                "packages": {
                    ("wren", "wapp"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            },
            "dx": {
                "criticality": 5,
                "windows": [1],
                "packages": {
                    ("wren", "wmid"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            },
        }
        exposures = [
            exp("d0", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
            exp("d1", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
            exp("d0", "A-WMID", "wren", "wmid", "1.0.0", 0, 30),
            exp("dx", "A-WMID", "wren", "wmid", "1.0.0", 0, 30),
        ]
        advisories = {
            "A-WAPP": adv("A-WAPP", "wren", "wapp", [("1.0.0", "2.0.0")], severity=80),
            "A-WMID": adv("A-WMID", "wren", "wmid", [("1.0.0", "2.0.0")], severity=100),
        }
        requires = {
            ("wren", "wapp", vk("wren", "1.0.0")): (
                ("wlib", ranges("wren", [(None, "2.0.0")])),
            ),
            ("wren", "wapp", vk("wren", "2.0.0")): (
                ("wlib", ranges("wren", [("2.0.0", None)])),
            ),
            ("wren", "wmid", vk("wren", "1.0.0")): (
                ("wlib", ranges("wren", [(None, "2.0.0")])),
            ),
            ("wren", "wmid", vk("wren", "2.0.0")): (
                ("wlib", ranges("wren", [(None, "2.0.0")])),
            ),
        }
        ctx = PlanningContext(
            1,
            4,
            deployments,
            releases,
            advisories,
            exposures,
            requires=requires,
        )
        upgrades = candidate_policy(ctx)
        by_dep = {}
        for u in upgrades:
            by_dep.setdefault(u["deployment_id"], set()).add(
                (u["package"], u["version"])
            )
        self.assertEqual(
            by_dep,
            {
                "d0": {("wmid", "2.0.0")},
                "dx": {("wmid", "2.0.0")},
                "d1": {("wapp", "2.0.0"), ("wlib", "2.0.0")},
            },
        )

    def test_move_bundle_multi_bundle_tie_break_is_deterministic(self):
        releases = {
            ("plain", "papp"): release_list("plain", ["1.0.0", "2.0.0"]),
            ("heron", "zmid"): release_list("heron", ["1.0", "2.0"]),
            ("wren", "wapp"): release_list("wren", ["1.0.0", "2.0.0"]),
            ("wren", "wlib"): release_list("wren", ["1.0.0", "2.0.0"]),
        }
        deployments = {
            "p0": {
                "criticality": 3,
                "windows": [1],
                "packages": {("plain", "papp"): "1.0.0"},
            },
            "h0": {
                "criticality": 3,
                "windows": [1],
                "packages": {("heron", "zmid"): "1.0"},
            },
            "h1": {
                "criticality": 3,
                "windows": [1],
                "packages": {("heron", "zmid"): "1.0"},
            },
            "w0": {
                "criticality": 3,
                "windows": [1],
                "packages": {
                    ("wren", "wapp"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            },
            "w1": {
                "criticality": 3,
                "windows": [1],
                "packages": {
                    ("wren", "wapp"): "1.0.0",
                    ("wren", "wlib"): "1.0.0",
                },
            },
        }
        exposures = [
            exp("p0", "A-PAPP", "plain", "papp", "1.0.0", 0, 30),
            exp("h0", "A-ZMID", "heron", "zmid", "1.0", 0, 30),
            exp("h1", "A-ZMID", "heron", "zmid", "1.0", 0, 30),
            exp("w0", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
            exp("w1", "A-WAPP", "wren", "wapp", "1.0.0", 0, 30),
        ]
        advisories = {
            "A-PAPP": adv("A-PAPP", "plain", "papp", [("1.0.0", "2.0.0")], severity=80),
            "A-ZMID": adv("A-ZMID", "heron", "zmid", [("1.0", "2.0")], severity=40),
            "A-WAPP": adv("A-WAPP", "wren", "wapp", [("1.0.0", "2.0.0")], severity=80),
        }
        requires = {
            ("wren", "wapp", vk("wren", "1.0.0")): (
                ("wlib", ranges("wren", [(None, "2.0.0")])),
            ),
            ("wren", "wapp", vk("wren", "2.0.0")): (
                ("wlib", ranges("wren", [("2.0.0", None)])),
            ),
        }
        ctx2 = PlanningContext(
            1, 2, deployments, releases, advisories, exposures, requires=requires
        )
        selected2 = {u["deployment_id"] for u in candidate_policy(ctx2)}
        self.assertEqual(selected2, {"h0", "h1", "p0"})
        ctx3 = PlanningContext(
            1, 3, deployments, releases, advisories, exposures, requires=requires
        )
        selected3 = {u["deployment_id"] for u in candidate_policy(ctx3)}
        self.assertEqual(selected3, {"h0", "h1", "w0", "w1"})

    def test_slots_zero_returns_empty(self):
        releases = {("plain", "libz"): release_list("plain", ["1.0.0", "1.1.0"])}
        deployments = {
            "d1": {"criticality": 3, "windows": [0], "packages": {("plain", "libz"): "1.0.0"}}
        }
        advisories = {"A": adv("A", "plain", "libz", [("1.0.0", "1.1.0")], 100)}
        exposures = [exp("d1", "A", "plain", "libz", "1.0.0", 0, 7)]
        ctx = make_ctx(0, 0, deployments, releases, advisories, exposures)
        self.assertEqual(candidate_policy(ctx), [])
        self.assertEqual(reference_policy(ctx), [])


if __name__ == "__main__":
    unittest.main()
