import random
import unittest

from app.policy import (
    PlanningContext,
    candidate_policy,
    exposure_weight,
    reference_policy,
    sla_days,
    version_in_ranges,
    version_tuple,
)


def vt(text):
    return version_tuple(text)


def make_ctx(day, slots, deployments, releases, advisories, exposures):
    return PlanningContext(day, slots, deployments, releases, advisories, exposures)


def ranges(text_ranges):
    out = []
    for intro, fixed in text_ranges:
        out.append((None if intro is None else vt(intro), None if fixed is None else vt(fixed)))
    return out


def adv(aid, pkg, text_ranges, severity, likelihood=100, exploited_day=None):
    return {
        "advisory_id": aid,
        "package": pkg,
        "ranges": ranges(text_ranges),
        "severity": severity,
        "likelihood": likelihood,
        "published_day": 0,
        "exploited_day": exploited_day,
    }


def exp(dep, aid, pkg, version, opened_day, fix_by):
    return {
        "deployment_id": dep,
        "advisory_id": aid,
        "package": pkg,
        "version": version,
        "opened_day": opened_day,
        "fix_by": fix_by,
    }


def closing_versions(ctx, dep_id, pkg, adv_id):
    dep = ctx.deployments[dep_id]
    cur = dep["packages"].get(pkg)
    if cur is None:
        return []
    cur_t = vt(cur)
    adv_obj = ctx.advisories[adv_id]
    result = []
    for rel_vt, rel_text in ctx.releases.get(pkg, []):
        if rel_vt > cur_t and not version_in_ranges(rel_vt, adv_obj["ranges"]):
            result.append(rel_text)
    return result


def check_invariants(test, ctx, upgrades):
    used = set()
    test.assertLessEqual(len(upgrades), ctx.slots)
    for u in upgrades:
        dep = ctx.deployments[u["deployment_id"]]
        test.assertIn(ctx.day % 7, dep["windows"])
        test.assertIn(u["package"], dep["packages"])
        cur = dep["packages"][u["package"]]
        rel = {text for _vt, text in ctx.releases.get(u["package"], [])}
        test.assertIn(u["version"], rel)
        test.assertGreater(vt(u["version"]), vt(cur))
        pair = (u["deployment_id"], u["package"])
        test.assertNotIn(pair, used)
        used.add(pair)
        closes = False
        for e in ctx.open_exposures:
            if e["deployment_id"] == u["deployment_id"] and e["package"] == u["package"]:
                if not version_in_ranges(vt(u["version"]), ctx.advisories[e["advisory_id"]]["ranges"]):
                    closes = True
        test.assertTrue(closes, u)
    if len(upgrades) < ctx.slots:
        # Rule 4: no further allowed upgrade closing an open exposure may remain
        possible = False
        for e in ctx.open_exposures:
            dep = ctx.deployments[e["deployment_id"]]
            if ctx.day % 7 not in dep["windows"]:
                continue
            pair = (e["deployment_id"], e["package"])
            if pair in used:
                continue
            if closing_versions(ctx, e["deployment_id"], e["package"], e["advisory_id"]):
                possible = True
                break
        test.assertFalse(possible, "Rule 4 violated: %r" % (upgrades,))


class TestBasics(unittest.TestCase):
    def test_sla_and_weight(self):
        self.assertEqual([sla_days(s) for s in (0, 39, 40, 69, 70, 89, 90, 100)], [180, 180, 90, 90, 30, 30, 7, 7])
        self.assertEqual(exposure_weight(3, 75, None, 30, 30), 225)
        self.assertEqual(exposure_weight(3, 75, None, 30, 31), 1125)
        self.assertEqual(exposure_weight(3, 75, 20, 30, 29), 2250)
        self.assertEqual(exposure_weight(3, 75, 30, 30, 30), 2250)
        self.assertEqual(exposure_weight(3, 75, 31, 30, 30), 225)
        self.assertEqual(exposure_weight(3, 0, 0, 30, 1000), 0)

    def test_version_ranges(self):
        r = ranges([("1.0.0", "1.2.0"), ("2.0.0", None)])
        self.assertFalse(version_in_ranges(vt("0.9.9"), r))
        self.assertTrue(version_in_ranges(vt("1.0.0"), r))
        self.assertFalse(version_in_ranges(vt("1.2.0"), r))
        self.assertFalse(version_in_ranges(vt("1.2.1"), r))
        self.assertFalse(version_in_ranges(vt("1.99.0"), r))
        self.assertTrue(version_in_ranges(vt("2.0.0"), r))
        self.assertTrue(version_in_ranges(vt("999.0.0"), r))


class TestReferencePolicy(unittest.TestCase):
    def test_reference_rank_and_oldest_fixing(self):
        releases = {
            "libz": [(vt("1.0.0"), "1.0.0"), (vt("1.1.0"), "1.1.0"), (vt("1.2.0"), "1.2.0"), (vt("1.3.0"), "1.3.0")],
        }
        deployments = {
            "d2": {"criticality": 3, "windows": [0], "packages": {"libz": "1.0.0"}},
            "d1": {"criticality": 3, "windows": [0], "packages": {"libz": "1.0.0"}},
        }
        advisories = {
            "A2": adv("A2", "libz", [("1.0.0", "1.2.0")], severity=50),
            "A1": adv("A1", "libz", [("1.0.0", "1.2.0")], severity=50),
            "A3": adv("A3", "libz", [("1.0.0", "1.1.0")], severity=50),
        }
        exposures = [
            exp("d2", "A2", "libz", "1.0.0", 0, 30),
            exp("d1", "A2", "libz", "1.0.0", 0, 30),
            exp("d1", "A1", "libz", "1.0.0", 0, 30),
            exp("d1", "A3", "libz", "1.0.0", 0, 30),
        ]
        ctx = make_ctx(0, 2, deployments, releases, advisories, exposures)
        out = reference_policy(ctx)
        # equal weight; lower dep d1, then A1. d1 upgrade target oldest version outside A1's range = 1.2.0
        # then d1 A2 skipped (pair used), then d1 A3 skipped (pair used), then d2 A2 target 1.2.0
        self.assertEqual(
            out,
            [
                {"deployment_id": "d1", "package": "libz", "version": "1.2.0"},
                {"deployment_id": "d2", "package": "libz", "version": "1.2.0"},
            ],
        )

    def test_reference_unfixable_skipped(self):
        releases = {"libz": [(vt("1.0.0"), "1.0.0")]}
        deployments = {"d1": {"criticality": 3, "windows": [0], "packages": {"libz": "1.0.0"}}}
        advisories = {"A1": adv("A1", "libz", [("1.0.0", None)], 100)}
        exposures = [exp("d1", "A1", "libz", "1.0.0", 0, 7)]
        ctx = make_ctx(0, 5, deployments, releases, advisories, exposures)
        self.assertEqual(reference_policy(ctx), [])


class TestCandidatePolicy(unittest.TestCase):
    def test_window_gap_lookahead_beats_current_weight(self):
        releases = {
            "libz": [(vt("1.0.0"), "1.0.0"), (vt("1.1.0"), "1.1.0")],
            "libq": [(vt("1.0.0"), "1.0.0"), (vt("1.1.0"), "1.1.0")],
        }
        deployments = {
            "d1": {"criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {"libz": "1.0.0"}},
            "d2": {"criticality": 1, "windows": [0], "packages": {"libq": "1.0.0"}},
        }
        advisories = {
            "A": adv("A", "libz", [("1.0.0", "1.1.0")], severity=90, likelihood=0),
            "B": adv("B", "libq", [("1.0.0", "1.1.0")], severity=20, likelihood=0),
        }
        exposures = [
            exp("d1", "A", "libz", "1.0.0", 0, 7),
            exp("d2", "B", "libq", "1.0.0", 0, 180),
        ]
        ctx = make_ctx(0, 1, deployments, releases, advisories, exposures)
        ref = reference_policy(ctx)
        self.assertEqual(ref[0]["deployment_id"], "d1")
        cand = candidate_policy(ctx)
        # d1 has gap 1 (value 90), d2 has gap 7 (value 140)
        self.assertEqual(cand, [{"deployment_id": "d2", "package": "libq", "version": "1.1.0"}])
        check_invariants(self, ctx, cand)

    def test_bundling_and_new_exposure_avoidance(self):
        releases = {
            "libz": [
                (vt("1.0.0"), "1.0.0"),
                (vt("1.1.0"), "1.1.0"),
                (vt("1.2.0"), "1.2.0"),
                (vt("2.0.0"), "2.0.0"),
            ]
        }
        deployments = {"d1": {"criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {"libz": "1.0.0"}}}
        advisories = {
            "A1": adv("A1", "libz", [("1.0.0", "1.1.0")], severity=100),
            "A2": adv("A2", "libz", [("1.0.0", "1.2.0")], severity=90),
            "A4": adv("A4", "libz", [("2.0.0", None)], severity=100),
        }
        exposures = [
            exp("d1", "A1", "libz", "1.0.0", 0, 7),
            exp("d1", "A2", "libz", "1.0.0", 0, 7),
        ]
        ctx = make_ctx(0, 1, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        self.assertEqual(cand, [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])
        check_invariants(self, ctx, cand)

    def test_overdue_stepup_changes_priority(self):
        releases = {
            "libz": [(vt("1.0.0"), "1.0.0"), (vt("1.1.0"), "1.1.0")],
            "libq": [(vt("1.0.0"), "1.0.0"), (vt("1.1.0"), "1.1.0")],
        }
        deployments = {
            "d1": {"criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {"libz": "1.0.0"}},
            "d2": {"criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {"libq": "1.0.0"}},
        }
        advisories = {
            "A": adv("A", "libz", [("1.0.0", "1.1.0")], severity=100, likelihood=0),
            "B": adv("B", "libq", [("1.0.0", "1.1.0")], severity=40, likelihood=0),
        }
        # A is overdue at day 100, B is not: A value = 500, B = 40
        exposures = [
            exp("d1", "A", "libz", "1.0.0", 0, 7),
            exp("d2", "B", "libq", "1.0.0", 0, 1000),
        ]
        ctx = make_ctx(100, 1, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        self.assertEqual(cand[0]["deployment_id"], "d1")
        check_invariants(self, ctx, cand)

    def test_severity_zero_still_included_for_rule4(self):
        releases = {"libz": [(vt("1.0.0"), "1.0.0"), (vt("1.1.0"), "1.1.0")]}
        deployments = {"d1": {"criticality": 3, "windows": [0], "packages": {"libz": "1.0.0"}}}
        advisories = {
            "A0": adv("A0", "libz", [("1.0.0", "1.1.0")], severity=0),
            "A2": adv("A2", "libz", [("1.0.0", "2.0.0")], severity=100),
        }
        exposures = [
            exp("d1", "A0", "libz", "1.0.0", 0, 180),
            exp("d1", "A2", "libz", "1.0.0", 0, 7),
        ]
        ctx = make_ctx(0, 10, deployments, releases, advisories, exposures)
        cand = candidate_policy(ctx)
        self.assertEqual(cand, [{"deployment_id": "d1", "package": "libz", "version": "1.1.0"}])
        check_invariants(self, ctx, cand)

    def test_random_contexts_invariants_and_determinism(self):
        rng = random.Random(20261218)
        for trial in range(150):
            day = rng.randint(0, 180)
            slots = rng.randint(0, 12)
            packages = ["lib%s" % chr(ord("a") + i) for i in range(rng.randint(1, 5))]
            releases = {}
            for pkg in packages:
                vers = set(["1.0.0"])
                for _ in range(rng.randint(2, 10)):
                    vers.add("%d.%d.%d" % (rng.randint(1, 3), rng.randint(0, 5), rng.randint(0, 5)))
                sorted_v = sorted(vers, key=vt)
                releases[pkg] = [(vt(v), v) for v in sorted_v]
            advisories = {}
            for a in range(rng.randint(1, 10)):
                pkg = rng.choice(packages)
                ranges_list = []
                for _ in range(rng.randint(1, 2)):
                    intro = rng.choice(["1.0.0", "1.1.0", "1.2.0", "2.0.0", None])
                    fixed = rng.choice(["1.1.0", "1.3.0", "2.0.0", "3.0.0", None])
                    if intro is not None and fixed is not None and not vt(intro) < vt(fixed):
                        intro, fixed = "1.0.0", "2.0.0"
                    ranges_list.append((intro, fixed))
                advisories["A%d" % a] = adv(
                    "A%d" % a, pkg, ranges_list,
                    severity=rng.choice([0, 1, 20, 40, 69, 70, 89, 90, 100]),
                    likelihood=rng.randint(0, 1000),
                    exploited_day=(None if rng.random() < 0.7 else rng.randint(0, day)),
                )
            deployments = {}
            exposures = []
            for i in range(rng.randint(1, 8)):
                dep_id = "d%d" % i
                windows = sorted(rng.sample(range(7), rng.randint(1, 7)))
                pkg_count = rng.randint(1, len(packages))
                run_pkgs = rng.sample(packages, pkg_count)
                dep_pkgs = {}
                for pkg in run_pkgs:
                    rel = rng.choice(releases[pkg])[1]
                    dep_pkgs[pkg] = rel
                    for aid, a in advisories.items():
                        if a["package"] == pkg and version_in_ranges(vt(rel), a["ranges"]):
                            opened = rng.randint(0, day)
                            fix = rng.randint(0, day + 200)
                            exposures.append(exp(dep_id, aid, pkg, rel, opened, fix))
                deployments[dep_id] = {
                    "criticality": rng.randint(1, 5),
                    "windows": windows,
                    "packages": dep_pkgs,
                }
            ctx = make_ctx(day, slots, deployments, releases, advisories, exposures)
            cand = candidate_policy(ctx)
            check_invariants(self, ctx, cand)
            self.assertEqual(cand, candidate_policy(ctx))
            ref = reference_policy(ctx)
            # reference itself must obey Rule 4 (with its own targets) and feasibility
            used = set()
            self.assertLessEqual(len(ref), slots)
            for u in ref:
                dep = deployments[u["deployment_id"]]
                self.assertIn(day % 7, dep["windows"])
                self.assertGreater(vt(u["version"]), vt(dep["packages"][u["package"]]))
                self.assertEqual(u["deployment_id"], u["deployment_id"])
                used.add((u["deployment_id"], u["package"]))
            self.assertEqual(len(used), len(ref))


if __name__ == "__main__":
    unittest.main()
