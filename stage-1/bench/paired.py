"""Paired synthetic-quarter benchmark for the Stage-1 planning policies.

This module is a development/benchmark harness only. It is not imported by the
production server. It generates deterministic 180-day synthetic quarters with
realistic release/advisory/exploitation events and compares the Stage-1
candidate policy against the spec section 14 reference policy under the exact
quarter-loss objective:

    L = sum_d sum_{e open after day d plan applied} weight(e, d)

Only information revealed up to day d is placed in the planning context.
"""

import argparse
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.policy import (  # noqa: E402
    PlanningContext,
    candidate_policy,
    reference_policy,
    sla_days,
    version_in_ranges,
    version_tuple,
)

DAYS = 180


def _versions(count):
    versions = ["1.0.0"]
    minor = 0
    patch = 0
    for _ in range(1, count):
        patch += 1
        if patch >= 3:
            patch = 0
            minor += 1
        versions.append("1.%d.%d" % (minor, patch))
    return versions


def _ranges_for(rng, versions):
    n = len(versions)
    start_choices = [0, 0, 0, 1, 2] if n > 3 else [0]
    a = rng.choice(start_choices)
    a = min(a, n - 1)
    span = rng.randint(1, max(1, min(8, n - a)))
    b = min(n, a + span)
    intro = versions[a]
    fixed = versions[b] if b < n else None
    return [{"introduced": intro, "fixed": fixed}]


def make_quarter(
    name,
    seed,
    deployments=24,
    packages=12,
    releases_per_pkg=8,
    advisories_per_pkg=5,
    pkgs_per_dep=4,
    slots_per_day=3,
    window_mode="balanced",
    exploit_mode="likelihood",
):
    rng = random.Random(seed)
    pkg_names = ["pkg%03d" % i for i in range(packages)]
    pkg_val = {}
    for p in pkg_names:
        versions = _versions(releases_per_pkg)
        release_days = [0]
        n = len(versions)
        budget = 150
        for i in range(1, n):
            remaining = n - i
            max_step = max(0, (budget - release_days[-1]))
            step = rng.randint(0, max(1, max_step // max(1, remaining)))
            release_days.append(min(179, release_days[-1] + step))
        pkg_val[p] = {
            "versions": versions,
            "release_days": release_days,
            "vts": [version_tuple(v) for v in versions],
        }

    deployments_list = []
    for i in range(deployments):
        if window_mode == "sparse":
            wcount = rng.choice([1, 1, 1, 2])
        elif window_mode == "dense":
            wcount = rng.randint(4, 7)
        else:
            wcount = rng.randint(2, 5)
        windows = sorted(rng.sample(range(7), wcount))
        chosen = sorted(rng.sample(pkg_names, min(pkgs_per_dep, packages)))
        deployments_list.append(
            {
                "deployment_id": "dep%04d" % i,
                "criticality": rng.randint(1, 5),
                "windows": windows,
                "packages": {p: "1.0.0" for p in chosen},
            }
        )

    advisories_list = []
    sev_choices = [10, 25, 40, 50, 70, 75, 85, 90, 95, 100]
    aid = 0
    for p in pkg_names:
        info = pkg_val[p]
        for _ in range(advisories_per_pkg):
            vers = info["versions"]
            n = len(vers)
            published = rng.randint(0, 165)
            severity = rng.choice(sev_choices)
            likelihood = rng.choice([0, 50, 150, 300, 500, 700, 850, 950, 1000, 1000])
            ranges = _ranges_for(rng, vers)
            exploit_day = None
            if exploit_mode == "likelihood":
                if rng.random() < likelihood / 1000.0:
                    exploit_day = min(179, published + rng.randint(1, 45))
            elif exploit_mode == "high":
                if rng.random() < min(1.0, (likelihood / 1000.0) * 1.5):
                    exploit_day = min(179, published + rng.randint(0, 25))
            elif exploit_mode == "none":
                exploit_day = None
            parsed = []
            for r in ranges:
                intro = None if r["introduced"] is None else version_tuple(r["introduced"])
                fixed = None if r["fixed"] is None else version_tuple(r["fixed"])
                parsed.append((intro, fixed))
            advisories_list.append(
                {
                    "advisory_id": "ADV%04d" % aid,
                    "package": p,
                    "ranges": ranges,
                    "parsed_ranges": parsed,
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": published,
                    "planned_exploit_day": exploit_day,
                }
            )
            aid += 1

    return {
        "name": name,
        "seed": seed,
        "days": DAYS,
        "slots_per_day": slots_per_day,
        "packages": pkg_val,
        "deployments": deployments_list,
        "advisories": advisories_list,
    }


def simulate(scenario, policy_fn):
    pkg_val = scenario["packages"]
    slots = scenario["slots_per_day"]
    deployments = {}
    for d in scenario["deployments"]:
        deployments[d["deployment_id"]] = {
            "deployment_id": d["deployment_id"],
            "criticality": d["criticality"],
            "windows": d["windows"],
            "packages": dict(d["packages"]),
        }
    deps_by_pkg = {}
    for dep in deployments.values():
        for p in dep["packages"]:
            deps_by_pkg.setdefault(p, []).append(dep["deployment_id"])
    active = {}
    active_by_pkg = {}
    open_by_dep = {}
    publish_by_day = {}
    exploit_by_day = {}
    for adv in scenario["advisories"]:
        publish_by_day.setdefault(adv["published_day"], []).append(adv["advisory_id"])
        if adv["planned_exploit_day"] is not None:
            exploit_by_day.setdefault(adv["planned_exploit_day"], []).append(adv["advisory_id"])
    adv_by_id = {a["advisory_id"]: a for a in scenario["advisories"]}
    parsed_pkg_vts = {p: pkg_val[p]["vts"] for p in pkg_val}

    total_loss = 0
    peak_ms = 0.0
    total_policy_s = 0.0
    upgrades_count = 0

    def reconcile(dep_id, day):
        dep = deployments[dep_id]
        open_map = open_by_dep.setdefault(dep_id, {})
        for aid, exp in list(open_map.items()):
            adv = active[aid]
            pkg = adv["package"]
            if pkg not in dep["packages"]:
                del open_map[aid]
                continue
            ver = dep["packages"][pkg]
            if version_in_ranges(version_tuple(ver), adv["parsed_ranges"]):
                exp["version"] = ver
            else:
                del open_map[aid]
        for pkg, ver in dep["packages"].items():
            v_t = version_tuple(ver)
            for adv in active_by_pkg.get(pkg, ()):
                aid = adv["advisory_id"]
                if aid in open_map:
                    continue
                if version_in_ranges(v_t, adv["parsed_ranges"]):
                    open_map[aid] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": day + sla_days(adv["severity"]),
                    }

    for day in range(scenario["days"]):
        # reveal releases? releases are exposed via release_days <= day in context
        for aid in publish_by_day.get(day, ()):
            adv = adv_by_id[aid]
            active_entry = {
                "advisory_id": aid,
                "package": adv["package"],
                "ranges": adv["parsed_ranges"],
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["published_day"],
                "exploited_day": None,
                "parsed_ranges": adv["parsed_ranges"],
            }
            active[aid] = active_entry
            active_by_pkg.setdefault(adv["package"], []).append(active_entry)
            # publication opens exposures for every deployment with package version in range
            for dep_id in deps_by_pkg.get(adv["package"], ()):
                dep = deployments[dep_id]
                ver = dep["packages"][adv["package"]]
                if version_in_ranges(version_tuple(ver), adv["parsed_ranges"]):
                    open_by_dep.setdefault(dep_id, {})[aid] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "package": adv["package"],
                        "version": ver,
                        "opened_day": day,
                        "fix_by": day + sla_days(adv["severity"]),
                    }
        for aid in exploit_by_day.get(day, ()):
            if aid in active:
                active[aid]["exploited_day"] = day

        if slots > 0:
            needed_pkgs = set()
            needed_deps = set()
            open_exposures = []
            for dep_id, open_map in open_by_dep.items():
                for exp in open_map.values():
                    open_exposures.append(exp)
                    needed_pkgs.add(exp["package"])
                    needed_deps.add(dep_id)
            if open_exposures:
                ctx_deps = {}
                for dep_id in needed_deps:
                    dep = deployments[dep_id]
                    ctx_deps[dep_id] = {
                        "criticality": dep["criticality"],
                        "windows": dep["windows"],
                        "packages": dep["packages"],
                    }
                ctx_releases = {}
                for pkg in needed_pkgs:
                    info = pkg_val[pkg]
                    rels = []
                    for i, rday in enumerate(info["release_days"]):
                        if rday > day:
                            break
                        rels.append((info["vts"][i], info["versions"][i]))
                    ctx_releases[pkg] = rels
                ctx_advs = {}
                for pkg in needed_pkgs:
                    for adv in active_by_pkg.get(pkg, ()):
                        ctx_advs[adv["advisory_id"]] = {
                            "advisory_id": adv["advisory_id"],
                            "package": pkg,
                            "ranges": adv["ranges"],
                            "severity": adv["severity"],
                            "likelihood": adv["likelihood"],
                            "published_day": adv["published_day"],
                            "exploited_day": adv["exploited_day"],
                        }
                ctx = PlanningContext(day, slots, ctx_deps, ctx_releases, ctx_advs, open_exposures)
                t0 = time.perf_counter()
                upgrades = policy_fn(ctx)
                dt = time.perf_counter() - t0
                total_policy_s += dt
                peak_ms = max(peak_ms, dt * 1000.0)
                upgrades_count += len(upgrades)
                for u in upgrades:
                    dep = deployments[u["deployment_id"]]
                    dep["packages"][u["package"]] = u["version"]
                    reconcile(u["deployment_id"], day)

        # quarter loss for day d summed over exposures still open after plan
        for dep_id, open_map in open_by_dep.items():
            dep = deployments[dep_id]
            crit = dep["criticality"]
            for aid, exp in open_map.items():
                adv = active[aid]
                w = crit * adv["severity"]
                if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                    w *= 10
                if day > exp["fix_by"]:
                    w *= 5
                total_loss += w

    return {
        "loss": total_loss,
        "peak_ms": peak_ms,
        "policy_seconds": total_policy_s,
        "upgrades": upgrades_count,
    }


def default_quarters():
    return [
        make_quarter("balanced", 1101, deployments=24, packages=12, releases_per_pkg=8, advisories_per_pkg=5, pkgs_per_dep=4, slots_per_day=3),
        make_quarter("slot_pressure", 2202, deployments=30, packages=14, releases_per_pkg=8, advisories_per_pkg=6, pkgs_per_dep=4, slots_per_day=1),
        make_quarter("high_exploit", 3303, deployments=24, packages=12, releases_per_pkg=8, advisories_per_pkg=5, pkgs_per_dep=4, slots_per_day=4, exploit_mode="high"),
        make_quarter("multi_advisory", 4404, deployments=24, packages=10, releases_per_pkg=10, advisories_per_pkg=8, pkgs_per_dep=4, slots_per_day=5),
        make_quarter("sparse_windows", 5505, deployments=28, packages=12, releases_per_pkg=8, advisories_per_pkg=5, pkgs_per_dep=4, slots_per_day=6, window_mode="sparse"),
        make_quarter("max_scale", 6606, deployments=300, packages=100, releases_per_pkg=30, advisories_per_pkg=6, pkgs_per_dep=30, slots_per_day=25, window_mode="balanced"),
    ]


def run_paired(scenarios):
    results = []
    for sc in scenarios:
        t0 = time.perf_counter()
        ref = simulate(sc, reference_policy)
        ref_wall = time.perf_counter() - t0
        t0 = time.perf_counter()
        cand = simulate(sc, candidate_policy)
        cand_wall = time.perf_counter() - t0
        delta = cand["loss"] - ref["loss"]
        pct = (delta / ref["loss"] * 100.0) if ref["loss"] else 0.0
        results.append(
            {
                "quarter": sc["name"],
                "seed": sc["seed"],
                "reference_loss": ref["loss"],
                "candidate_loss": cand["loss"],
                "delta": delta,
                "pct_change": round(pct, 3),
                "outcome": "win" if delta < 0 else ("loss" if delta > 0 else "tie"),
                "reference_peak_ms": round(ref["peak_ms"], 2),
                "candidate_peak_ms": round(cand["peak_ms"], 2),
                "reference_wall_s": round(ref_wall, 2),
                "candidate_wall_s": round(cand_wall, 2),
                "reference_upgrades": ref["upgrades"],
                "candidate_upgrades": cand["upgrades"],
            }
        )
    wins = sum(1 for r in results if r["outcome"] == "win")
    losses = sum(1 for r in results if r["outcome"] == "loss")
    ties = sum(1 for r in results if r["outcome"] == "tie")
    mean_ref = sum(r["reference_loss"] for r in results) / len(results)
    mean_cand = sum(r["candidate_loss"] for r in results) / len(results)
    worst_delta = max(r["delta"] for r in results)
    worst_pct = max(r["pct_change"] for r in results)
    peak = max(r["candidate_peak_ms"] for r in results)
    return {
        "quarters": results,
        "summary": {
            "count": len(results),
            "wins": wins,
            "losses": losses,
            "ties": ties,
            "mean_reference_loss": round(mean_ref, 3),
            "mean_candidate_loss": round(mean_cand, 3),
            "mean_delta": round(mean_cand - mean_ref, 3),
            "mean_pct_change": round((mean_cand - mean_ref) / mean_ref * 100.0, 3) if mean_ref else 0.0,
            "worst_regression_abs": worst_delta,
            "worst_regression_pct": round(worst_pct, 3),
            "candidate_peak_ms": round(peak, 2),
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--quarter", default=None, help="only run named quarter")
    args = parser.parse_args(argv)
    scenarios = default_quarters()
    if args.quarter:
        scenarios = [s for s in scenarios if s["name"] == args.quarter]
    report = run_paired(scenarios)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("%-16s %14s %14s %10s %8s %10s %10s" % ("quarter", "ref_loss", "cand_loss", "delta_pct", "outcome", "ref_ms", "cand_ms"))
        for r in report["quarters"]:
            print(
                "%-16s %14d %14d %9.2f%% %8s %10.2f %10.2f"
                % (r["quarter"], r["reference_loss"], r["candidate_loss"], r["pct_change"], r["outcome"], r["reference_peak_ms"], r["candidate_peak_ms"])
            )
        print(json.dumps(report["summary"], indent=2, sort_keys=True))
    summary = report["summary"]
    if not (summary["mean_candidate_loss"] < summary["mean_reference_loss"] and summary["candidate_peak_ms"] < 500.0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
