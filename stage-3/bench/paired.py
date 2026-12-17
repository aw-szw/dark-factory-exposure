"""Paired synthetic multi-ecosystem quarter benchmark for the Stage-3 policies.

This module is a development/benchmark harness only. It is not imported by the
production server. It generates deterministic 180-day synthetic quarters with
ecosystems, dependencies, shared slots, yanks, freezes, and version-equivalence
traps, then compares the candidate policy against the exact Stage-3 starting
(reference) policy under the quarter-loss objective:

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
)
from app.versions import ECOSYSTEMS, try_version_key, version_key  # noqa: E402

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


def _ecosystem_versions(ecosystem, count):
    if ecosystem == "plain":
        return _versions(count)
    if ecosystem == "wren":
        special = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0-rc.1",
            "1.0.0",
        ]
        out = list(special[:count])
        minor = 0
        patch = 0
        while len(out) < count:
            patch += 1
            if patch >= 3:
                patch = 0
                minor += 1
            out.append("1.%d.%d" % (minor, patch))
        return out
    if ecosystem == "heron":
        special = [
            "1.0.dev0",
            "1.0a1",
            "1.0rc1",
            "1.0",
            "1.0.post1",
            "1.0.1",
        ]
        out = list(special[:count])
        minor = 1
        while len(out) < count:
            out.append("1.%d" % minor)
            minor += 1
        return out
    special = [
        "1.0~rc1",
        "1.0~rc2",
        "1.0",
        "1.0-1",
        "1.0-2",
        "1.0.1",
    ]
    out = list(special[:count])
    minor = 1
    while len(out) < count:
        out.append("1.%d" % minor)
        minor += 1
    return out


def _equiv_text(ecosystem, text, variant):
    if ecosystem == "plain":
        return text
    if ecosystem == "wren":
        return text + "+b.%d" % (variant % 7 + 1)
    if ecosystem == "heron":
        return "0!" + text if variant % 2 else text
    return "0:" + text if variant % 2 else text


def _ranges_for(rng, versions, ecosystem, variant):
    n = len(versions)
    start_choices = [0, 0, 0, 1, 2] if n > 3 else [0]
    a = rng.choice(start_choices)
    a = min(a, n - 1)
    span = rng.randint(1, max(1, min(8, n - a)))
    b = min(n, a + span)
    intro = _equiv_text(ecosystem, versions[a], variant)
    fixed = None if b >= n else _equiv_text(ecosystem, versions[b], variant + 1)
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
    freeze_mode="some",
    yank_rate=0.15,
    ecosystems=ECOSYSTEMS,
    dependency_mode="some",
):
    rng = random.Random(seed)
    ecosystems = tuple(ecosystems)
    pkg_names = ["pkg%03d" % i for i in range(packages)]
    pkg_keys = [
        (ecosystems[i % len(ecosystems)], pkg_names[i // len(ecosystems)])
        for i in range(packages)
    ]
    pkg_val = {}
    for key in pkg_keys:
        eco, _pkg = key
        versions = _ecosystem_versions(eco, releases_per_pkg)
        vts = [version_key(eco, v) for v in versions]
        release_days = [0]
        n = len(versions)
        budget = 150
        for i in range(1, n):
            remaining = n - i
            max_step = max(0, (budget - release_days[-1]))
            step = rng.randint(0, max(1, max_step // max(1, remaining)))
            release_days.append(min(179, release_days[-1] + step))
        yanked_days = [None] * n
        for i in range(2, n):
            if rng.random() < yank_rate:
                yanked_days[i] = min(179, release_days[i] + rng.randint(0, 30))
        pkg_val[key] = {
            "versions": versions,
            "vts": vts,
            "release_days": release_days,
            "yanked_days": yanked_days,
            "yanked_count": sum(1 for y in yanked_days if y is not None),
        }

    requires = {}
    if dependency_mode != "none":
        by_eco = {}
        for key in pkg_keys:
            by_eco.setdefault(key[0], []).append(key)
        for eco, keys in by_eco.items():
            if len(keys) < 2:
                continue
            for idx, key in enumerate(keys):
                if idx + 1 >= len(keys):
                    continue
                if dependency_mode == "sparse" and idx % 3 == 1:
                    continue
                target_key = keys[idx + 1]
                target_info = pkg_val[target_key]
                target_vts = target_info["vts"]
                nt = len(target_vts)
                _eco, pkg = key
                for i, vt in enumerate(pkg_val[key]["vts"]):
                    intro = target_vts[0]
                    fixed_idx = i + 2
                    fixed = target_vts[fixed_idx] if fixed_idx < nt else None
                    requires[(eco, pkg, vt)] = (
                        (target_key[1], [(intro, fixed)]),
                    )

    deployments_list = []
    total_freezes = 0
    for i in range(deployments):
        if window_mode == "sparse":
            wcount = rng.choice([1, 1, 1, 2])
        elif window_mode == "dense":
            wcount = rng.randint(4, 7)
        else:
            wcount = rng.randint(2, 5)
        windows = sorted(rng.sample(range(7), wcount))
        chosen = sorted(rng.sample(pkg_keys, min(pkgs_per_dep, packages)))
        dep_packages = {}
        for j, key in enumerate(chosen):
            eco = key[0]
            base = pkg_val[key]["versions"][0]
            if eco != "plain" and j % 3 == 1:
                dep_packages[key] = _equiv_text(eco, base, i + j)
            else:
                dep_packages[key] = base
        freezes = []
        if freeze_mode == "some":
            if i % 3 == 0:
                start = rng.randint(10, 140)
                end = start + rng.randint(14, 28)
                freezes.append({"from": start, "until": end, "day": start})
        elif freeze_mode == "heavy":
            for _ in range(rng.randint(1, 2)):
                start = rng.randint(5, 145)
                end = start + rng.randint(14, 35)
                freezes.append({"from": start, "until": end, "day": start})
        total_freezes += len(freezes)
        deployments_list.append(
            {
                "deployment_id": "dep%04d" % i,
                "criticality": rng.randint(1, 5),
                "windows": windows,
                "packages": dep_packages,
                "freezes": freezes,
            }
        )

    advisories_list = []
    sev_choices = [10, 25, 40, 50, 70, 75, 85, 90, 95, 100]
    aid = 0
    for key in pkg_keys:
        eco, pkg = key
        info = pkg_val[key]
        vers = info["versions"]
        for _ in range(advisories_per_pkg):
            published = rng.randint(0, 165)
            severity = rng.choice(sev_choices)
            likelihood = rng.choice([0, 50, 150, 300, 500, 700, 850, 950, 1000, 1000])
            ranges = _ranges_for(rng, vers, eco, aid)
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
                intro = None if r["introduced"] is None else version_key(eco, r["introduced"])
                fixed = None if r["fixed"] is None else version_key(eco, r["fixed"])
                parsed.append((intro, fixed))
            advisories_list.append(
                {
                    "advisory_id": "ADV%04d" % aid,
                    "ecosystem": eco,
                    "package": pkg,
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
        "requires": requires,
        "meta": {
            "deployments": deployments,
            "packages": packages,
            "release_ecosystems": list(ecosystems),
            "releases_per_pkg": releases_per_pkg,
            "advisories_per_pkg": advisories_per_pkg,
            "slots_per_day": slots_per_day,
            "yanked_releases": sum(v["yanked_count"] for v in pkg_val.values()),
            "freezes": total_freezes,
            "window_mode": window_mode,
            "exploit_mode": exploit_mode,
            "freeze_mode": freeze_mode,
            "dependency_mode": dependency_mode,
            "dependencies": len(requires),
        },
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
            "freezes": list(d["freezes"]),
        }
    deps_by_pkg = {}
    for dep in deployments.values():
        for key in dep["packages"]:
            deps_by_pkg.setdefault(key, []).append(dep["deployment_id"])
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

    total_loss = 0
    peak_ms = 0.0
    total_policy_s = 0.0
    upgrades_count = 0

    def reconcile(dep_id, day):
        dep = deployments[dep_id]
        open_map = open_by_dep.setdefault(dep_id, {})
        for aid, exp in list(open_map.items()):
            adv = active[aid]
            key = (adv["ecosystem"], adv["package"])
            if key not in dep["packages"]:
                del open_map[aid]
                continue
            ver = dep["packages"][key]
            if version_in_ranges(version_key(adv["ecosystem"], ver), adv["parsed_ranges"]):
                exp["version"] = ver
            else:
                del open_map[aid]
        for key, ver in dep["packages"].items():
            eco, pkg = key
            v_t = version_key(eco, ver)
            for adv in active_by_pkg.get(key, ()):
                aid = adv["advisory_id"]
                if aid in open_map:
                    continue
                if version_in_ranges(v_t, adv["parsed_ranges"]):
                    open_map[aid] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": day + sla_days(adv["severity"]),
                    }

    for day in range(scenario["days"]):
        for aid in publish_by_day.get(day, ()):
            adv = adv_by_id[aid]
            active_entry = {
                "advisory_id": aid,
                "ecosystem": adv["ecosystem"],
                "package": adv["package"],
                "ranges": adv["parsed_ranges"],
                "severity": adv["severity"],
                "likelihood": adv["likelihood"],
                "published_day": adv["published_day"],
                "exploited_day": None,
                "parsed_ranges": adv["parsed_ranges"],
            }
            active[aid] = active_entry
            key = (adv["ecosystem"], adv["package"])
            active_by_pkg.setdefault(key, []).append(active_entry)
            for dep_id in deps_by_pkg.get(key, ()):
                dep = deployments[dep_id]
                ver = dep["packages"][key]
                if version_in_ranges(version_key(adv["ecosystem"], ver), adv["parsed_ranges"]):
                    open_by_dep.setdefault(dep_id, {})[aid] = {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": adv["ecosystem"],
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
                    needed_pkgs.add((exp["ecosystem"], exp["package"]))
                    needed_deps.add(dep_id)
            if open_exposures:
                ctx_pkgs = set(needed_pkgs)
                for dep_id in needed_deps:
                    ctx_pkgs.update(deployments[dep_id]["packages"].keys())
                ctx_deps = {}
                for dep_id in needed_deps:
                    dep = deployments[dep_id]
                    known_freezes = [
                        (f["from"], f["until"])
                        for f in dep["freezes"]
                        if f["day"] <= day
                    ]
                    frozen = any(f <= day <= u for f, u in known_freezes)
                    ctx_deps[dep_id] = {
                        "criticality": dep["criticality"],
                        "windows": dep["windows"],
                        "packages": dict(dep["packages"]),
                        "freezes": known_freezes,
                        "frozen": frozen,
                    }
                ctx_releases = {}
                yanked = set()
                for key in ctx_pkgs:
                    info = pkg_val[key]
                    rels = []
                    for i, rday in enumerate(info["release_days"]):
                        if rday > day:
                            break
                        rels.append((info["vts"][i], info["versions"][i]))
                        yday = info["yanked_days"][i]
                        if yday is not None and yday <= day:
                            yanked.add((key[0], key[1], info["vts"][i]))
                    ctx_releases[key] = rels
                ctx_advs = {}
                for key in ctx_pkgs:
                    for adv in active_by_pkg.get(key, ()):
                        ctx_advs[adv["advisory_id"]] = {
                            "advisory_id": adv["advisory_id"],
                            "ecosystem": adv["ecosystem"],
                            "package": adv["package"],
                            "ranges": adv["parsed_ranges"],
                            "severity": adv["severity"],
                            "likelihood": adv["likelihood"],
                            "published_day": adv["published_day"],
                            "exploited_day": adv["exploited_day"],
                        }
                ctx_requires = {}
                scenario_requires = scenario.get("requires", {})
                for key in ctx_pkgs:
                    info = pkg_val[key]
                    for i, vt in enumerate(info["vts"]):
                        if info["release_days"][i] <= day:
                            req = scenario_requires.get((key[0], key[1], vt))
                            if req is not None:
                                ctx_requires[(key[0], key[1], vt)] = req
                ctx = PlanningContext(
                    day,
                    slots,
                    ctx_deps,
                    ctx_releases,
                    ctx_advs,
                    open_exposures,
                    yanked,
                    requires=ctx_requires,
                )
                t0 = time.perf_counter()
                upgrades = policy_fn(ctx)
                dt = time.perf_counter() - t0
                total_policy_s += dt
                peak_ms = max(peak_ms, dt * 1000.0)
                upgrades_count += len(upgrades)
                for u in upgrades:
                    dep = deployments[u["deployment_id"]]
                    dep["packages"][(u["ecosystem"], u["package"])] = u["version"]
                    reconcile(u["deployment_id"], day)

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
        make_quarter(
            "shared_slots",
            1101,
            deployments=40,
            packages=16,
            releases_per_pkg=10,
            advisories_per_pkg=5,
            pkgs_per_dep=6,
            slots_per_day=4,
            freeze_mode="some",
            yank_rate=0.15,
        ),
        make_quarter(
            "plain_pressure",
            2202,
            deployments=40,
            packages=16,
            releases_per_pkg=10,
            advisories_per_pkg=6,
            pkgs_per_dep=6,
            slots_per_day=2,
            exploit_mode="high",
            freeze_mode="some",
            yank_rate=0.2,
        ),
        make_quarter(
            "exotic_leverage",
            3303,
            deployments=48,
            packages=16,
            releases_per_pkg=12,
            advisories_per_pkg=5,
            pkgs_per_dep=6,
            slots_per_day=3,
            window_mode="sparse",
            freeze_mode="heavy",
            yank_rate=0.2,
        ),
        make_quarter(
            "multi_adv_yanks",
            4404,
            deployments=30,
            packages=12,
            releases_per_pkg=12,
            advisories_per_pkg=8,
            pkgs_per_dep=5,
            slots_per_day=5,
            freeze_mode="some",
            yank_rate=0.35,
        ),
        make_quarter(
            "freeze_cliffs",
            5505,
            deployments=36,
            packages=16,
            releases_per_pkg=10,
            advisories_per_pkg=6,
            pkgs_per_dep=6,
            slots_per_day=4,
            window_mode="balanced",
            exploit_mode="high",
            freeze_mode="heavy",
            yank_rate=0.15,
        ),
        make_quarter(
            "max_scale",
            6606,
            deployments=300,
            packages=100,
            releases_per_pkg=30,
            advisories_per_pkg=6,
            pkgs_per_dep=30,
            slots_per_day=25,
            window_mode="balanced",
            freeze_mode="some",
            yank_rate=0.1,
            dependency_mode="none",
        ),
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
                "meta": sc["meta"],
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
