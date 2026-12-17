"""Paired synthetic multi-ecosystem Stage-4 quarter benchmark.

Development/benchmark harness only; never imported by the production server.
It generates deterministic 180-day synthetic Stage-4 quarters covering:

* accepted risk and expiring acceptances before sparse windows/freezes,
* heterogeneous per-team upgrade execution (failures/retries),
* advisory amendments and withdrawals,
* late scans and late-reported exploits (``since``),
* multi-ecosystem dependencies, shared slots, yanks, and freezes,
* multi-seed mixed fleets with plain high-severity work alongside
  multi-package shared-slot wren/heron/crane dependency closures,
* max-scale banded dependency fleets.

The candidate policy is compared against the exact Stage-4 starting policy
(Stage-3 reference minus plan-day accepted exposures) under the quarter-loss
objective:

    L = sum_d sum_{e open after day d plan applied} weight(e, d)

with Stage-4 weight (accepted day -> 0), dynamic amended-severity ``fix_by``,
withdrawals, late exploits, and failed team upgrades. Only information known
up to the current simulated day is placed in the planning context.
"""

import argparse
import hashlib
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.policy import (  # noqa: E402
    PlanningContext,
    _DependencyModel,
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


def _parse_ranges(ecosystem, ranges):
    parsed = []
    for r in ranges:
        intro = None if r["introduced"] is None else version_key(ecosystem, r["introduced"])
        fixed = None if r["fixed"] is None else version_key(ecosystem, r["fixed"])
        parsed.append((intro, fixed))
    return parsed


def _default_team_rates(count):
    cycle = [0.3, 0.55, 0.8, 1.0]
    return {"team%02d" % i: cycle[i % len(cycle)] for i in range(count)}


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
    teams=4,
    team_rates=None,
    acceptance_rate=0.45,
    amendment_rate=0.35,
    withdrawal_rate=0.12,
    late_exploit_rate=0.25,
    late_scan_events=24,
    scan_period=5,
):
    rng = random.Random(seed)
    ecosystems = tuple(ecosystems)
    if team_rates is None:
        team_rates = _default_team_rates(teams)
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
    team_ids = sorted(team_rates)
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
                "team_id": team_ids[i % len(team_ids)],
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
            advisories_list.append(
                {
                    "advisory_id": "ADV%04d" % aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": ranges,
                    "parsed_ranges": _parse_ranges(eco, ranges),
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": published,
                    "planned_exploit_day": exploit_day,
                }
            )
            aid += 1

    deps_by_pkg = {}
    for dep in deployments_list:
        for key in dep["packages"]:
            deps_by_pkg.setdefault(key, []).append(dep["deployment_id"])

    amendments = []
    withdrawals = []
    acceptance_events = []
    late_exploit_events = []
    for adv in advisories_list:
        aid = adv["advisory_id"]
        eco = adv["ecosystem"]
        pkg = adv["package"]
        key = (eco, pkg)
        published = adv["published_day"]
        vers = pkg_val[key]["versions"]

        withdrawn_day = None
        if rng.random() < withdrawal_rate:
            wday = min(179, published + rng.randint(4, 55))
            withdrawn_day = wday
            adv["planned_withdrawn_day"] = wday
            withdrawals.append({"advisory_id": aid, "day": wday})

        if rng.random() < amendment_rate:
            aday = min(179, published + rng.randint(2, 45))
            if withdrawn_day is not None:
                aday = min(aday, max(published, withdrawn_day - 1))
            if aday >= published:
                use_sev = rng.random() < 0.75
                use_rng = rng.random() < 0.55 or not use_sev
                new_sev = None
                if use_sev:
                    choices = [s for s in sev_choices if s != adv["severity"]]
                    new_sev = rng.choice(choices)
                new_ranges = None
                if use_rng:
                    raw = _ranges_for(rng, vers, eco, rng.randint(500, 10000))
                    new_ranges = {
                        "raw": raw,
                        "parsed": _parse_ranges(eco, raw),
                    }
                amendments.append(
                    {
                        "advisory_id": aid,
                        "day": aday,
                        "severity": new_sev,
                        "new_ranges": new_ranges,
                    }
                )

        if (
            adv["planned_exploit_day"] is None
            and withdrawn_day is None
            and rng.random() < late_exploit_rate
        ):
            flag_day = min(179, published + rng.randint(6, 45))
            max_back = min(14, flag_day - published)
            since = flag_day - (rng.randint(1, max_back) if max_back >= 1 else 0)
            since = max(published, since)
            adv["planned_late_exploit_day"] = flag_day
            adv["planned_exploit_since"] = since
            late_exploit_events.append(
                {"advisory_id": aid, "day": flag_day, "since": since}
            )

        if withdrawn_day is None and rng.random() < acceptance_rate:
            candidates = deps_by_pkg.get(key, [])
            if candidates:
                chosen = rng.sample(candidates, min(len(candidates), rng.choice([1, 2, 2, 3])))
                for dep_id in chosen:
                    from_day = min(175, published + rng.choice([0, 0, 1, 2, 4, 7, 10, 14]))
                    if from_day < published:
                        from_day = published
                    until = min(179, from_day + rng.choice([5, 7, 10, 14, 18, 21, 30]))
                    acceptance_events.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": aid,
                            "from": from_day,
                            "until": until,
                            "day": from_day,
                        }
                    )

    late_scan_specs = []
    dep_ids = [d["deployment_id"] for d in deployments_list]
    for _ in range(late_scan_events):
        ev_day = rng.randint(16, 178)
        scan_day = max(0, ev_day - rng.randint(2, 10))
        late_scan_specs.append(
            {
                "deployment_id": rng.choice(dep_ids),
                "event_day": ev_day,
                "scan_day": scan_day,
            }
        )

    return {
        "name": name,
        "seed": seed,
        "days": DAYS,
        "slots_per_day": slots_per_day,
        "packages": pkg_val,
        "deployments": deployments_list,
        "advisories": advisories_list,
        "requires": requires,
        "team_rates": dict(team_rates),
        "scan_period": scan_period,
        "amendments": amendments,
        "withdrawals": withdrawals,
        "acceptances": acceptance_events,
        "late_exploit_events": late_exploit_events,
        "late_scan_specs": late_scan_specs,
        "meta": {
            "deployments": deployments,
            "packages": packages,
            "teams": len(team_rates),
            "team_rates": dict(team_rates),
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
            "acceptances": len(acceptance_events),
            "amendments": len(amendments),
            "withdrawals": len(withdrawals),
            "late_exploits": len(late_exploit_events),
            "late_scans": len(late_scan_specs),
        },
    }


def _adv_matches(adv, version_text):
    key = try_version_key(adv["ecosystem"], version_text)
    if key is None:
        return False
    return version_in_ranges(key, adv["parsed_ranges"])


def _accepted_until(accept_map, dep_id, adv_id, day):
    best = None
    for from_day, until_day in accept_map.get((dep_id, adv_id), ()):
        if from_day <= day <= until_day:
            if best is None or until_day > best:
                best = until_day
    return best


def _executes(seed, team_id, day, dep_id, eco, pkg, target_text, rate):
    raw = "%s|%s|%s|%s|%s|%s|%s" % (seed, team_id, day, dep_id, eco, pkg, target_text)
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    pick = int.from_bytes(digest[:4], "big") % 10000
    return pick < int(round(rate * 10000))


def validate_plan(ctx, upgrades):
    rule3 = 0
    rule4 = 0
    dm = _DependencyModel(ctx)
    used_pairs = set()
    paid_slots = set()
    slots_used = 0
    assigns = {}
    for u in upgrades:
        dep_id = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        dep = ctx.deployments.get(dep_id)
        if dep is None:
            rule3 += 1
            continue
        if dep.get("frozen", False) or ctx.day % 7 not in dep["windows"]:
            rule3 += 1
            continue
        pair = (eco, pkg)
        if pair not in dep["packages"]:
            rule3 += 1
            continue
        cur_vt = try_version_key(eco, dep["packages"][pair])
        rel_map = {vtext: vt for vt, vtext in ctx.releases.get((eco, pkg), [])}
        if u["version"] not in rel_map:
            rule3 += 1
            continue
        target_vt = rel_map[u["version"]]
        if cur_vt is None or target_vt <= cur_vt:
            rule3 += 1
            continue
        if (eco, pkg, target_vt) in ctx.yanked:
            rule3 += 1
            continue
        upair = (dep_id, eco, pkg)
        if upair in used_pairs:
            rule3 += 1
            continue
        used_pairs.add(upair)
        assigns.setdefault(dep_id, {})[pair] = target_vt
        if eco == "plain":
            slots_used += 1
            paid_slots.add((eco, pkg, target_vt))
        else:
            slot_key = (eco, pkg, target_vt)
            if slot_key not in paid_slots:
                paid_slots.add(slot_key)
                slots_used += 1
    if slots_used > ctx.slots:
        rule3 += 1
    for dep_id, assign in assigns.items():
        try:
            valid = dm.for_dep(dep_id).valid_plan(assign)
        except Exception:
            valid = False
        if not valid:
            rule3 += 1

    if slots_used < ctx.slots:
        remaining = ctx.slots - slots_used
        for e in ctx.open_exposures:
            if e.get("accepted_until") is not None:
                continue
            dep_id = e["deployment_id"]
            dep = ctx.deployments.get(dep_id)
            if dep is None or dep.get("frozen", False):
                continue
            if ctx.day % 7 not in dep["windows"]:
                continue
            eco = e["ecosystem"]
            pkg = e["package"]
            pair = (eco, pkg)
            if (dep_id, eco, pkg) in used_pairs:
                continue
            cur_text = dep["packages"].get(pair)
            if cur_text is None:
                continue
            cur_vt = try_version_key(eco, cur_text)
            if cur_vt is None:
                continue
            adv = ctx.advisories.get(e["advisory_id"])
            if adv is None:
                continue
            dep_data = dm.for_dep(dep_id)
            base = assigns.get(dep_id, {})
            found = False
            for vt, _vtext in ctx.releases.get(pair, []):
                if vt <= cur_vt or (eco, pkg, vt) in ctx.yanked:
                    continue
                if version_in_ranges(vt, adv["ranges"]):
                    continue
                res = dep_data.solve_closure(
                    base, {pair: vt}, paid_slots, remaining, node_limit=30000
                )
                if res is not None:
                    found = True
                    break
            if found:
                rule4 += 1
                break
    return rule3, rule4


def _team_reliability(plans, scan_events, deps_by_id, current_day):
    scans_by_dep = {}
    for dep_id, events in scan_events.items():
        scans_by_dep[dep_id] = sorted(events, key=lambda x: (x[0], x[1]))
    groups = {}
    for rec in plans:
        dep = deps_by_id.get(rec["deployment_id"])
        if dep is None:
            continue
        key = (rec["deployment_id"], rec["ecosystem"], rec["package"])
        groups.setdefault(key, []).append(
            (rec["day"], rec["seq"], dep["team_id"], rec["target_vt"])
        )
    totals = {}
    successes = {}
    for (dep_id, eco, pkg), items in groups.items():
        items.sort(key=lambda item: (item[0], item[1]))
        scans = scans_by_dep.get(dep_id, ())
        for idx, (plan_day, plan_seq, team_id, target_vt) in enumerate(items):
            if plan_day >= current_day:
                continue
            next_key = None
            if idx + 1 < len(items):
                next_key = (items[idx + 1][0], items[idx + 1][1])
            success = False
            for scan_day, scan_seq, pkgs in scans:
                scan_key = (scan_day, scan_seq)
                if scan_key <= (plan_day, plan_seq):
                    continue
                if next_key is not None and scan_key >= next_key:
                    break
                if (eco, pkg) not in pkgs:
                    success = True
                    break
                actual_vt = try_version_key(eco, pkgs[(eco, pkg)])
                if (
                    target_vt is not None
                    and actual_vt is not None
                    and actual_vt >= target_vt
                ):
                    success = True
                    break
            totals[team_id] = totals.get(team_id, 0) + 1
            if success:
                successes[team_id] = successes.get(team_id, 0) + 1
    out = {}
    for team_id, total in totals.items():
        success = successes.get(team_id, 0)
        out[team_id] = max(100, ((success + 2) * 1000) // (total + 2))
    return out


def simulate(scenario, policy_fn, validate=False):
    pkg_val = scenario["packages"]
    slots = scenario["slots_per_day"]
    team_rates = scenario["team_rates"]
    deps_by_id = {}
    obs_packages = {}
    actual_packages = {}
    for d in scenario["deployments"]:
        dep_id = d["deployment_id"]
        deps_by_id[dep_id] = d
        actual_packages[dep_id] = dict(d["packages"])
        obs_packages[dep_id] = dict(d["packages"])
    deps_by_pkg = {}
    for dep_id, dep in deps_by_id.items():
        for key in dep["packages"]:
            deps_by_pkg.setdefault(key, []).append(dep_id)

    adv_templates = {a["advisory_id"]: a for a in scenario["advisories"]}
    active = {}
    active_by_pkg = {}
    publish_by_day = {}
    exploit_by_day = {}
    for adv in scenario["advisories"]:
        publish_by_day.setdefault(adv["published_day"], []).append(adv["advisory_id"])
        if adv["planned_exploit_day"] is not None:
            exploit_by_day.setdefault(adv["planned_exploit_day"], []).append(
                (adv["advisory_id"], adv["planned_exploit_day"])
            )
    for ev in scenario["late_exploit_events"]:
        exploit_by_day.setdefault(ev["day"], []).append(
            (ev["advisory_id"], ev["since"])
        )
    amend_by_day = {}
    for ev in scenario["amendments"]:
        amend_by_day.setdefault(ev["day"], []).append(ev)
    withdraw_by_day = {}
    for ev in scenario["withdrawals"]:
        withdraw_by_day.setdefault(ev["day"], []).append(ev["advisory_id"])
    accept_map = {}
    for acc in scenario["acceptances"]:
        accept_map.setdefault(
            (acc["deployment_id"], acc["advisory_id"]), []
        ).append((acc["from"], acc["until"]))
    late_scan_by_day = {}
    for spec in scenario["late_scan_specs"]:
        late_scan_by_day.setdefault(spec["event_day"], []).append(spec)

    scan_period = scenario.get("scan_period", 5)
    scan_events = {dep_id: [(0, 0, dict(actual_packages[dep_id]))] for dep_id in deps_by_id}
    best_scan = {dep_id: (0, 0) for dep_id in deps_by_id}
    seq = 1
    obs_open = {}
    actual_open = {}
    actual_history = {dep_id: {} for dep_id in deps_by_id}
    plans = []
    total_loss = 0
    peak_ms = 0.0
    total_policy_s = 0.0
    upgrades_count = 0
    failures_count = 0
    rule3_violations = 0
    rule4_violations = 0
    validated_plans = 0

    def reconcile(open_map, dep_id, packages, day):
        open_for_dep = open_map.setdefault(dep_id, {})
        for aid, exp in list(open_for_dep.items()):
            adv = active.get(aid)
            if adv is None or adv.get("withdrawn_day") is not None:
                del open_for_dep[aid]
                continue
            key = (adv["ecosystem"], adv["package"])
            ver = packages.get(key)
            if ver is None or not _adv_matches(adv, ver):
                del open_for_dep[aid]
            else:
                exp["version"] = ver
        for key, ver in packages.items():
            for adv in active_by_pkg.get(key, ()):
                if adv.get("withdrawn_day") is not None:
                    continue
                aid = adv["advisory_id"]
                if aid in open_for_dep:
                    continue
                if _adv_matches(adv, ver):
                    open_for_dep[aid] = {"opened_day": day, "version": ver}

    def reconcile_deps(open_map, dep_ids, packages_by_dep, day):
        for dep_id in dep_ids:
            reconcile(open_map, dep_id, packages_by_dep[dep_id], day)

    def current_open_exposures(obs_map, day):
        out = []
        for dep_id, open_map in obs_map.items():
            dep = deps_by_id[dep_id]
            for aid, exp in open_map.items():
                adv = active.get(aid)
                if adv is None or adv.get("withdrawn_day") is not None:
                    continue
                eco = adv["ecosystem"]
                pkg = adv["package"]
                fix_by = exp["opened_day"] + sla_days(adv["severity"])
                item = {
                    "deployment_id": dep_id,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": exp["version"],
                    "opened_day": exp["opened_day"],
                    "fix_by": fix_by,
                }
                until = _accepted_until(accept_map, dep_id, aid, day)
                if until is not None:
                    item["accepted_until"] = until
                out.append(item)
        return out

    for day in range(scenario["days"]):
        # Scheduled scanner reports (only when a change is eventually observed).
        if day > 0 and scan_period > 0:
            for idx, dep_id in enumerate(sorted(deps_by_id)):
                dep = deps_by_id[dep_id]
                if day % scan_period != (idx % scan_period):
                    continue
                snap = dict(actual_packages[dep_id])
                scan_events[dep_id].append((day, seq, snap))
                seq += 1
                if (day, scan_events[dep_id][-1][1]) > best_scan[dep_id]:
                    best_scan[dep_id] = (day, scan_events[dep_id][-1][1])
                    obs_packages[dep_id] = dict(snap)
                    reconcile(obs_open, dep_id, obs_packages[dep_id], day)

        # Late scans accepted today, reporting an earlier deployment snapshot.
        for spec in late_scan_by_day.get(day, ()):
            dep_id = spec["deployment_id"]
            scan_day = spec["scan_day"]
            snap = actual_history.get(dep_id, {}).get(scan_day, dict(actual_packages[dep_id]))
            scan_events[dep_id].append((scan_day, seq, dict(snap)))
            event_key = (scan_day, seq)
            seq += 1
            if event_key > best_scan[dep_id]:
                best_scan[dep_id] = event_key
                obs_packages[dep_id] = dict(snap)
                reconcile(obs_open, dep_id, obs_packages[dep_id], scan_day)

        # Advisories published today.
        for aid in publish_by_day.get(day, ()):
            template = adv_templates[aid]
            entry = {
                "advisory_id": aid,
                "ecosystem": template["ecosystem"],
                "package": template["package"],
                "parsed_ranges": list(template["parsed_ranges"]),
                "severity": template["severity"],
                "likelihood": template["likelihood"],
                "published_day": template["published_day"],
                "exploited_day": None,
                "withdrawn_day": None,
            }
            active[aid] = entry
            key = (entry["ecosystem"], entry["package"])
            active_by_pkg.setdefault(key, []).append(entry)
            dep_ids = deps_by_pkg.get(key, ())
            reconcile_deps(actual_open, dep_ids, actual_packages, day)
            reconcile_deps(obs_open, dep_ids, obs_packages, day)

        # Amendments and withdrawals.
        for ev in amend_by_day.get(day, ()):
            adv = active.get(ev["advisory_id"])
            if adv is None or adv.get("withdrawn_day") is not None:
                continue
            if ev["severity"] is not None:
                adv["severity"] = ev["severity"]
            if ev["new_ranges"] is not None:
                adv["parsed_ranges"] = list(ev["new_ranges"]["parsed"])
            key = (adv["ecosystem"], adv["package"])
            dep_ids = deps_by_pkg.get(key, ())
            reconcile_deps(actual_open, dep_ids, actual_packages, day)
            reconcile_deps(obs_open, dep_ids, obs_packages, day)
        for aid in withdraw_by_day.get(day, ()):
            adv = active.get(aid)
            if adv is None or adv.get("withdrawn_day") is not None:
                continue
            adv["withdrawn_day"] = day
            key = (adv["ecosystem"], adv["package"])
            active_by_pkg[key] = [
                x for x in active_by_pkg.get(key, ()) if x["advisory_id"] != aid
            ]
            dep_ids = deps_by_pkg.get(key, ())
            reconcile_deps(actual_open, dep_ids, actual_packages, day)
            reconcile_deps(obs_open, dep_ids, obs_packages, day)

        # Live and late-reported exploits.
        for aid, since_day in exploit_by_day.get(day, ()):
            adv = active.get(aid)
            if adv is None or adv.get("withdrawn_day") is not None:
                continue
            if adv["exploited_day"] is None:
                adv["exploited_day"] = since_day

        # Plan based only on observed state and currently known records.
        if slots > 0:
            open_exposures = current_open_exposures(obs_open, day)
            if open_exposures:
                needed_deps = {e["deployment_id"] for e in open_exposures}
                needed_pkgs = set()
                for dep_id in needed_deps:
                    needed_pkgs.update(obs_packages[dep_id].keys())
                for e in open_exposures:
                    needed_pkgs.add((e["ecosystem"], e["package"]))
                reliability = _team_reliability(plans, scan_events, deps_by_id, day)
                ctx_deps = {}
                for dep_id in needed_deps:
                    dep = deps_by_id[dep_id]
                    known_freezes = [
                        (f["from"], f["until"])
                        for f in dep["freezes"]
                        if f["day"] <= day
                    ]
                    frozen = any(f <= day <= u for f, u in known_freezes)
                    ctx_deps[dep_id] = {
                        "team_id": dep["team_id"],
                        "criticality": dep["criticality"],
                        "windows": dep["windows"],
                        "packages": dict(obs_packages[dep_id]),
                        "freezes": known_freezes,
                        "frozen": frozen,
                        "reliability": reliability.get(dep["team_id"], 1000),
                    }
                ctx_releases = {}
                yanked = set()
                for key in needed_pkgs:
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
                for adv in active.values():
                    if adv["published_day"] > day:
                        continue
                    key = (adv["ecosystem"], adv["package"])
                    if key not in needed_pkgs:
                        continue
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
                for key in needed_pkgs:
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
                if validate:
                    r3, r4 = validate_plan(ctx, upgrades)
                    rule3_violations += r3
                    rule4_violations += r4
                    validated_plans += 1
                plan_seq = seq
                seq += 1
                for u in upgrades:
                    dep_id = u["deployment_id"]
                    dep = deps_by_id[dep_id]
                    eco = u["ecosystem"]
                    pkg = u["package"]
                    target_text = u["version"]
                    target_vt = version_key(eco, target_text)
                    key = (eco, pkg)
                    rate = team_rates.get(dep["team_id"], 1.0)
                    plans.append(
                        {
                            "day": day,
                            "seq": plan_seq,
                            "deployment_id": dep_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "target_vt": target_vt,
                        }
                    )
                    if _executes(
                        scenario["seed"],
                        dep["team_id"],
                        day,
                        dep_id,
                        eco,
                        pkg,
                        target_text,
                        rate,
                    ):
                        actual_packages[dep_id][key] = target_text
                        reconcile(actual_open, dep_id, actual_packages[dep_id], day)
                    else:
                        failures_count += 1

        for dep_id in deps_by_id:
            actual_history[dep_id][day] = dict(actual_packages[dep_id])

        # Quarter loss uses actual running state and currently known advisory data.
        for dep_id, open_map in actual_open.items():
            dep = deps_by_id[dep_id]
            crit = dep["criticality"]
            for aid, exp in open_map.items():
                adv = active.get(aid)
                if adv is None or adv.get("withdrawn_day") is not None:
                    continue
                severity = adv["severity"]
                weight = crit * severity
                if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                    weight *= 10
                fix_by = exp["opened_day"] + sla_days(severity)
                if day > fix_by:
                    weight *= 5
                if _accepted_until(accept_map, dep_id, aid, day) is not None:
                    weight = 0
                total_loss += weight

    return {
        "loss": total_loss,
        "peak_ms": peak_ms,
        "policy_seconds": total_policy_s,
        "upgrades": upgrades_count,
        "upgrade_failures": failures_count,
        "validated_plans": validated_plans,
        "rule3_violations": rule3_violations,
        "rule4_violations": rule4_violations,
    }


def mixed_closure_quarters():
    return [
        make_quarter(
            name,
            seed,
            deployments=36,
            packages=16,
            releases_per_pkg=12,
            advisories_per_pkg=6,
            pkgs_per_dep=8,
            slots_per_day=3,
            window_mode="balanced",
            exploit_mode="high",
            freeze_mode="some",
            yank_rate=0.18,
            acceptance_rate=0.4,
            amendment_rate=0.55,
            withdrawal_rate=0.2,
            late_exploit_rate=0.35,
            late_scan_events=30,
            teams=4,
            team_rates={
                "team00": 0.25,
                "team01": 0.5,
                "team02": 0.75,
                "team03": 1.0,
            },
        )
        for name, seed in (
            ("mixed_closures_a", 7707),
            ("mixed_closures_b", 8808),
            ("mixed_closures_c", 9909),
        )
    ]


def default_quarters():
    return [
        make_quarter(
            "accepted_freeze",
            1101,
            deployments=36,
            packages=16,
            releases_per_pkg=10,
            advisories_per_pkg=6,
            pkgs_per_dep=6,
            slots_per_day=3,
            window_mode="sparse",
            freeze_mode="heavy",
            yank_rate=0.15,
            acceptance_rate=0.75,
            late_scan_events=24,
        ),
        make_quarter(
            "flaky_teams",
            2202,
            deployments=40,
            packages=16,
            releases_per_pkg=10,
            advisories_per_pkg=6,
            pkgs_per_dep=6,
            slots_per_day=3,
            exploit_mode="high",
            freeze_mode="some",
            yank_rate=0.2,
            teams=4,
            team_rates={"team00": 0.2, "team01": 0.45, "team02": 0.75, "team03": 1.0},
            acceptance_rate=0.35,
            amendment_rate=0.3,
        ),
        make_quarter(
            "amend_withdraw",
            3303,
            deployments=42,
            packages=16,
            releases_per_pkg=12,
            advisories_per_pkg=6,
            pkgs_per_dep=6,
            slots_per_day=3,
            window_mode="balanced",
            freeze_mode="some",
            yank_rate=0.2,
            amendment_rate=0.55,
            withdrawal_rate=0.22,
            acceptance_rate=0.4,
            late_exploit_rate=0.35,
        ),
        make_quarter(
            "late_events",
            4404,
            deployments=36,
            packages=12,
            releases_per_pkg=12,
            advisories_per_pkg=7,
            pkgs_per_dep=5,
            slots_per_day=4,
            window_mode="balanced",
            freeze_mode="some",
            exploit_mode="high",
            late_exploit_rate=0.5,
            late_scan_events=60,
            yank_rate=0.25,
        ),
        make_quarter(
            "shared_pressure",
            5505,
            deployments=44,
            packages=16,
            releases_per_pkg=10,
            advisories_per_pkg=6,
            pkgs_per_dep=6,
            slots_per_day=2,
            window_mode="balanced",
            exploit_mode="high",
            freeze_mode="heavy",
            acceptance_rate=0.55,
            amendment_rate=0.4,
            withdrawal_rate=0.15,
            late_scan_events=36,
            yank_rate=0.2,
        ),
        make_quarter(
            "banded_scale",
            6606,
            deployments=120,
            packages=60,
            releases_per_pkg=18,
            advisories_per_pkg=5,
            pkgs_per_dep=12,
            slots_per_day=20,
            window_mode="sparse",
            freeze_mode="some",
            yank_rate=0.12,
            dependency_mode="some",
            teams=6,
            team_rates={
                "team00": 0.25,
                "team01": 0.4,
                "team02": 0.6,
                "team03": 0.8,
                "team04": 0.9,
                "team05": 1.0,
            },
            acceptance_rate=0.5,
            amendment_rate=0.3,
            withdrawal_rate=0.1,
            late_scan_events=40,
            scan_period=7,
        ),
        *mixed_closure_quarters(),
    ]


def run_paired(scenarios, validate=True):
    results = []
    for sc in scenarios:
        t0 = time.perf_counter()
        ref = simulate(sc, reference_policy, validate=False)
        ref_wall = time.perf_counter() - t0
        t0 = time.perf_counter()
        cand = simulate(sc, candidate_policy, validate=validate)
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
                "reference_failures": ref["upgrade_failures"],
                "candidate_failures": cand["upgrade_failures"],
                "validated_plans": cand["validated_plans"],
                "rule3_violations": cand["rule3_violations"],
                "rule4_violations": cand["rule4_violations"],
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
            "validated_plans": sum(r["validated_plans"] for r in results),
            "rule3_violations": sum(r["rule3_violations"] for r in results),
            "rule4_violations": sum(r["rule4_violations"] for r in results),
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--quarter", default=None, help="only run named quarter")
    parser.add_argument("--no-validate", action="store_true")
    args = parser.parse_args(argv)
    scenarios = default_quarters()
    if args.quarter:
        scenarios = [s for s in scenarios if s["name"] == args.quarter]
    report = run_paired(scenarios, validate=not args.no_validate)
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
    ok = (
        summary["mean_candidate_loss"] < summary["mean_reference_loss"]
        and summary["rule3_violations"] == 0
        and summary["rule4_violations"] == 0
        and summary["candidate_peak_ms"] < 500.0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
