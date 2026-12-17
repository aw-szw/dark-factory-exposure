import bisect
import heapq

from .versions import try_version_key


def version_in_ranges(v, ranges):
    for intro, fixed in ranges:
        if intro is not None and v < intro:
            continue
        if fixed is not None and v >= fixed:
            continue
        return True
    return False


def sla_days(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def exposure_weight(criticality, severity, exploited_day, fix_by, day):
    weight = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        weight *= 10
    if day > fix_by:
        weight *= 5
    return weight


class PlanningContext:
    def __init__(
        self, day, slots, deployments, releases, advisories, open_exposures, yanked=None
    ):
        self.day = day
        self.slots = slots
        self.deployments = deployments
        self.releases = releases
        self.advisories = advisories
        self.open_exposures = open_exposures
        self.yanked = yanked or set()


def _next_gap(day, dep):
    wset = set(dep["windows"])
    freezes = dep.get("freezes", [])
    for offset in range(1, 29):
        t = day + offset
        if t % 7 not in wset:
            continue
        frozen = False
        for f, u in freezes:
            if f <= t <= u:
                frozen = True
                break
        if not frozen:
            return offset
    return 28


def _eligible(dep, day):
    return not dep.get("frozen", False) and day % 7 in dep["windows"]


def reference_policy(ctx):
    day = ctx.day
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []
    items = []
    for e in ctx.open_exposures:
        dep_id = e["deployment_id"]
        dep = ctx.deployments.get(dep_id)
        if dep is None:
            continue
        if not _eligible(dep, day):
            continue
        eco = e["ecosystem"]
        pkg = e["package"]
        key = (eco, pkg)
        current_text = dep["packages"].get(key)
        if current_text is None:
            try:
                current_text = e["version"]
            except (KeyError, IndexError):
                continue
        cur_key = try_version_key(eco, current_text)
        if cur_key is None:
            continue
        adv = ctx.advisories.get(e["advisory_id"])
        if adv is None:
            continue
        weight = exposure_weight(
            dep["criticality"], adv["severity"], adv["exploited_day"], e["fix_by"], day
        )
        items.append((-weight, dep_id, e["advisory_id"], eco, pkg, cur_key, adv["ranges"]))
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    used_pairs = set()
    paid_slots = set()
    upgrades = []
    used_slots = 0
    for _neg_weight, dep_id, _adv_id, eco, pkg, cur_key, adv_ranges in items:
        pair = (dep_id, eco, pkg)
        if pair in used_pairs:
            continue
        target = None
        for vt, vtext in ctx.releases.get((eco, pkg), []):
            if vt <= cur_key or version_in_ranges(vt, adv_ranges):
                continue
            if (eco, pkg, vt) in ctx.yanked:
                continue
            slot_key = (eco, pkg, vt)
            cost = 1 if eco == "plain" or slot_key not in paid_slots else 0
            if used_slots + cost <= slots:
                target = (vt, vtext, slot_key, cost)
                break
        if target is None:
            continue
        used_pairs.add(pair)
        if target[3]:
            used_slots += 1
            paid_slots.add(target[2])
        upgrades.append(
            {"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": target[1]}
        )
    upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"], u["version"]))
    return upgrades


class _PackagePlanData:
    __slots__ = (
        "vts",
        "vtexts",
        "rel_index",
        "adv_ids",
        "adv_idx",
        "adv_base",
        "version_masks",
        "total_base",
        "yanked",
        "cand_cache",
        "eval_cache",
    )

    def __init__(self, eco, pkg, ctx):
        releases = ctx.releases.get((eco, pkg), [])
        self.vts = [vt for vt, _ in releases]
        self.vtexts = [vtxt for _, vtxt in releases]
        self.rel_index = {vt: i for i, vt in enumerate(self.vts)}
        self.yanked = [(eco, pkg, vt) in ctx.yanked for vt in self.vts]
        advs = [
            a
            for a in ctx.advisories.values()
            if a["package"] == pkg and a["ecosystem"] == eco
        ]
        advs.sort(key=lambda a: a["advisory_id"])
        self.adv_ids = [a["advisory_id"] for a in advs]
        self.adv_idx = {aid: i for i, aid in enumerate(self.adv_ids)}
        self.adv_base = []
        for a in advs:
            factor = 10000 if a["exploited_day"] is not None else (1000 + 9 * a["likelihood"])
            self.adv_base.append(a["severity"] * factor)

        r = len(self.vts)
        adv_masks = []
        for a in advs:
            mask = 0
            for intro, fixed in a["ranges"]:
                lo = 0 if intro is None else bisect.bisect_left(self.vts, intro)
                hi = r if fixed is None else bisect.bisect_left(self.vts, fixed)
                if hi > lo:
                    mask |= (1 << hi) - (1 << lo)
            adv_masks.append(mask)

        version_masks = [0] * r
        total_base = [0] * r
        for a_idx, mask in enumerate(adv_masks):
            bit = 1 << a_idx
            bw = self.adv_base[a_idx]
            x = mask
            while x:
                lsb = x & -x
                j = lsb.bit_length() - 1
                version_masks[j] |= bit
                total_base[j] += bw
                x ^= lsb
        self.version_masks = version_masks
        self.total_base = total_base
        self.cand_cache = {}
        self.eval_cache = {}


def candidate_policy(ctx):
    day = ctx.day
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []

    by_pair = {}
    for e in ctx.open_exposures:
        key = (e["deployment_id"], e["ecosystem"], e["package"])
        by_pair.setdefault(key, []).append(e)

    pkg_cache = {}
    plain_heap = []
    fallback = []
    bundles = {}
    groups = {}

    for (dep_id, eco, pkg), exposures in by_pair.items():
        dep = ctx.deployments.get(dep_id)
        if dep is None or not _eligible(dep, day):
            continue
        current_text = dep["packages"].get((eco, pkg))
        if current_text is None:
            try:
                current_text = exposures[0]["version"]
            except (KeyError, IndexError):
                continue
        cur_key = try_version_key(eco, current_text)
        if cur_key is None:
            continue
        pdata = pkg_cache.get((eco, pkg))
        if pdata is None:
            pdata = _PackagePlanData(eco, pkg, ctx)
            pkg_cache[(eco, pkg)] = pdata
        if not pdata.vts:
            continue
        cur_idx = pdata.rel_index.get(cur_key)
        if cur_idx is None or cur_idx + 1 >= len(pdata.vts):
            continue
        gap = _next_gap(day, dep)
        if gap <= 0:
            continue
        crit = dep["criticality"]
        open_mask = 0
        unit_weights = [0] * len(pdata.adv_ids)
        total_without_unit = 0
        valid_pair = True
        adv_base = pdata.adv_base
        for e in exposures:
            a_idx = pdata.adv_idx.get(e["advisory_id"])
            if a_idx is None:
                valid_pair = False
                break
            fix_by = e["fix_by"]
            start = fix_by + 1
            if start < day:
                start = day
            end = day + gap
            if start < end:
                overdue_days = end - start
                nonoverdue = gap - overdue_days
            else:
                overdue_days = 0
                nonoverdue = gap
            unit_w = adv_base[a_idx] * (nonoverdue + 5 * overdue_days)
            open_mask |= 1 << a_idx
            unit_weights[a_idx] = unit_w
            total_without_unit += unit_w
        if not valid_pair:
            continue

        cache_key = (cur_idx, open_mask)
        candidates = pdata.cand_cache.get(cache_key)
        if candidates is None:
            candidates = []
            version_masks = pdata.version_masks
            total_base = pdata.total_base
            yanked = pdata.yanked
            for j in range(cur_idx + 1, len(pdata.vts)):
                if yanked[j]:
                    continue
                closed_mask = open_mask & ~version_masks[j]
                if closed_mask == 0:
                    continue
                still_base = 0
                x = open_mask & version_masks[j]
                while x:
                    lsb = x & -x
                    still_base += adv_base[lsb.bit_length() - 1]
                    x ^= lsb
                new_base = total_base[j] - still_base
                candidates.append(
                    (j, pdata.vts[j], closed_mask, new_base, closed_mask.bit_count())
                )
            pdata.cand_cache[cache_key] = candidates
        if not candidates:
            continue

        uw_tuple = tuple(unit_weights)
        eval_key = (cur_idx, open_mask, gap, uw_tuple)
        evaluated = pdata.eval_cache.get(eval_key)
        if evaluated is None:
            best_idx = None
            best_vt = None
            best_unit = None
            best_closed = 0
            positive = []
            for j, vt, closed_mask, new_base, closed_count in candidates:
                if closed_mask == open_mask:
                    closed_unit = total_without_unit
                else:
                    closed_unit = 0
                    x = closed_mask
                    while x:
                        lsb = x & -x
                        closed_unit += unit_weights[lsb.bit_length() - 1]
                        x ^= lsb
                unit_value = closed_unit - gap * new_base
                if (
                    best_idx is None
                    or unit_value > best_unit
                    or (unit_value == best_unit and closed_count > best_closed)
                    or (
                        unit_value == best_unit
                        and closed_count == best_closed
                        and vt > best_vt
                    )
                ):
                    best_idx = j
                    best_vt = vt
                    best_unit = unit_value
                    best_closed = closed_count
                if unit_value > 0:
                    positive.append((j, unit_value))
            evaluated = (best_idx, best_unit, best_closed, positive)
            pdata.eval_cache[eval_key] = evaluated
        best_idx, best_unit, best_closed, positive = evaluated
        if best_idx is None:
            continue

        best_value = crit * best_unit
        fallback.append((best_value, best_closed, dep_id, eco, pkg, best_idx, cur_idx))
        if eco == "plain":
            if best_value > 0:
                heapq.heappush(
                    plain_heap,
                    (
                        -best_value,
                        eco,
                        pkg,
                        pdata.vtexts[best_idx],
                        dep_id,
                        "plain",
                        best_idx,
                    ),
                )
        else:
            gkey = (pdata, eval_key, crit)
            grp = groups.get(gkey)
            if grp is None:
                groups[gkey] = [eco, pkg, [dep_id]]
            else:
                grp[2].append(dep_id)

    for (pdata, eval_key, crit), grp in groups.items():
        eco, pkg, deps = grp
        positive = pdata.eval_cache[eval_key][3]
        if not positive:
            continue
        n = len(deps)
        first_dep = min(deps)
        for j, unit_value in positive:
            value = crit * unit_value
            k = (eco, pkg, j)
            entry = bundles.get(k)
            if entry is None:
                bundles[k] = [value * n, first_dep, deps, value]
            else:
                entry[0] += value * n
                if first_dep < entry[1]:
                    entry[1] = first_dep
                entry.append(deps)
                entry.append(value)

    heap = list(plain_heap)
    for k, entry in bundles.items():
        value = entry[0]
        if value <= 0:
            continue
        eco, pkg, j = k
        pdata = pkg_cache[(eco, pkg)]
        heapq.heappush(
            heap,
            (-value, eco, pkg, pdata.vtexts[j], entry[1], "shared", k),
        )

    used_pairs = set()
    selected_slots = set()
    selected_slot_versions = {}
    used_slots = 0
    upgrades = []

    def add_upgrade(dep_id, eco, pkg, vtext):
        pair = (dep_id, eco, pkg)
        if pair in used_pairs:
            return False
        used_pairs.add(pair)
        upgrades.append(
            {"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": vtext}
        )
        return True

    while heap and used_slots < slots:
        item = heapq.heappop(heap)
        neg_value, eco, pkg, vtext, first_dep, kind, payload = item
        if kind == "plain":
            j = payload
            dep_id = first_dep
            if (dep_id, eco, pkg) in used_pairs:
                continue
            if add_upgrade(dep_id, eco, pkg, vtext):
                used_slots += 1
            continue

        key = payload
        if key in selected_slots:
            continue
        entry = bundles[key]
        live = []
        live_value = 0
        for idx in range(2, len(entry), 2):
            deps = entry[idx]
            per_dep = entry[idx + 1]
            for dep_id in deps:
                if (dep_id, eco, pkg) not in used_pairs:
                    live.append(dep_id)
                    live_value += per_dep
        if live_value <= 0 or not live:
            continue
        if live_value != -neg_value:
            pdata = pkg_cache[(eco, pkg)]
            heapq.heappush(
                heap,
                (
                    -live_value,
                    eco,
                    pkg,
                    pdata.vtexts[key[2]],
                    min(live),
                    "shared",
                    key,
                ),
            )
            continue
        selected_slots.add(key)
        selected_slot_versions[key] = vtext
        used_slots += 1
        for dep_id in live:
            add_upgrade(dep_id, eco, pkg, vtext)

    # Rule 4 safety valve: even zero/negative-gain closing upgrades fill remaining
    # slots, and a target version whose shared slot is already paid has no cost.
    fallback.sort(
        key=lambda x: (-x[0], -x[1], x[2], x[3], x[4], x[5])
    )
    for value, closed, dep_id, eco, pkg, j, cur_idx in fallback:
        if used_slots >= slots:
            break
        pair = (dep_id, eco, pkg)
        if pair in used_pairs:
            continue
        pdata = pkg_cache[(eco, pkg)]
        slot_key = (eco, pkg, j)
        cost = 1 if eco == "plain" or slot_key not in selected_slots else 0
        if used_slots + cost > slots:
            continue
        if add_upgrade(dep_id, eco, pkg, pdata.vtexts[j]):
            if cost:
                used_slots += 1
                if eco != "plain":
                    selected_slots.add(slot_key)
                    selected_slot_versions[slot_key] = pdata.vtexts[j]

    # Zero-cost piggybacks on already-paid shared slots.
    if selected_slot_versions:
        for (pdata, eval_key, _crit), grp in groups.items():
            eco, pkg, deps = grp
            cur_idx, open_mask, gap, uw_tuple = eval_key
            chosen = None
            for j in range(cur_idx + 1, len(pdata.vts)):
                if pdata.yanked[j]:
                    continue
                if (eco, pkg, j) not in selected_slot_versions:
                    continue
                if open_mask & ~pdata.version_masks[j]:
                    chosen = j
                    break
            if chosen is None:
                continue
            am = pdata.version_masks[chosen]
            still_loss_unit = 0
            still_base = 0
            x = open_mask & am
            while x:
                lsb = x & -x
                idx = lsb.bit_length() - 1
                still_loss_unit += uw_tuple[idx]
                still_base += pdata.adv_base[idx]
                x ^= lsb
            new_base = pdata.total_base[chosen] - still_base
            unit_value = sum(uw_tuple) - (still_loss_unit + gap * new_base)
            if unit_value <= 0:
                continue
            vtext = pdata.vtexts[chosen]
            for dep_id in deps:
                add_upgrade(dep_id, eco, pkg, vtext)

    upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"], u["version"]))
    return upgrades
