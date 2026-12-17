import bisect
import heapq

from .versions import try_version_key, version_key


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


def _window_unit_weight(adv_value, day, gap, fix_by, accepted_until):
    if accepted_until is not None and accepted_until >= day:
        effective_start = accepted_until + 1
    else:
        effective_start = day
    end = day + gap
    if effective_start >= end:
        return 0
    overdue_start = fix_by + 1
    if overdue_start < effective_start:
        overdue_start = effective_start
    if overdue_start > end:
        overdue_start = end
    if overdue_start < end:
        overdue_days = end - overdue_start
        nonoverdue = overdue_start - effective_start
    else:
        overdue_days = 0
        nonoverdue = end - effective_start
    return adv_value * (nonoverdue + 5 * overdue_days)


def exposure_weight(criticality, severity, exploited_day, fix_by, day):
    weight = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        weight *= 10
    if day > fix_by:
        weight *= 5
    return weight


class PlanningContext:
    def __init__(
        self,
        day,
        slots,
        deployments,
        releases,
        advisories,
        open_exposures,
        yanked=None,
        requires=None,
    ):
        self.day = day
        self.slots = slots
        self.deployments = deployments
        self.releases = releases
        self.advisories = advisories
        self.open_exposures = open_exposures
        self.yanked = yanked or set()
        self.requires = requires or {}
        self.has_requires = any(bool(v) for v in self.requires.values())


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


def _reference_no_deps(ctx):
    day = ctx.day
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []
    items = []
    for e in ctx.open_exposures:
        if e.get("accepted_until") is not None:
            continue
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
        "root_cache",
    )

    def __init__(self, eco, pkg, ctx, day=None):
        releases = ctx.releases.get((eco, pkg), [])
        self.vts = [vt for vt, _ in releases]
        self.vtexts = [vtxt for _, vtxt in releases]
        self.rel_index = {vt: i for i, vt in enumerate(self.vts)}
        self.yanked = [(eco, pkg, vt) in ctx.yanked for vt in self.vts]
        advs = [
            a
            for a in ctx.advisories.values()
            if a["package"] == pkg
            and a["ecosystem"] == eco
            and (day is None or a["published_day"] <= day)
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
        self.root_cache = {}


def _candidate_no_deps(ctx):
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
        crit = dep["criticality"] * dep.get("reliability", 1000)
        open_mask = 0
        unit_weights = [0] * len(pdata.adv_ids)
        total_without_unit = 0
        valid_pair = True
        has_unaccepted = False
        adv_base = pdata.adv_base
        for e in exposures:
            if e.get("accepted_until") is None:
                has_unaccepted = True
            a_idx = pdata.adv_idx.get(e["advisory_id"])
            if a_idx is None:
                valid_pair = False
                break
            unit_w = _window_unit_weight(
                adv_base[a_idx], day, gap, e["fix_by"], e.get("accepted_until")
            )
            open_mask |= 1 << a_idx
            unit_weights[a_idx] += unit_w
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
        if has_unaccepted:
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


def _marginal_cost(assignments, paid_slots):
    total = 0
    seen = set()
    for (eco, pkg), vt in assignments.items():
        if eco == "plain":
            total += 1
        else:
            key = (eco, pkg, vt)
            if key not in paid_slots and key not in seen:
                seen.add(key)
                total += 1
    return total


class _DepData:
    __slots__ = (
        "dep_id",
        "model",
        "eco_pkgs",
        "cur",
        "releases",
        "release_text",
        "release_keys",
        "candidates",
        "yanked",
        "requires",
        "rev_cur",
        "incoming_masks",
        "cur_names",
        "comp_of",
        "comp_pairs",
        "comp_slot_keys",
        "snap_key",
    )

    def __init__(self, dep_id, model):
        ctx = model.ctx
        requires = model.requires
        self.dep_id = dep_id
        self.model = model
        self.requires = requires
        self.yanked = ctx.yanked
        dep = ctx.deployments.get(dep_id)
        cur = {}
        if dep is not None:
            for (eco, pkg), text in dep.get("packages", {}).items():
                vk = try_version_key(eco, text)
                if vk is not None:
                    cur[(eco, pkg)] = vk
        snap_key = tuple(sorted(cur.items()))
        snap = model.snapshot_cache.get(snap_key)
        if snap is None:
            cur_names = {}
            eco_pkgs = set()
            for (eco, pkg) in cur:
                eco_pkgs.add((eco, pkg))
                cur_names.setdefault(eco, set()).add(pkg)
            releases = {}
            release_text = {}
            release_keys = {}
            candidates = {}
            for key in cur:
                rels, text_map, keyset = model.package_data(key)
                releases[key] = rels
                release_text[key] = text_map
                release_keys[key] = keyset
                candidates[key] = model.candidates(key, cur[key])
            rev_cur = {}
            incoming_ranges_by_q = {}
            comp_of = {}
            comp_pairs = {}
            comp_slot_keys = {}
            if requires:
                full_requires = model.requires
                for p, curv in cur.items():
                    for target, ranges in full_requires.get((p[0], p[1], curv), ()):
                        rev_cur.setdefault((p[0], target), []).append((p, ranges))
                for p in cur:
                    for q, ranges_tuple in model.outgoing_ranges(p):
                        if q in cur and q != p:
                            incoming_ranges_by_q.setdefault(q, set()).update(
                                ranges_tuple
                            )
                layout_key = snap_key
                layout = model.layout_cache.get(layout_key)
                if layout is None:
                    parent = {p: p for p in cur}

                    def find(x):
                        while parent[x] != x:
                            parent[x] = parent[parent[x]]
                            x = parent[x]
                        return x

                    def union(a, b):
                        ra, rb = find(a), find(b)
                        if ra != rb:
                            parent[rb] = ra

                    for p in cur:
                        for q in model.package_targets(p):
                            if q in parent:
                                union(p, q)
                    groups = {}
                    for p in sorted(cur):
                        groups.setdefault(find(p), []).append(p)
                    for root, pairs in groups.items():
                        tup = tuple(pairs)
                        comp_pairs[root] = tup
                        for p in tup:
                            comp_of[p] = root
                    layout = (comp_of, comp_pairs, comp_slot_keys)
                    if len(model.layout_cache) < 10000:
                        model.layout_cache[layout_key] = layout
                else:
                    comp_of, comp_pairs, comp_slot_keys = layout
            incoming_masks = {}
            for q, range_set in incoming_ranges_by_q.items():
                ranges_list = tuple(sorted(range_set, key=repr))
                q_keys = release_keys[q]
                masks = {}
                for vt in q_keys:
                    mask = 0
                    for idx, ranges in enumerate(ranges_list):
                        for intro, fixed in ranges:
                            if intro is not None and vt < intro:
                                continue
                            if fixed is not None and vt >= fixed:
                                continue
                            mask |= 1 << idx
                            break
                    masks[vt] = mask
                incoming_masks[q] = masks
            snap = (
                cur,
                cur_names,
                eco_pkgs,
                releases,
                release_text,
                release_keys,
                candidates,
                rev_cur,
                incoming_masks,
                comp_of,
                comp_pairs,
                comp_slot_keys,
            )
            if len(model.snapshot_cache) < 10000:
                model.snapshot_cache[snap_key] = snap
        (
            self.cur,
            self.cur_names,
            self.eco_pkgs,
            self.releases,
            self.release_text,
            self.release_keys,
            self.candidates,
            self.rev_cur,
            self.incoming_masks,
            self.comp_of,
            self.comp_pairs,
            self.comp_slot_keys,
        ) = snap
        self.snap_key = id(self.cur)

    def reqs(self, pkg, vkey):
        return self.requires.get((pkg[0], pkg[1], vkey), ())

    def valid_empty(self, pair, vt):
        eco = pair[0]
        names = self.cur_names.get(eco, ())
        for target, ranges in self.reqs(pair, vt):
            if target not in names:
                return False
            if not version_in_ranges(self.cur[(eco, target)], ranges):
                return False
        for src, ranges in self.rev_cur.get(pair, ()):
            if not version_in_ranges(vt, ranges):
                return False
        return True

    def valid_plan(self, assign):
        for p, vt in assign.items():
            if p not in self.cur:
                continue
            for target, ranges in self.reqs(p, vt):
                q = (p[0], target)
                if q not in self.cur:
                    return False
                if not version_in_ranges(assign.get(q, self.cur[q]), ranges):
                    return False
            for src, ranges in self.rev_cur.get(p, ()):
                if src in assign:
                    continue
                if not version_in_ranges(vt, ranges):
                    return False
        return True

    def valid_add(self, assign, pair, vt):
        eco = pair[0]
        names = self.cur_names.get(eco, ())
        for target, ranges in self.reqs(pair, vt):
            if target not in names:
                return False
            q = (eco, target)
            if not version_in_ranges(assign.get(q, self.cur[q]), ranges):
                return False
        for src, ranges in self.rev_cur.get(pair, ()):
            if src in assign:
                continue
            if not version_in_ranges(vt, ranges):
                return False
        for src, svt in assign.items():
            if src[0] != eco:
                continue
            for target, ranges in self.reqs(src, svt):
                if target == pair[1] and not version_in_ranges(vt, ranges):
                    return False
        return True

    def solve_closure(
        self, base, root, paid_slots, remaining, node_limit=20000, status=None
    ):
        if status is not None:
            status["exhaustive"] = True
        if remaining < 0:
            return None
        start = dict(base)
        cur_map = self.cur
        rel_keys = self.release_keys
        yanked = self.yanked
        for p, vt in root.items():
            if p in base or p not in cur_map:
                return None
            if vt <= cur_map[p] or vt not in rel_keys.get(p, ()):
                return None
            if (p[0], p[1], vt) in yanked:
                return None
            start[p] = vt
        start_cost = _marginal_cost(root, paid_slots)
        if start_cost > remaining:
            return None

        best = None
        best_len = None
        best_cost = None
        nodes = [0]
        reqs = self.reqs
        rev_cur = self.rev_cur
        incoming_masks = self.incoming_masks
        candidates = self.candidates

        def dfs(assign, new_assign, cost):
            nonlocal best, best_len, best_cost
            nodes[0] += 1
            if nodes[0] > node_limit:
                return
            nlen = len(new_assign)
            if best_len is not None:
                if nlen > best_len:
                    return
                if nlen == best_len and cost >= best_cost:
                    return

            keys = sorted(assign)
            viol = None
            impossible = False
            assign_get = assign.get
            for p in keys:
                pv = assign[p]
                eco = p[0]
                for target, ranges in reqs(p, pv):
                    q = (eco, target)
                    if q not in cur_map:
                        impossible = True
                        break
                    qv = assign_get(q, cur_map[q])
                    if not version_in_ranges(qv, ranges):
                        if q in assign:
                            impossible = True
                        else:
                            viol = q
                        break
                if impossible or viol is not None:
                    break
            if impossible:
                return
            if viol is None:
                for q in keys:
                    qv = assign[q]
                    for p, ranges in rev_cur.get(q, ()):
                        if p in assign:
                            continue
                        if not version_in_ranges(qv, ranges):
                            viol = p
                            break
                    if viol is not None:
                        break
            if viol is None:
                if (
                    best is None
                    or nlen < best_len
                    or (nlen == best_len and cost < best_cost)
                ):
                    best = dict(new_assign)
                    best_len = nlen
                    best_cost = cost
                return
            if viol in assign:
                return
            eco = viol[0]
            inc_mask_map = incoming_masks.get(viol)
            seen_cand = {}
            for vt, _vtext in candidates.get(viol, ()):
                if (eco, viol[1], vt) in yanked:
                    continue
                rq = reqs(viol, vt)
                ok = True
                for target, ranges in rq:
                    q = (eco, target)
                    if q not in cur_map:
                        ok = False
                        break
                    if q in assign and not version_in_ranges(assign[q], ranges):
                        ok = False
                        break
                if not ok:
                    continue
                for src, svt in assign.items():
                    if src[0] != eco:
                        continue
                    for target, ranges in reqs(src, svt):
                        if target == viol[1] and not version_in_ranges(vt, ranges):
                            ok = False
                            break
                    if not ok:
                        break
                if not ok:
                    continue
                if eco == "plain":
                    add_cost = 1
                else:
                    add_cost = 0 if (eco, viol[1], vt) in paid_slots else 1
                if cost + add_cost > remaining:
                    continue
                incoming_mask = 0 if inc_mask_map is None else inc_mask_map.get(vt, 0)
                sig = (rq, incoming_mask)
                prev = seen_cand.get(sig)
                if prev is not None and prev <= add_cost:
                    continue
                seen_cand[sig] = add_cost
                assign[viol] = vt
                new_assign[viol] = vt
                dfs(assign, new_assign, cost + add_cost)
                del new_assign[viol]
                del assign[viol]
                if nodes[0] > node_limit:
                    return
                if best_len is not None and best_len == nlen + 1 and cost >= best_cost:
                    break
        dfs(start, dict(root), start_cost)
        if status is not None:
            status["exhaustive"] = nodes[0] <= node_limit
        if best is None:
            return None
        return best, best_cost


def _dependency_model(ctx):
    model = getattr(ctx, "_dependency_model", None)
    if model is None:
        model = _DependencyModel(ctx)
        ctx._dependency_model = model
    return model


class _DependencyModel:
    __slots__ = (
        "ctx",
        "cache",
        "requires",
        "pkg_cache",
        "cand_cache",
        "closure_cache",
        "edges_cache",
        "layout_cache",
        "snapshot_cache",
        "outgoing_cache",
    )

    def __init__(self, ctx):
        self.ctx = ctx
        self.requires = {}
        intern = {}
        for key, entries in (ctx.requires or {}).items():
            val = tuple(
                (target, tuple(tuple(r) for r in ranges))
                for target, ranges in entries
            )
            existing = intern.get(val)
            if existing is None:
                intern[val] = val
                existing = val
            self.requires[key] = existing
        self.cache = {}
        self.pkg_cache = {}
        self.cand_cache = {}
        self.closure_cache = {}
        self.edges_cache = {}
        self.layout_cache = {}
        self.snapshot_cache = {}
        self.outgoing_cache = {}

    def outgoing_ranges(self, key):
        data = self.outgoing_cache.get(key)
        if data is None:
            eco = key[0]
            by_target = {}
            for vt in self.package_data(key)[2]:
                for target, ranges in self.requires.get((eco, key[1], vt), ()):
                    q = (eco, target)
                    if q != key:
                        by_target.setdefault(q, set()).add(ranges)
            data = tuple(
                (q, tuple(ranges_set)) for q, ranges_set in by_target.items()
            )
            self.outgoing_cache[key] = data
        return data

    def package_data(self, key):
        data = self.pkg_cache.get(key)
        if data is None:
            rels = self.ctx.releases.get(key, [])
            data = (rels, {vt: vtext for vt, vtext in rels}, {vt for vt, _ in rels})
            self.pkg_cache[key] = data
        return data

    def package_targets(self, key):
        targets = self.edges_cache.get(key)
        if targets is None:
            eco = key[0]
            out = set()
            for vt in self.package_data(key)[2]:
                for target, _ranges in self.requires.get((eco, key[1], vt), ()):
                    out.add((eco, target))
            targets = frozenset(out)
            self.edges_cache[key] = targets
        return targets

    def candidates(self, key, cur):
        ck = (key, cur)
        data = self.cand_cache.get(ck)
        if data is None:
            rels = self.package_data(key)[0]
            eco = key[0]
            yanked = self.ctx.yanked
            cands = []
            for vt, vtext in rels:
                if vt <= cur:
                    continue
                if (eco, key[1], vt) in yanked:
                    continue
                cands.append((vt, vtext))
            data = tuple(cands)
            self.cand_cache[ck] = data
        return data

    def for_dep(self, dep_id):
        data = self.cache.get(dep_id)
        if data is None:
            data = _DepData(dep_id, self)
            self.cache[dep_id] = data
        return data


def _ranked_items(ctx):
    day = ctx.day
    items = []
    for e in ctx.open_exposures:
        if e.get("accepted_until") is not None:
            continue
        dep_id = e["deployment_id"]
        dep = ctx.deployments.get(dep_id)
        if dep is None or not _eligible(dep, day):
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
        items.append(
            (-weight, dep_id, e["advisory_id"], eco, pkg, cur_key, adv["ranges"])
        )
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    return items


def _reference_deps(ctx):
    day = ctx.day
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []
    items = _ranked_items(ctx)
    if not items:
        return []
    dm = _dependency_model(ctx)
    dep_states = {}
    paid_slots = set()
    used_slots = 0
    used_pairs = set()
    result = []

    def dep_state(dep_id):
        state = dep_states.get(dep_id)
        if state is None:
            state = {"assign": {}, "base": dm.for_dep(dep_id)}
            dep_states[dep_id] = state
        return state

    while True:
        changed = True
        while changed:
            changed = False
            for _neg_w, dep_id, _aid, eco, pkg, cur_key, adv_ranges in items:
                pair = (dep_id, eco, pkg)
                if pair in used_pairs:
                    continue
                state = dep_state(dep_id)
                data = state["base"]
                if not data.candidates.get((eco, pkg)):
                    continue
                assign = state["assign"]
                chosen = None
                for vt, vtext in data.candidates[(eco, pkg)]:
                    if version_in_ranges(vt, adv_ranges):
                        continue
                    combined = dict(assign)
                    combined[(eco, pkg)] = vt
                    if not data.valid_plan(combined):
                        continue
                    cost = _marginal_cost({(eco, pkg): vt}, paid_slots)
                    if used_slots + cost > slots:
                        continue
                    chosen = (vt, vtext, cost)
                    break
                if chosen is None:
                    continue
                vt, vtext, cost = chosen
                state["assign"][(eco, pkg)] = vt
                used_pairs.add(pair)
                used_slots += cost
                if eco != "plain":
                    paid_slots.add((eco, pkg, vt))
                result.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": vtext,
                    }
                )
                changed = True
                break
        picked = None
        for _neg_w, dep_id, _aid, eco, pkg, cur_key, adv_ranges in items:
            pair = (dep_id, eco, pkg)
            if pair in used_pairs:
                continue
            state = dep_state(dep_id)
            data = state["base"]
            if not data.candidates.get((eco, pkg)):
                continue
            assign = state["assign"]
            found_for_item = None
            for vt, vtext in data.candidates[(eco, pkg)]:
                if version_in_ranges(vt, adv_ranges):
                    continue
                sol = data.solve_closure(
                    assign,
                    {(eco, pkg): vt},
                    paid_slots,
                    slots - used_slots,
                    node_limit=50000,
                )
                if sol is None:
                    continue
                closure, cost = sol
                key = (len(closure), cost, vtext)
                if found_for_item is None or key < found_for_item[0]:
                    found_for_item = (key, vt, vtext, closure, cost)
            if found_for_item is not None:
                picked = (dep_id, eco, pkg, *found_for_item)
                break
        if picked is None:
            break
        dep_id, eco, pkg, _key, _vt, _vtext, closure, cost = picked
        state = dep_state(dep_id)
        for (peco, ppkg), pv in closure.items():
            state["assign"][(peco, ppkg)] = pv
            used_pairs.add((dep_id, peco, ppkg))
            if peco != "plain":
                paid_slots.add((peco, ppkg, pv))
            result.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": peco,
                    "package": ppkg,
                    "version": state["base"].release_text[(peco, ppkg)][pv],
                }
            )
        used_slots += cost

    result.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"], u["version"]))
    return result


class _DepValueState:
    __slots__ = (
        "pdata",
        "cur_idx",
        "gap",
        "crit",
        "open_mask",
        "unit_weights",
        "total_without_unit",
        "unit_total",
        "root_options",
    )

    def __init__(self, pdata, cur_idx, gap, crit, open_mask, unit_weights, total_without_unit):
        self.pdata = pdata
        self.cur_idx = cur_idx
        self.gap = gap
        self.crit = crit
        self.open_mask = open_mask
        self.unit_weights = unit_weights
        self.total_without_unit = total_without_unit
        self.unit_total = sum(unit_weights)
        self.root_options = None

    def value_unit(self, j):
        pdata = self.pdata
        open_mask = self.open_mask
        am = open_mask & pdata.version_masks[j]
        still_loss = 0
        still_base = 0
        adv_base = pdata.adv_base
        uw = self.unit_weights
        while am:
            lsb = am & -am
            idx = lsb.bit_length() - 1
            still_loss += uw[idx]
            still_base += adv_base[idx]
            am ^= lsb
        closed_unit = self.total_without_unit - still_loss
        new_base = pdata.total_base[j] - still_base
        return closed_unit - self.gap * new_base


def _candidate_deps(ctx):
    day = ctx.day
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []
    dm = _dependency_model(ctx)
    by_pair = {}
    dep_pairs = {}
    for e in ctx.open_exposures:
        dep_id = e["deployment_id"]
        eco = e["ecosystem"]
        pkg = e["package"]
        dep_pairs.setdefault(dep_id, set()).add((eco, pkg))
        by_pair.setdefault((dep_id, eco, pkg), []).append(e)
    eligible_deps = []
    for dep_id in sorted(dep_pairs):
        dep = ctx.deployments.get(dep_id)
        if dep is not None and _eligible(dep, day):
            eligible_deps.append(dep_id)
    for dep_id in list(dep_pairs):
        dep_pairs[dep_id] = sorted(dep_pairs[dep_id])
    pkg_cache = {}
    state_cache = {}
    shared_state_cache = {}
    gap_cache = {}

    def get_pdata(eco, pkg):
        key = (eco, pkg)
        pdata = pkg_cache.get(key)
        if pdata is None:
            pdata = _PackagePlanData(eco, pkg, ctx, day=day)
            pkg_cache[key] = pdata
        return pdata

    def get_state(dep_id, eco, pkg):
        key = (dep_id, eco, pkg)
        if key in state_cache:
            return state_cache[key]
        dep = ctx.deployments.get(dep_id)
        data = dm.cache.get(dep_id)
        if data is None:
            data = dm.for_dep(dep_id)
        pk = (eco, pkg)
        if dep is None or pk not in data.cur:
            state_cache[key] = None
            return None
        gap = gap_cache.get(dep_id)
        if gap is None:
            gap = _next_gap(day, dep)
            gap_cache[dep_id] = gap
        if gap <= 0:
            state_cache[key] = None
            return None
        pdata = get_pdata(eco, pkg)
        cur_idx = pdata.rel_index.get(data.cur[pk])
        crit = dep["criticality"] * dep.get("reliability", 1000)
        exposures = by_pair.get(key, [])
        sig = tuple(
            (e["advisory_id"], e["fix_by"], e.get("accepted_until")) for e in exposures
        )
        sk = (pdata, data.cur[pk], crit, gap, sig)
        cached_state = shared_state_cache.get(sk)
        if cached_state is not None:
            state_cache[key] = cached_state
            return cached_state
        open_mask = 0
        unit_weights = [0] * len(pdata.adv_ids)
        total_without_unit = 0
        for e in exposures:
            a_idx = pdata.adv_idx.get(e["advisory_id"])
            if a_idx is None:
                state_cache[key] = None
                return None
            unit_w = _window_unit_weight(
                pdata.adv_base[a_idx], day, gap, e["fix_by"], e.get("accepted_until")
            )
            open_mask |= 1 << a_idx
            unit_weights[a_idx] += unit_w
            total_without_unit += unit_w
        state = _DepValueState(
            pdata,
            cur_idx,
            gap,
            crit,
            open_mask,
            tuple(unit_weights),
            total_without_unit,
        )
        state_cache[key] = state
        shared_state_cache[sk] = state
        return state

    plans = {dep_id: {} for dep_id in eligible_deps}
    paid_slots = set()
    used_slots = 0
    result = []
    eval_cache = {}
    eval_closure_cache = {}

    def get_root_options(dep_id, eco, pkg, state):
        if state.root_options is not None:
            return state.root_options
        data = dm.for_dep(dep_id)
        pair = (eco, pkg)
        pdata = state.pdata
        cache_key = (state.cur_idx, state.open_mask, state.gap, state.unit_weights)
        cached = pdata.root_cache.get(cache_key)
        if cached is not None:
            state.root_options = cached
            return cached
        seen_sig = set()
        root_options = []
        for vt, vtext in data.candidates.get(pair, ()):
            if (eco, pkg, vt) in ctx.yanked:
                continue
            j = pdata.rel_index.get(vt)
            if j is None or pdata.yanked[j]:
                continue
            closed_mask = state.open_mask & ~pdata.version_masks[j]
            if closed_mask == 0:
                continue
            req_sig = data.reqs(pair, vt)
            sig = (pdata.version_masks[j], tuple((t, tuple(r)) for t, r in req_sig))
            if sig in seen_sig:
                continue
            seen_sig.add(sig)
            unit_val = state.value_unit(j)
            root_options.append((unit_val, vt, vtext, j))
        root_options.sort(key=lambda x: (-x[0], x[1]))
        cached = tuple(root_options[:4])
        pdata.root_cache[cache_key] = cached
        state.root_options = cached
        return cached

    def solve_cached(dep_id, data, assign, pair, vt, remaining, node_limit=5000):
        comp = data.comp_of.get(pair)
        if comp is None:
            return data.solve_closure(
                assign, {pair: vt}, paid_slots, remaining, node_limit=node_limit
            )
        comp_pairs = data.comp_pairs[comp]
        base_comp = {}
        state_list = []
        for p in comp_pairs:
            if p in assign:
                v = assign[p]
                base_comp[p] = v
            else:
                v = data.cur.get(p)
            state_list.append((p, v))
        paid_sig = ()
        if paid_slots:
            keys = data.comp_slot_keys.get(comp)
            if keys is None:
                keys = tuple(
                    (p[0], p[1], vt)
                    for p in comp_pairs
                    for vt, _ in data.candidates.get(p, ())
                )
                data.comp_slot_keys[comp] = keys
            if keys:
                paid_list = [k for k in keys if k in paid_slots]
                if paid_list:
                    paid_sig = tuple(paid_list)
        ck = (comp_pairs, tuple(state_list), (pair, vt), paid_sig)
        cached = dm.closure_cache.get(ck, False)
        if cached is False:
            status = {}
            cached = data.solve_closure(
                base_comp,
                {pair: vt},
                paid_slots,
                10**9,
                node_limit=node_limit,
                status=status,
            )
            if (
                cached is not None
                and status.get("exhaustive", False)
                and len(dm.closure_cache) < 100000
            ):
                dm.closure_cache[ck] = cached
        if cached is None:
            return None
        best_closure, c = cached
        if c <= remaining:
            return best_closure, c
        return data.solve_closure(
            assign, {pair: vt}, paid_slots, remaining, node_limit=node_limit
        )

    def closure_unit_sum(closure, dep_id, pair, state):
        total = 0
        for (peco, ppkg), pv in closure.items():
            if (peco, ppkg) == pair:
                st = state
            else:
                st = get_state(dep_id, peco, ppkg)
            if st is None:
                return None
            jj = st.pdata.rel_index.get(pv)
            if jj is None or st.pdata.yanked[jj]:
                return None
            total += st.value_unit(jj)
        return total

    def eval_root(dep_id, eco, pkg, vt, vtext, state):
        data = dm.cache[dep_id]
        pair = (eco, pkg)
        assign = plans[dep_id]
        if pair in assign or pair not in data.cur:
            return None
        ek = None
        remaining = slots - used_slots
        if not assign and not paid_slots:
            ek = (data.snap_key, pair, vt, id(state))
            cached = eval_cache.get(ek)
            if cached is not None:
                closure, unit_sum, cached_cost = cached
                if cached_cost <= remaining:
                    return closure, state.crit * unit_sum
            ck_eval = (data.snap_key, pair, vt)
            cached_closure = eval_closure_cache.get(ck_eval)
            if cached_closure is not None:
                closure, cached_cost = cached_closure
                if cached_cost <= remaining:
                    unit_sum = closure_unit_sum(closure, dep_id, pair, state)
                    if unit_sum is None:
                        return None
                    value = state.crit * unit_sum
                    if value <= 0:
                        return None
                    return closure, value
        for target, _ranges in data.reqs(pair, vt):
            if (eco, target) not in data.cur:
                return None
        if not assign:
            valid = data.valid_empty(pair, vt)
        else:
            valid = data.valid_add(assign, pair, vt)
        if valid:
            j = state.pdata.rel_index.get(vt)
            if j is None:
                return None
            closure = {pair: vt}
            cost = 1
            unit_sum = state.value_unit(j)
            value = state.crit * unit_sum
        else:
            sol = solve_cached(
                dep_id, data, assign, pair, vt, remaining
            )
            if sol is None:
                return None
            closure, cost = sol
            unit_sum = closure_unit_sum(closure, dep_id, pair, state)
            if unit_sum is None:
                return None
            value = state.crit * unit_sum
        if value <= 0:
            return None
        if ek is not None:
            if len(closure) == 1:
                eval_cache[ek] = (closure, unit_sum, cost)
            if len(eval_closure_cache) < 100000:
                eval_closure_cache[(data.snap_key, pair, vt)] = (closure, cost)
        return closure, value

    class _MoveEntry:
        __slots__ = ("value", "cost", "tie", "seq", "kind", "payload", "version")

        def __init__(self, value, cost, tie, seq, kind, payload, version):
            self.value = value
            self.cost = cost
            self.tie = tie
            self.seq = seq
            self.kind = kind
            self.payload = payload
            self.version = version

        def __lt__(self, other):
            ca = self.cost
            cb = other.cost
            if ca == 0 or cb == 0:
                if ca != cb:
                    return ca == 0
                if self.value != other.value:
                    return self.value > other.value
            else:
                lhs = self.value * cb
                rhs = other.value * ca
                if lhs != rhs:
                    return lhs > rhs
            if self.tie != other.tie:
                return self.tie < other.tie
            return self.seq < other.seq

    comp_version = {}
    heap = []
    seq = 0

    def entry_version(dep_id, pair):
        data = dm.cache[dep_id]
        comp = data.comp_of.get(pair, pair)
        return comp_version.get((dep_id, comp), 0)

    def bump_pair(dep_id, pair):
        data = dm.cache[dep_id]
        comp = data.comp_of.get(pair, pair)
        ck = (dep_id, comp)
        comp_version[ck] = comp_version.get(ck, 0) + 1

    def push_entry(value, cost, tie, kind, payload, version):
        nonlocal seq
        if value <= 0 or used_slots + cost > slots:
            return
        heapq.heappush(
            heap, _MoveEntry(value, cost, tie, seq, kind, payload, version)
        )
        seq += 1

    bundle_map = {}
    multi_bundle_map = {}
    for dep_id in eligible_deps:
        data = dm.for_dep(dep_id)
        for eco, pkg in dep_pairs.get(dep_id, ()):
            pair = (eco, pkg)
            state = get_state(dep_id, eco, pkg)
            if state is None or state.open_mask == 0 or pair not in data.cur:
                continue
            for _root_unit, vt, vtext, _j in get_root_options(
                dep_id, eco, pkg, state
            ):
                res = eval_root(dep_id, eco, pkg, vt, vtext, state)
                if res is None:
                    continue
                closure, value = res
                if len(closure) == 1 and pair in closure:
                    if eco == "plain":
                        move = {
                            "dep_id": dep_id,
                            "eco": eco,
                            "pkg": pkg,
                            "vt": vt,
                            "vtext": vtext,
                            "closure": closure,
                            "value": value,
                            "tie": (dep_id, eco, pkg, vtext),
                        }
                        push_entry(
                            value,
                            1,
                            move["tie"],
                            "move",
                            move,
                            entry_version(dep_id, pair),
                        )
                    else:
                        key = (eco, pkg, vt)
                        bundle_map.setdefault(key, []).append((dep_id, value))
                    break
                elif (
                    eco != "plain"
                    and len(closure) > 1
                    and all(p[0] != "plain" for p in closure)
                ):
                    move = {
                        "dep_id": dep_id,
                        "eco": eco,
                        "pkg": pkg,
                        "vt": vt,
                        "vtext": vtext,
                        "closure": closure,
                        "value": value,
                        "tie": (dep_id, eco, pkg, vtext),
                    }
                    key = tuple(sorted(closure.items()))
                    group = multi_bundle_map.get(key)
                    if group is None:
                        group = {}
                        multi_bundle_map[key] = group
                    prev = group.get(dep_id)
                    if prev is None or value > prev[0]:
                        group[dep_id] = (value, move)
                    break
                else:
                    move = {
                        "dep_id": dep_id,
                        "eco": eco,
                        "pkg": pkg,
                        "vt": vt,
                        "vtext": vtext,
                        "closure": closure,
                        "value": value,
                        "tie": (dep_id, eco, pkg, vtext),
                    }
                    cost = _marginal_cost(closure, paid_slots)
                    push_entry(
                        value,
                        cost,
                        move["tie"],
                        "move",
                        move,
                        entry_version(dep_id, pair),
                    )
                    break

    for (eco, pkg, vt), deps in bundle_map.items():
        total = sum(value for _dep_id, value in deps)
        vtext = dm.for_dep(deps[0][0]).release_text[(eco, pkg)][vt]
        push_entry(
            total,
            1,
            ("", eco, pkg, vtext),
            "bundle",
            (vt, eco, pkg, vtext, deps),
            0,
        )

    for closure_key, dep_values in multi_bundle_map.items():
        if len(dep_values) == 1:
            dep_id, (value, move) = next(iter(dep_values.items()))
            push_entry(
                value,
                _marginal_cost(move["closure"], paid_slots),
                move["tie"],
                "move",
                move,
                entry_version(dep_id, (move["eco"], move["pkg"])),
            )
            continue
        closure = dict(closure_key)
        total = sum(value for value, _move in dep_values.values())
        first_pair, first_vt = closure_key[0]
        vtext = dm.for_dep(next(iter(dep_values))).release_text[first_pair][first_vt]
        deps = [
            (dep_id, value) for dep_id, (value, _move) in dep_values.items()
        ]
        push_entry(
            total,
            _marginal_cost(closure, paid_slots),
            ("", first_pair[0], first_pair[1], vtext),
            "multi_bundle",
            (closure, deps),
            0,
        )

    while heap:
        entry = heapq.heappop(heap)
        if entry.kind == "move":
            move = entry.payload
            dep_id = move["dep_id"]
            pair = (move["eco"], move["pkg"])
            if pair in plans[dep_id]:
                continue
            expected_version = entry_version(dep_id, pair)
            if entry.version != expected_version:
                state = get_state(dep_id, move["eco"], move["pkg"])
                if state is None:
                    continue
                res = eval_root(
                    dep_id,
                    move["eco"],
                    move["pkg"],
                    move["vt"],
                    move["vtext"],
                    state,
                )
                if res is None:
                    continue
                closure, value = res
                new_move = dict(move)
                new_move["closure"] = closure
                new_move["value"] = value
                cost = _marginal_cost(closure, paid_slots)
                push_entry(
                    value,
                    cost,
                    new_move["tie"],
                    "move",
                    new_move,
                    expected_version,
                )
                continue
            cost = _marginal_cost(move["closure"], paid_slots)
            if cost != entry.cost:
                push_entry(
                    move["value"],
                    cost,
                    move["tie"],
                    "move",
                    move,
                    expected_version,
                )
                continue
            if used_slots + cost > slots:
                continue
            closure = move["closure"]
            for p, vt in closure.items():
                plans[dep_id][p] = vt
                if p[0] != "plain":
                    paid_slots.add((p[0], p[1], vt))
                result.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": p[0],
                        "package": p[1],
                        "version": dm.for_dep(dep_id).release_text[p][vt],
                    }
                )
            used_slots += cost
            for p in closure:
                bump_pair(dep_id, p)
            continue

        if entry.kind == "multi_bundle":
            closure, deps = entry.payload
            live = []
            live_value = 0
            for dep_id, value in deps:
                data = dm.for_dep(dep_id)
                assign = plans[dep_id]
                if any(p in assign for p in closure):
                    continue
                ok = True
                for p, vt in closure.items():
                    if p not in data.cur or vt not in data.release_keys.get(p, ()):
                        ok = False
                        break
                    if vt <= data.cur[p] or (p[0], p[1], vt) in ctx.yanked:
                        ok = False
                        break
                if not ok:
                    continue
                if assign:
                    combined = dict(assign)
                    combined.update(closure)
                    if not data.valid_plan(combined):
                        continue
                live.append((dep_id, value))
                live_value += value
            if live_value <= 0 or not live:
                continue
            cost = _marginal_cost(closure, paid_slots)
            if live_value != entry.value or cost != entry.cost:
                push_entry(
                    live_value,
                    cost,
                    entry.tie,
                    "multi_bundle",
                    (closure, live),
                    0,
                )
                continue
            if used_slots + cost > slots:
                continue
            for p, vt in closure.items():
                if p[0] != "plain":
                    paid_slots.add((p[0], p[1], vt))
            used_slots += cost
            for dep_id, _value in live:
                data = dm.for_dep(dep_id)
                assign = plans[dep_id]
                for p, vt in closure.items():
                    assign[p] = vt
                    result.append(
                        {
                            "deployment_id": dep_id,
                            "ecosystem": p[0],
                            "package": p[1],
                            "version": data.release_text[p][vt],
                        }
                    )
                for p in closure:
                    bump_pair(dep_id, p)
            continue

        vt, eco, pkg, vtext, deps = entry.payload
        pair = (eco, pkg)
        live = []
        live_value = 0
        for dep_id, value in deps:
            if pair in plans[dep_id]:
                continue
            data = dm.for_dep(dep_id)
            if data.valid_add(plans[dep_id], pair, vt):
                live.append((dep_id, value))
                live_value += value
        if live_value <= 0 or not live:
            continue
        cost = 0 if (eco, pkg, vt) in paid_slots else 1
        if live_value != entry.value or cost != entry.cost:
            push_entry(
                live_value,
                cost,
                entry.tie,
                "bundle",
                (vt, eco, pkg, vtext, live),
                0,
            )
            continue
        if used_slots + cost > slots:
            continue
        if cost:
            paid_slots.add((eco, pkg, vt))
            used_slots += cost
        for dep_id, _value in live:
            plans[dep_id][pair] = vt
            result.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": vtext,
                }
            )
            bump_pair(dep_id, pair)

    safety_pairs = None

    def find_safety_move():
        nonlocal used_slots, safety_pairs
        if safety_pairs is None:
            safety_pairs = []
            for dep_id in eligible_deps:
                data = dm.cache[dep_id]
                for pair in dep_pairs.get(dep_id, ()):
                    if pair not in data.cur:
                        continue
                    ranges_list = []
                    for e in by_pair.get((dep_id, pair[0], pair[1]), ()):
                        if e.get("accepted_until") is not None:
                            continue
                        adv = ctx.advisories.get(e["advisory_id"])
                        if adv is not None:
                            ranges_list.append(adv["ranges"])
                    if ranges_list:
                        safety_pairs.append((dep_id, pair, data, ranges_list))
        for dep_id, pair, data, ranges_list in safety_pairs:
            assign = plans[dep_id]
            if pair in assign:
                continue
            names = data.cur_names.get(pair[0], ())
            last_rq = None
            last_ok = False
            for vt, _vtext in data.candidates.get(pair, ()):
                if (pair[0], pair[1], vt) in ctx.yanked:
                    continue
                rq = data.reqs(pair, vt)
                if rq is not last_rq:
                    last_ok = True
                    for target, _ranges in rq:
                        if target not in names:
                            last_ok = False
                            break
                    last_rq = rq
                if not last_ok:
                    continue
                closes = False
                for ranges in ranges_list:
                    if not version_in_ranges(vt, ranges):
                        closes = True
                        break
                if not closes:
                    continue
                if data.valid_add(assign, pair, vt):
                    closure = {pair: vt}
                else:
                    sol = solve_cached(
                        dep_id, data, assign, pair, vt, slots - used_slots, node_limit=20000
                    )
                    if sol is None:
                        continue
                    closure, _cost0 = sol
                cost = _marginal_cost(closure, paid_slots)
                if used_slots + cost > slots:
                    continue
                return dep_id, closure, cost
        return None

    while used_slots < slots:
        picked = find_safety_move()
        if picked is None:
            break
        dep_id, closure, cost = picked
        for pair, vt in closure.items():
            plans[dep_id][pair] = vt
            if pair[0] != "plain":
                paid_slots.add((pair[0], pair[1], vt))
            result.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": pair[0],
                    "package": pair[1],
                    "version": dm.for_dep(dep_id).release_text[pair][vt],
                }
            )
        used_slots += cost

    result.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"], u["version"]))
    return result


def reference_policy(ctx):
    if getattr(ctx, "has_requires", False):
        return _reference_deps(ctx)
    return _reference_no_deps(ctx)


def candidate_policy(ctx):
    if getattr(ctx, "has_requires", False):
        return _candidate_deps(ctx)
    return _candidate_no_deps(ctx)
