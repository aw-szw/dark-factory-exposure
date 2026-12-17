import bisect


def version_tuple(text):
    a, b, c = text.split(".")
    return (int(a), int(b), int(c))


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
    def __init__(self, day, slots, deployments, releases, advisories, open_exposures):
        self.day = day
        self.slots = slots
        self.deployments = deployments
        self.releases = releases
        self.advisories = advisories
        self.open_exposures = open_exposures


def _window_gap(day, windows):
    wset = set(windows)
    for offset in range(1, 8):
        if (day + offset) % 7 in wset:
            return offset
    return 0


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
        if day % 7 not in dep["windows"]:
            continue
        pkg = e["package"]
        current_text = dep["packages"].get(pkg)
        if current_text is None:
            current_text = e["version"]
        cur_t = version_tuple(current_text)
        adv = ctx.advisories.get(e["advisory_id"])
        if adv is None:
            continue
        target = None
        for vt, vtext in ctx.releases.get(pkg, []):
            if vt > cur_t and not version_in_ranges(vt, adv["ranges"]):
                target = (vt, vtext)
                break
        if target is None:
            continue
        weight = exposure_weight(
            dep["criticality"], adv["severity"], adv["exploited_day"], e["fix_by"], day
        )
        items.append((-weight, dep_id, e["advisory_id"], pkg, target))
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    used = set()
    upgrades = []
    for _neg_weight, dep_id, _adv_id, pkg, target in items:
        if len(upgrades) >= slots:
            break
        pair = (dep_id, pkg)
        if pair in used:
            continue
        used.add(pair)
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": target[1]})
    upgrades.sort(key=lambda u: (u["deployment_id"], u["package"], u["version"]))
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
    )

    def __init__(self, pkg, ctx):
        releases = ctx.releases.get(pkg, [])
        self.vts = [vt for vt, _ in releases]
        self.vtexts = [vtxt for _, vtxt in releases]
        self.rel_index = {vt: i for i, vt in enumerate(self.vts)}
        advs = [a for a in ctx.advisories.values() if a["package"] == pkg]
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


def candidate_policy(ctx):
    day = ctx.day
    slots = ctx.slots
    if slots <= 0 or not ctx.open_exposures:
        return []

    by_pair = {}
    for e in ctx.open_exposures:
        key = (e["deployment_id"], e["package"])
        by_pair.setdefault(key, []).append(e)

    pkg_cache = {}
    pool = []

    for (dep_id, pkg), exposures in by_pair.items():
        dep = ctx.deployments.get(dep_id)
        if dep is None:
            continue
        if day % 7 not in dep["windows"]:
            continue
        current_text = dep["packages"].get(pkg)
        if current_text is None:
            current_text = exposures[0]["version"]
        cur_t = version_tuple(current_text)
        pdata = pkg_cache.get(pkg)
        if pdata is None:
            pdata = _PackagePlanData(pkg, ctx)
            pkg_cache[pkg] = pdata
        if not pdata.vts:
            continue
        cur_idx = pdata.rel_index.get(cur_t)
        if cur_idx is None:
            continue
        if cur_idx + 1 >= len(pdata.vts):
            continue
        gap = _window_gap(day, dep["windows"])
        if gap <= 0:
            continue
        crit = dep["criticality"]
        open_mask = 0
        open_entries = []
        total_without = 0
        valid_pair = True
        for e in exposures:
            a_idx = pdata.adv_idx.get(e["advisory_id"])
            if a_idx is None:
                valid_pair = False
                break
            adv = ctx.advisories[e["advisory_id"]]
            factor = 10000 if adv["exploited_day"] is not None else (1000 + 9 * adv["likelihood"])
            fix_by = e["fix_by"]
            start = max(day, fix_by + 1)
            overdue_days = (day + gap - start) if start < day + gap else 0
            nonoverdue = gap - overdue_days
            w = crit * adv["severity"] * factor * (nonoverdue + 5 * overdue_days)
            open_mask |= 1 << a_idx
            open_entries.append((1 << a_idx, w, pdata.adv_base[a_idx]))
            total_without += w
        if not valid_pair:
            continue

        best_idx = None
        best_value = None
        best_closed = 0
        for j in range(cur_idx + 1, len(pdata.vts)):
            am = pdata.version_masks[j]
            closed_mask = open_mask & ~am
            if closed_mask == 0:
                continue
            still_loss = 0
            still_base = 0
            for bit, w, bw in open_entries:
                if am & bit:
                    still_loss += w
                    still_base += bw
            new_base = pdata.total_base[j] - still_base
            with_loss = still_loss + crit * gap * new_base
            value = total_without - with_loss
            closed_count = closed_mask.bit_count()
            vt = pdata.vts[j]
            if (
                best_idx is None
                or value > best_value
                or (value == best_value and closed_count > best_closed)
                or (value == best_value and closed_count == best_closed and vt > pdata.vts[best_idx])
            ):
                best_idx = j
                best_value = value
                best_closed = closed_count
        if best_idx is None:
            continue
        pool.append(
            (
                -best_value,
                -best_closed,
                dep_id,
                pkg,
                pdata.vts[best_idx],
                pdata.vtexts[best_idx],
            )
        )

    pool.sort(key=lambda x: (x[0], x[1], x[2], x[3], x[4]))
    upgrades = []
    for item in pool[:slots]:
        upgrades.append({"deployment_id": item[2], "package": item[3], "version": item[5]})
    upgrades.sort(key=lambda u: (u["deployment_id"], u["package"]))
    return upgrades
