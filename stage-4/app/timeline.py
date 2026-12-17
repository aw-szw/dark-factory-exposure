import json

from .policy import exposure_weight, sla_days, version_in_ranges
from .versions import try_version_key, version_key


def _meta_int(conn, key, default=0):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return default


def _parse_ranges(text, ecosystem):
    raw = json.loads(text)
    return [
        (
            None if r["introduced"] is None else version_key(ecosystem, r["introduced"]),
            None if r["fixed"] is None else version_key(ecosystem, r["fixed"]),
        )
        for r in raw
    ]


def _packages_list_to_map(packages):
    out = {}
    for item in packages:
        out[(item["ecosystem"], item["package"])] = item["version"]
    return out


def _visible(accepted_high, known_cutoff):
    return known_cutoff is None or accepted_high <= known_cutoff


def _load_acceptance_cover(conn, day, known_cutoff):
    out = {}
    for row in conn.execute(
        "SELECT deployment_id, advisory_id, from_day, until_day, accepted_at_high_day "
        "FROM acceptances"
    ).fetchall():
        if not _visible(row["accepted_at_high_day"], known_cutoff):
            continue
        if row["from_day"] <= day <= row["until_day"]:
            key = (row["deployment_id"], row["advisory_id"])
            cur = out.get(key)
            if cur is None or row["until_day"] > cur:
                out[key] = row["until_day"]
    return out


def acceptance_cover_on_day(conn, day):
    out = {}
    for row in conn.execute(
        "SELECT deployment_id, advisory_id, from_day, until_day FROM acceptances"
    ).fetchall():
        if row["from_day"] <= day <= row["until_day"]:
            key = (row["deployment_id"], row["advisory_id"])
            cur = out.get(key)
            if cur is None or row["until_day"] > cur:
                out[key] = row["until_day"]
    return out


def _legacy_exposures(store, read_day, known_cutoff):
    conn = store.conn
    adv_rows = {}
    for r in conn.execute("SELECT * FROM advisory_base").fetchall():
        adv_rows[r["advisory_id"]] = r
    # Post-baseline exploit flags can reach back before the baseline via `since`.
    late_exploits = {}
    for ev in conn.execute(
        "SELECT advisory_id, exploited_day, accepted_at_high_day FROM advisory_events "
        "WHERE kind = 'exploit' AND exploited_day IS NOT NULL"
    ).fetchall():
        if not _visible(ev["accepted_at_high_day"], known_cutoff):
            continue
        if ev["exploited_day"] > read_day:
            continue
        aid = ev["advisory_id"]
        cur = late_exploits.get(aid)
        if cur is None or ev["exploited_day"] < cur:
            late_exploits[aid] = ev["exploited_day"]

    hist_crit_cache = {}

    def crit_at(dep_id):
        if dep_id not in hist_crit_cache:
            h = conn.execute(
                "SELECT criticality, windows, packages, last_scan_day FROM deployment_history "
                "WHERE deployment_id = ? AND effective_day <= ? "
                "ORDER BY effective_day DESC LIMIT 1",
                (dep_id, read_day),
            ).fetchone()
            if h is None:
                b = conn.execute(
                    "SELECT criticality FROM deployment_base WHERE deployment_id = ?",
                    (dep_id,),
                ).fetchone()
                crit = b["criticality"] if b is not None else 1
            else:
                crit = h["criticality"]
            hist_crit_cache[dep_id] = crit
        return hist_crit_cache[dep_id]

    out = []
    for e in conn.execute(
        "SELECT * FROM exposures WHERE opened_day <= ? "
        "AND (closed_day IS NULL OR closed_day > ?) ORDER BY deployment_id, advisory_id",
        (read_day, read_day),
    ).fetchall():
        adv = adv_rows.get(e["advisory_id"])
        if adv is None:
            continue
        ver_row = conn.execute(
            "SELECT version FROM exposure_versions WHERE exposure_id = ? "
            "AND effective_day <= ? ORDER BY effective_day DESC LIMIT 1",
            (e["id"], read_day),
        ).fetchone()
        version = ver_row["version"] if ver_row is not None else e["version"]
        severity = adv["severity"]
        fix_by = e["opened_day"] + sla_days(severity)
        exploited_day = adv["exploited_day"]
        late = late_exploits.get(e["advisory_id"])
        if late is not None and (exploited_day is None or late < exploited_day):
            exploited_day = late
        exploited = exploited_day is not None and exploited_day <= read_day
        crit = crit_at(e["deployment_id"])
        overdue = read_day > fix_by
        weight = exposure_weight(crit, severity, exploited_day, fix_by, read_day)
        out.append(
            {
                "deployment_id": e["deployment_id"],
                "advisory_id": e["advisory_id"],
                "ecosystem": e["ecosystem"],
                "package": e["package"],
                "version": version,
                "opened_day": e["opened_day"],
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue,
                "accepted_until": None,
                "weight": weight,
                "criticality": crit,
                "severity": severity,
                "exploited_day": exploited_day,
            }
        )
    out.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    return out


def compute_exposures(
    store, read_day, known_cutoff=None, acceptance_day=None, plan_mode=False
):
    conn = store.conn
    has_base = store.has_base()
    base_day = store.base_day()
    if has_base and read_day < base_day:
        return _legacy_exposures(store, read_day, known_cutoff)
    base_seq = store.base_seq() if has_base else 0

    adv_meta = {}
    for r in conn.execute(
        "SELECT advisory_id, ecosystem, package, likelihood, published_day FROM advisories"
    ).fetchall():
        adv_meta[r["advisory_id"]] = {
            "ecosystem": r["ecosystem"],
            "package": r["package"],
            "likelihood": r["likelihood"],
            "published_day": r["published_day"],
        }

    deps = {}
    for r in conn.execute("SELECT * FROM deployment_base").fetchall():
        pkgs = json.loads(r["packages"])
        deps[r["deployment_id"]] = {
            "criticality": r["criticality"],
            "windows": json.loads(r["windows"]),
            "packages": _packages_list_to_map(pkgs),
            "last_scan_day": r["last_scan_day"],
        }
    for r in conn.execute(
        "SELECT deployment_id, criticality, windows FROM deployments"
    ).fetchall():
        if r["deployment_id"] not in deps:
            deps[r["deployment_id"]] = {
                "criticality": r["criticality"],
                "windows": json.loads(r["windows"]),
                "packages": {},
                "last_scan_day": None,
            }

    adv_state = {}
    if has_base:
        for r in conn.execute("SELECT * FROM advisory_base").fetchall():
            adv_state[r["advisory_id"]] = {
                "ecosystem": r["ecosystem"],
                "package": r["package"],
                "ranges": _parse_ranges(r["ranges"], r["ecosystem"]),
                "severity": r["severity"],
                "likelihood": r["likelihood"],
                "published_day": r["published_day"],
                "exploited_day": r["exploited_day"],
                "withdrawn": False,
            }

    open_by_dep = {}
    if has_base:
        for r in conn.execute("SELECT * FROM base_exposures").fetchall():
            open_by_dep.setdefault(r["deployment_id"], {})[r["advisory_id"]] = r["opened_day"]

    events = []
    for r in conn.execute(
        "SELECT deployment_id, day, seq, accepted_at_high_day, packages FROM scans"
    ).fetchall():
        if r["seq"] > base_seq and r["day"] <= read_day and _visible(
            r["accepted_at_high_day"], known_cutoff
        ):
            events.append((r["day"], r["seq"], "scan", r))
    for r in conn.execute(
        "SELECT deployment_id, day, seq, accepted_at_high_day, criticality, windows FROM changes"
    ).fetchall():
        if r["seq"] > base_seq and r["day"] <= read_day and _visible(
            r["accepted_at_high_day"], known_cutoff
        ):
            events.append((r["day"], r["seq"], "change", r))
    for r in conn.execute("SELECT * FROM advisory_events").fetchall():
        if (
            r["seq"] > base_seq
            and _visible(r["accepted_at_high_day"], known_cutoff)
            and (
                r["day"] <= read_day
                or (
                    r["kind"] == "exploit"
                    and r["exploited_day"] is not None
                    and r["exploited_day"] <= read_day
                )
            )
        ):
            events.append((r["day"], r["seq"], "advisory", r))
    events.sort(key=lambda x: (x[0], x[1]))

    def adv_covers(dep_id, aid):
        adv = adv_state.get(aid)
        if adv is None or adv["withdrawn"]:
            return None
        ver = deps[dep_id]["packages"].get((adv["ecosystem"], adv["package"]))
        if ver is None:
            return None
        vk = try_version_key(adv["ecosystem"], ver)
        if vk is None or not version_in_ranges(vk, adv["ranges"]):
            return None
        return ver

    def close_exposure(dep_id, aid):
        d = open_by_dep.get(dep_id)
        if d is not None:
            d.pop(aid, None)

    def reconcile_dep(dep_id, day):
        dep_open = open_by_dep.setdefault(dep_id, {})
        desired = set()
        for aid, adv in adv_state.items():
            if adv["withdrawn"]:
                continue
            ver = deps[dep_id]["packages"].get((adv["ecosystem"], adv["package"]))
            if ver is None:
                continue
            vk = try_version_key(adv["ecosystem"], ver)
            if vk is not None and version_in_ranges(vk, adv["ranges"]):
                desired.add(aid)
        for aid in list(dep_open):
            if aid not in desired:
                dep_open.pop(aid, None)
        for aid in desired:
            if aid not in dep_open:
                dep_open[aid] = day

    def reconcile_adv(aid, day):
        for dep_id in deps:
            dep_open = open_by_dep.setdefault(dep_id, {})
            covers = adv_covers(dep_id, aid)
            if covers is None:
                dep_open.pop(aid, None)
            elif aid not in dep_open:
                dep_open[aid] = day

    for day, seq, kind, ev in events:
        if kind == "scan":
            dep_id = ev["deployment_id"]
            dep = deps.get(dep_id)
            if dep is None:
                continue
            dep["packages"] = _packages_list_to_map(json.loads(ev["packages"]))
            prev_last = dep["last_scan_day"]
            dep["last_scan_day"] = day if prev_last is None or day > prev_last else prev_last
            reconcile_dep(dep_id, day)
        elif kind == "change":
            dep = deps.get(ev["deployment_id"])
            if dep is None:
                continue
            if ev["criticality"] is not None:
                dep["criticality"] = ev["criticality"]
            if ev["windows"] is not None:
                dep["windows"] = json.loads(ev["windows"])
        else:
            aid = ev["advisory_id"]
            ek = ev["kind"]
            if ek == "publish":
                meta = adv_meta.get(aid)
                if meta is None:
                    continue
                adv_state[aid] = {
                    "ecosystem": meta["ecosystem"],
                    "package": meta["package"],
                    "ranges": _parse_ranges(ev["ranges"], meta["ecosystem"]),
                    "severity": ev["severity"],
                    "likelihood": meta["likelihood"],
                    "published_day": meta["published_day"],
                    "exploited_day": None,
                    "withdrawn": False,
                }
                reconcile_adv(aid, day)
            elif ek == "amend":
                adv = adv_state.get(aid)
                if adv is None:
                    continue
                if ev["ranges"] is not None:
                    adv["ranges"] = _parse_ranges(ev["ranges"], adv["ecosystem"])
                if ev["severity"] is not None:
                    adv["severity"] = ev["severity"]
                reconcile_adv(aid, day)
            elif ek == "withdraw":
                adv = adv_state.get(aid)
                if adv is None:
                    continue
                adv["withdrawn"] = True
                for dep_id in deps:
                    close_exposure(dep_id, aid)
            elif ek == "exploit":
                adv = adv_state.get(aid)
                if adv is not None:
                    adv["exploited_day"] = ev["exploited_day"]

    accept_map = _load_acceptance_cover(conn, read_day, known_cutoff)
    if acceptance_day is not None:
        accept_map = acceptance_cover_on_day(conn, acceptance_day)
    out = []
    for dep_id, dep_open in open_by_dep.items():
        dep = deps[dep_id]
        crit = dep["criticality"]
        for aid, opened_day in dep_open.items():
            adv = adv_state.get(aid)
            if adv is None or adv["withdrawn"]:
                continue
            ver = dep["packages"].get((adv["ecosystem"], adv["package"]))
            if ver is None:
                continue
            severity = adv["severity"]
            fix_by = opened_day + sla_days(severity)
            if plan_mode:
                out.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": adv["ecosystem"],
                        "package": adv["package"],
                        "version": ver,
                        "fix_by": fix_by,
                        "accepted_until": accept_map.get((dep_id, aid)),
                    }
                )
                continue
            exploited_day = adv["exploited_day"]
            exploited = exploited_day is not None and exploited_day <= read_day
            accepted_until = accept_map.get((dep_id, aid))
            accepted = accepted_until is not None
            overdue = (not accepted) and read_day > fix_by
            weight = (
                0
                if accepted
                else exposure_weight(
                    crit, severity, exploited_day, fix_by, read_day
                )
            )
            out.append(
                {
                    "deployment_id": dep_id,
                    "advisory_id": aid,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "version": ver,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue,
                    "accepted_until": accepted_until,
                    "weight": weight,
                    "criticality": crit,
                    "severity": severity,
                    "exploited_day": exploited_day if exploited else None,
                }
            )
    if not plan_mode:
        out.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    return out


def compute_deployment(store, dep_id, as_of, known_cutoff=None):
    conn = store.conn
    has_base = store.has_base()
    base_day = store.base_day()
    if has_base and as_of < base_day:
        h = conn.execute(
            "SELECT criticality, windows, packages, last_scan_day FROM deployment_history "
            "WHERE deployment_id = ? AND effective_day <= ? "
            "ORDER BY effective_day DESC LIMIT 1",
            (dep_id, as_of),
        ).fetchone()
        if h is not None:
            return {
                "criticality": h["criticality"],
                "windows": json.loads(h["windows"]),
                "packages": json.loads(h["packages"]),
                "last_scan_day": h["last_scan_day"],
            }
    base_seq = store.base_seq() if has_base else 0
    row = conn.execute(
        "SELECT * FROM deployment_base WHERE deployment_id = ?", (dep_id,)
    ).fetchone()
    if row is None:
        row = conn.execute(
            "SELECT * FROM deployments WHERE deployment_id = ?", (dep_id,)
        ).fetchone()
        if row is None:
            return None
        packages = _packages_list_to_map(
            [
                {"ecosystem": r[0], "package": r[1], "version": r[2]}
                for r in conn.execute(
                    "SELECT ecosystem, package, version FROM deployment_packages "
                    "WHERE deployment_id = ?",
                    (dep_id,),
                ).fetchall()
            ]
        )
        state = {
            "criticality": row["criticality"],
            "windows": json.loads(row["windows"]),
            "packages": packages,
            "last_scan_day": row["last_scan_day"],
        }
    else:
        state = {
            "criticality": row["criticality"],
            "windows": json.loads(row["windows"]),
            "packages": _packages_list_to_map(json.loads(row["packages"])),
            "last_scan_day": row["last_scan_day"],
        }
    events = []
    for r in conn.execute(
        "SELECT day, seq, accepted_at_high_day, packages FROM scans WHERE deployment_id = ?",
        (dep_id,),
    ).fetchall():
        if (
            r["seq"] > base_seq
            and r["day"] <= as_of
            and _visible(r["accepted_at_high_day"], known_cutoff)
        ):
            events.append((r["day"], r["seq"], "scan", r))
    for r in conn.execute(
        "SELECT day, seq, accepted_at_high_day, criticality, windows FROM changes WHERE deployment_id = ?",
        (dep_id,),
    ).fetchall():
        if (
            r["seq"] > base_seq
            and r["day"] <= as_of
            and _visible(r["accepted_at_high_day"], known_cutoff)
        ):
            events.append((r["day"], r["seq"], "change", r))
    events.sort(key=lambda x: (x[0], x[1]))
    for day, seq, kind, ev in events:
        if kind == "scan":
            state["packages"] = _packages_list_to_map(json.loads(ev["packages"]))
            prev = state["last_scan_day"]
            state["last_scan_day"] = day if prev is None or day > prev else prev
        else:
            if ev["criticality"] is not None:
                state["criticality"] = ev["criticality"]
            if ev["windows"] is not None:
                state["windows"] = json.loads(ev["windows"])
    pkgs = [
        {"ecosystem": eco, "package": pkg, "version": ver}
        for (eco, pkg), ver in state["packages"].items()
    ]
    pkgs.sort(key=lambda p: (p["ecosystem"], p["package"]))
    return {
        "criticality": state["criticality"],
        "windows": state["windows"],
        "packages": pkgs,
        "last_scan_day": state["last_scan_day"],
    }
