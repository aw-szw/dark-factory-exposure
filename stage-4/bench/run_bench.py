"""Run paired policy quality trials and a max-scale HTTP latency check."""

import hashlib
import http.client
import json
import os
import random
import shutil
import statistics
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.policy import sla_days  # noqa: E402
from app.server import make_server  # noqa: E402
from app.service import Service  # noqa: E402
from app.store import Store  # noqa: E402
from app.validation import canonical_json  # noqa: E402
from app.versions import ECOSYSTEMS, version_key  # noqa: E402
from bench.paired import default_quarters, run_paired, _ecosystem_versions  # noqa: E402


def _http(port, method, path, body=None, token=None, idem=None, timeout=30):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {}
    payload = None
    if body is not None:
        payload = canonical_json(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if idem is not None:
        headers["Idempotency-Key"] = idem
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    status = resp.status
    conn.close()
    parsed = None if raw == b"" else json.loads(raw.decode("utf-8"))
    return status, parsed


def build_max_scale_doc():
    rng = random.Random(98765)
    teams = [{"team_id": "team%03d" % i} for i in range(20)]
    tokens = [
        {"token": "bench-ops-token", "caller": "ops", "current": True, "day": 0},
        {"token": "bench-feed-token", "caller": "feed", "current": True, "day": 0},
        {"token": "bench-scan-token", "caller": "scanner", "current": True, "day": 0},
    ]
    for t in teams:
        tokens.append({"token": "bench-tok-" + t["team_id"], "caller": "team:" + t["team_id"], "current": True, "day": 0})
    package_keys = []
    for i in range(100):
        eco = ECOSYSTEMS[i % len(ECOSYSTEMS)]
        pkg = "pkg%03d" % (i // len(ECOSYSTEMS))
        package_keys.append((eco, pkg))
    versions_by_pkg = {}
    releases = []
    advisories = []
    ranges_by_pkg = {}
    yanked_count = 0
    by_eco = {}
    for eco, pkg in package_keys:
        by_eco.setdefault(eco, []).append(pkg)
    target_by_key = {}
    for eco, pkgs in by_eco.items():
        for idx, pkg in enumerate(pkgs):
            target_by_key[(eco, pkg)] = pkgs[(idx + 1) % len(pkgs)]
    for eco, pkg in package_keys:
        versions = _ecosystem_versions(eco, 30)
        versions_by_pkg[(eco, pkg)] = versions
        requires = [
            {
                "package": target_by_key[(eco, pkg)],
                "range": {"introduced": None, "fixed": None},
            }
        ]
        for idx, v in enumerate(versions):
            yanked_day = 2 if idx in (10, 20) else None
            if yanked_day is not None:
                yanked_count += 1
            releases.append(
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": v,
                    "day": 0,
                    "yanked_day": yanked_day,
                    "requires": requires,
                }
            )
        advs = []
        for k in range(6):
            fixed_idx = rng.randint(3, len(versions) - 1)
            severity = rng.choice([10, 25, 40, 50, 70, 75, 85, 90, 95, 100])
            likelihood = rng.choice([0, 100, 300, 500, 700, 900, 1000])
            ranges = [{"introduced": versions[0], "fixed": versions[fixed_idx]}]
            aid = "adv-%s-%s-%d" % (eco, pkg, k)
            advs.append({"aid": aid, "severity": severity, "ranges": ranges})
            advisories.append(
                {
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "ranges": ranges,
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": 0,
                    "exploited_day": None if rng.random() < 0.7 else 0,
                    "amended_day": None,
                    "withdrawn_day": None,
                }
            )
        ranges_by_pkg[(eco, pkg)] = advs
    deployments = []
    exposures = []
    freezes = []
    for i in range(300):
        dep_id = "dep%04d" % i
        chosen = sorted(rng.sample(package_keys, 30))
        dep_packages = [
            {"ecosystem": eco, "package": pkg, "version": versions_by_pkg[(eco, pkg)][0]}
            for eco, pkg in chosen
        ]
        deployments.append(
            {
                "deployment_id": dep_id,
                "team_id": teams[i % len(teams)]["team_id"],
                "criticality": rng.randint(1, 5),
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": dep_packages,
                "last_scan_day": 0,
            }
        )
        if i % 10 == 0:
            freezes.append({"deployment_id": dep_id, "from": 1, "until": 5, "day": 0})
        for eco, pkg in chosen:
            for adv in ranges_by_pkg[(eco, pkg)]:
                exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv["aid"],
                        "ecosystem": eco,
                        "package": pkg,
                        "version": versions_by_pkg[(eco, pkg)][0],
                        "opened_day": 0,
                        "fix_by": sla_days(adv["severity"]),
                        "closed_day": None,
                    }
                )
    for idx, exp in enumerate(exposures, 1):
        exp["id"] = idx
    history = []
    for dep in deployments:
        history.append(
            {
                "deployment_id": dep["deployment_id"],
                "effective_day": 0,
                "criticality": dep["criticality"],
                "windows": dep["windows"],
                "packages": dep["packages"],
                "last_scan_day": dep["last_scan_day"],
            }
        )
    exposure_versions = [
        {
            "exposure_id": exp["id"],
            "effective_day": 0,
            "version": exp["version"],
        }
        for exp in exposures
    ]
    deployment_base = [
        {
            "deployment_id": dep["deployment_id"],
            "criticality": dep["criticality"],
            "windows": dep["windows"],
            "packages": dep["packages"],
            "last_scan_day": dep["last_scan_day"],
        }
        for dep in deployments
    ]
    advisory_base = [
        {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": adv["ranges"],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }
        for adv in advisories
    ]
    base_exposures = [
        {
            "deployment_id": exp["deployment_id"],
            "advisory_id": exp["advisory_id"],
            "ecosystem": exp["ecosystem"],
            "package": exp["package"],
            "version": exp["version"],
            "opened_day": exp["opened_day"],
        }
        for exp in exposures
    ]
    data = {
        "highest_day": 0,
        "min_as_of": 0,
        "min_known": 0,
        "min_scan_day": 0,
        "base_day": 0,
        "has_base": True,
        "base_seq": 0,
        "event_seq": 0,
        "teams": teams,
        "tokens": tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "scans": [],
        "changes": [],
        "exposures": exposures,
        "plans": [],
        "freezes": freezes,
        "idempotency": [],
        "deployment_history": history,
        "exposure_versions": exposure_versions,
        "deployment_base": deployment_base,
        "advisory_base": advisory_base,
        "base_exposures": base_exposures,
        "advisory_events": [],
        "acceptances": [],
    }
    checksum = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
    return {
        "format": "exposure-stage4-export",
        "version": 4,
        "checksum": checksum,
        "data": data,
    }


def measure_http_plan_latency():
    temp_dir = tempfile.mkdtemp(prefix="exposure-bench-")
    store = Store(temp_dir)
    service = Service(store)
    server = make_server(service, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        doc = build_max_scale_doc()
        t0 = time.perf_counter()
        status, body = _http(port, "POST", "/_test/import", body=doc, timeout=60)
        import_ms = (time.perf_counter() - t0) * 1000.0
        if status != 204:
            raise RuntimeError("import failed: %s %s" % (status, body))
        latencies = []
        operation_latencies = []
        read_latencies = []
        upgrades = None

        def timed(method, path, body=None, token="bench-ops-token", idem=None, timeout=10):
            t0 = time.perf_counter()
            status, parsed = _http(port, method, path, body=body, token=token, idem=idem, timeout=timeout)
            return status, parsed, (time.perf_counter() - t0) * 1000.0

        status, body, elapsed = timed(
            "POST", "/plans", body={"day": 0, "slots": 1000}, idem="bench-plan-0"
        )
        latencies.append(elapsed)
        if status != 201:
            raise RuntimeError("plan failed: %s %s" % (status, body))
        upgrades = len(body["plan"]["upgrades"])

        data = doc["data"]
        first_adv = data["advisories"][0]
        new_severity = 85 if first_adv["severity"] != 85 else 95
        status, body, elapsed = timed(
            "POST",
            "/advisories/%s/amendments" % first_adv["advisory_id"],
            body={"day": 1, "severity": new_severity},
            token="bench-feed-token",
            idem="bench-amend-0",
        )
        operation_latencies.append(elapsed)
        if status != 200:
            raise RuntimeError("amendment failed: %s %s" % (status, body))

        withdrawn_aid = data["advisories"][1]["advisory_id"]
        status, body, elapsed = timed(
            "POST",
            "/advisories/%s/withdrawal" % withdrawn_aid,
            body={"day": 1},
            token="bench-feed-token",
            idem="bench-withdraw-0",
        )
        operation_latencies.append(elapsed)
        if status != 200:
            raise RuntimeError("withdrawal failed: %s %s" % (status, body))

        late_aid = None
        for adv in data["advisories"][2:]:
            if adv["exploited_day"] is None and adv["advisory_id"] != withdrawn_aid:
                late_aid = adv["advisory_id"]
                break
        if late_aid is not None:
            status, body, elapsed = timed(
                "POST",
                "/advisories/%s/exploited" % late_aid,
                body={"day": 1, "since": 0},
                token="bench-feed-token",
                idem="bench-exploit-0",
            )
            operation_latencies.append(elapsed)
            if status != 200:
                raise RuntimeError("late exploit failed: %s %s" % (status, body))

        accepted = None
        for exp in data["base_exposures"]:
            if exp["advisory_id"] != withdrawn_aid and not (
                late_aid is not None and exp["advisory_id"] == late_aid
            ):
                accepted = exp
                break
        if accepted is not None:
            status, body, elapsed = timed(
                "POST",
                "/acceptances",
                body={
                    "deployment_id": accepted["deployment_id"],
                    "advisory_id": accepted["advisory_id"],
                    "day": 1,
                    "until": 4,
                },
                idem="bench-accept-0",
            )
            operation_latencies.append(elapsed)
            if status != 201:
                raise RuntimeError("acceptance failed: %s %s" % (status, body))

        scan_dep = data["deployments"][0]
        status, body, elapsed = timed(
            "POST",
            "/deployments/%s/scans" % scan_dep["deployment_id"],
            body={"day": 1, "packages": scan_dep["packages"]},
            token="bench-scan-token",
            idem="bench-late-scan-0",
        )
        operation_latencies.append(elapsed)
        if status != 200:
            raise RuntimeError("late scan failed: %s %s" % (status, body))

        for query in ("as_of=0&known=1", "as_of=1&known=1"):
            for resource in ("summary", "exposures?limit=500&"):
                if resource.startswith("exposures"):
                    path = "/exposures?limit=500&" + query
                else:
                    path = "/summary?" + query
                status, body, elapsed = timed("GET", path, token="bench-ops-token")
                read_latencies.append(elapsed)
                if status != 200:
                    raise RuntimeError("known read failed: %s %s" % (status, body))

        for day in range(1, 5):
            status, body, elapsed = timed(
                "POST",
                "/plans",
                body={"day": day, "slots": 1000},
                idem="bench-plan-%d" % day,
            )
            latencies.append(elapsed)
            if status != 201:
                raise RuntimeError("plan failed: %s %s" % (status, body))
        return {
            "max_volume": {
                "teams": len(data["teams"]),
                "deployments": len(data["deployments"]),
                "packages": 100,
                "ecosystems": len(ECOSYSTEMS),
                "releases": len(data["releases"]),
                "yanked_releases": sum(1 for r in data["releases"] if r["yanked_day"] is not None),
                "advisories": len(data["advisories"]),
                "open_exposures": len(data["exposures"]),
                "freezes": len(data["freezes"]),
                "packages_per_deployment": 30,
                "slots": 1000,
                "requires": len(data["releases"]),
            },
            "import_ms": round(import_ms, 2),
            "plan_latencies_ms": [round(x, 2) for x in latencies],
            "plan_min_ms": round(min(latencies), 2),
            "plan_median_ms": round(statistics.median(latencies), 2),
            "plan_peak_ms": round(max(latencies), 2),
            "operation_latencies_ms": [round(x, 2) for x in operation_latencies],
            "operation_peak_ms": round(max(operation_latencies), 2) if operation_latencies else 0.0,
            "known_read_latencies_ms": [round(x, 2) for x in read_latencies],
            "known_read_peak_ms": round(max(read_latencies), 2) if read_latencies else 0.0,
            "upgrades_returned": upgrades,
        }
    finally:
        server.shutdown()
        server.server_close()
        store.close()
        shutil.rmtree(temp_dir, ignore_errors=True)




def _count_plan_slots(upgrades):
    plain = 0
    shared = set()
    for u in upgrades:
        if u["ecosystem"] == "plain":
            plain += 1
        else:
            shared.add((u["ecosystem"], u["package"], version_key(u["ecosystem"], u["version"])))
    return plain + len(shared)


def measure_banded_max_scale_latency():
    """Max-scale banded-dependency benchmark: 300 deployments x 15 coordinated pairs, 3000 releases."""
    temp_dir = tempfile.mkdtemp(prefix="exposure-banded-bench-")
    store = Store(temp_dir)
    service = Service(store)
    server = make_server(service, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        feed, scanner, ops = "band-feed", "band-scan", "band-ops"
        teams = [{"team_id": "team-%02d" % i, "token": "band-t-%02d" % i} for i in range(20)]
        deployments = [
            {
                "deployment_id": "dep-%03d" % i,
                "team_id": "team-%02d" % (i % 20),
                "criticality": (i % 5) + 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
            for i in range(300)
        ]
        t0 = time.perf_counter()
        status, body = _http(
            port,
            "POST",
            "/_test/reset",
            body={
                "teams": teams,
                "deployments": deployments,
                "feed_token": feed,
                "scanner_token": scanner,
                "ops_token": ops,
            },
            timeout=10,
        )
        if status != 204:
            raise RuntimeError("banded reset failed: %s %s" % (status, body))
        packages = []
        for ei, eco in enumerate(ECOSYSTEMS):
            for pi in range(25):
                pkg = "pkg-%d-%02d" % (ei, pi)
                packages.append((eco, pkg))
                for vi in range(30):
                    ver = (
                        "1.%d.0" % vi
                        if eco in ("plain", "wren")
                        else ("1.%d" % vi if eco == "heron" else "1.%d-0" % vi)
                    )
                    reqs = []
                    if pi >= 10:
                        target = "pkg-%d-%02d" % (ei, pi - 10)
                        bound = (
                            "1.15.0"
                            if eco in ("plain", "wren")
                            else ("1.15" if eco == "heron" else "1.15-0")
                        )
                        if vi < 15:
                            reqs.append({"package": target, "range": {"introduced": None, "fixed": bound}})
                        else:
                            reqs.append({"package": target, "range": {"introduced": bound, "fixed": None}})
                    status, body = _http(
                        port,
                        "POST",
                        "/releases",
                        body={
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "day": 0,
                            "requires": reqs,
                        },
                        token=feed,
                        idem="band-rel-%d-%d-%d" % (ei, pi, vi),
                    )
                    if status != 201:
                        raise RuntimeError("banded release failed: %s %s" % (status, body))
        for idx, (eco, pkg) in enumerate(packages):
            for ai in range(6):
                hi_v = 10 + ai * 2
                hi = (
                    "1.%d.0" % hi_v
                    if eco in ("plain", "wren")
                    else ("1.%d" % hi_v if eco == "heron" else "1.%d-0" % hi_v)
                )
                status, body = _http(
                    port,
                    "POST",
                    "/advisories",
                    body={
                        "advisory_id": "MADV-%03d-%d" % (idx, ai),
                        "ecosystem": eco,
                        "package": pkg,
                        "ranges": [{"introduced": None, "fixed": hi}],
                        "severity": 30 + ((idx + ai) % 7) * 11,
                        "likelihood": 100 + ((idx * 37 + ai * 19) % 800),
                        "day": 1,
                    },
                    token=feed,
                    idem="band-adv-%d-%d" % (idx, ai),
                )
                if status != 201:
                    raise RuntimeError("banded advisory failed: %s %s" % (status, body))
        dep_packages = []
        for di in range(300):
            pkgs = []
            chosen = set()
            base_eco = di % 4
            for k in range(15):
                eco = ECOSYSTEMS[(base_eco + (k // 5)) % 4]
                ei = ECOSYSTEMS.index(eco)
                leaf_idx = (di + k) % 10
                for p_i in (leaf_idx, leaf_idx + 10):
                    pk = (eco, "pkg-%d-%02d" % (ei, p_i))
                    if pk not in chosen:
                        chosen.add(pk)
                        v0 = (
                            "1.0.0"
                            if eco in ("plain", "wren")
                            else ("1.0" if eco == "heron" else "1.0-0")
                        )
                        pkgs.append({"ecosystem": eco, "package": pk[1], "version": v0})
            dep_packages.append(pkgs)
            status, body = _http(
                port,
                "POST",
                "/deployments/dep-%03d/scans" % di,
                body={"day": 2, "packages": pkgs},
                token=scanner,
                idem="band-scan-%d" % di,
            )
            if status != 200:
                raise RuntimeError("banded scan failed: %s %s" % (status, body))
        status, body = _http(
            port,
            "POST",
            "/deployments/dep-000/changes",
            body={"day": 10, "criticality": 5},
            token=ops,
            idem="band-chg-0",
        )
        if status != 200:
            raise RuntimeError("banded change failed: %s %s" % (status, body))
        status, body = _http(
            port,
            "POST",
            "/advisories/MADV-000-0/exploited",
            body={"day": 20},
            token=feed,
            idem="band-exp-0",
        )
        if status != 200:
            raise RuntimeError("banded exploited failed: %s %s" % (status, body))
        operation_latencies = []

        def timed_op(method, path, body=None, token=ops, idem=None, timeout=10):
            start = time.perf_counter()
            status, parsed = _http(port, method, path, body=body, token=token, idem=idem, timeout=timeout)
            return status, parsed, (time.perf_counter() - start) * 1000.0

        status, body, elapsed = timed_op(
            "POST",
            "/advisories/MADV-000-1/amendments",
            body={"day": 20, "severity": 95},
            token=feed,
            idem="band-amend-0",
        )
        operation_latencies.append(elapsed)
        if status != 200:
            raise RuntimeError("banded amendment failed: %s %s" % (status, body))
        status, body, elapsed = timed_op(
            "POST",
            "/advisories/MADV-025-0/withdrawal",
            body={"day": 20},
            token=feed,
            idem="band-withdraw-0",
        )
        operation_latencies.append(elapsed)
        if status != 200:
            raise RuntimeError("banded withdrawal failed: %s %s" % (status, body))
        status, body, elapsed = timed_op(
            "POST",
            "/deployments/dep-001/scans",
            body={"day": 15, "packages": dep_packages[1]},
            token=scanner,
            idem="band-late-scan-0",
        )
        operation_latencies.append(elapsed)
        if status != 200:
            raise RuntimeError("banded late scan failed: %s %s" % (status, body))
        status, body, elapsed = timed_op(
            "POST",
            "/acceptances",
            body={
                "deployment_id": "dep-000",
                "advisory_id": "MADV-000-0",
                "day": 20,
                "until": 24,
            },
            idem="band-accept-0",
        )
        operation_latencies.append(elapsed)
        if status != 201:
            raise RuntimeError("banded acceptance failed: %s %s" % (status, body))
        setup_ms = (time.perf_counter() - t0) * 1000.0
        read_latencies = []
        for path in (
            "/summary?as_of=15&known=20",
            "/exposures?limit=500&as_of=15&known=20",
        ):
            status, body, elapsed = timed_op("GET", path)
            read_latencies.append(elapsed)
            if status != 200:
                raise RuntimeError("banded known read failed: %s %s" % (status, body))
        latencies = []
        upgrades = None
        for day in range(21, 26):
            t0 = time.perf_counter()
            status, body = _http(
                port,
                "POST",
                "/plans",
                body={"day": day, "slots": 1000},
                token=ops,
                idem="band-plan-%d" % day,
                timeout=10,
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
            if status != 201:
                raise RuntimeError("banded plan failed: %s %s" % (status, body))
            upgrades_list = body["plan"]["upgrades"]
            if _count_plan_slots(upgrades_list) > 1000:
                raise RuntimeError("banded plan exceeded slots")
            if upgrades is None:
                upgrades = len(upgrades_list)
        return {
            "volume": {
                "teams": 20,
                "deployments": 300,
                "packages": 100,
                "ecosystems": len(ECOSYSTEMS),
                "releases": 3000,
                "advisories": 600,
                "packages_per_deployment": 30,
                "coordinated_pairs_per_deployment": 15,
                "slots": 1000,
            },
            "setup_ms": round(setup_ms, 2),
            "plan_latencies_ms": [round(x, 2) for x in latencies],
            "plan_min_ms": round(min(latencies), 2),
            "plan_median_ms": round(statistics.median(latencies), 2),
            "plan_peak_ms": round(max(latencies), 2),
            "operation_latencies_ms": [round(x, 2) for x in operation_latencies],
            "operation_peak_ms": round(max(operation_latencies), 2) if operation_latencies else 0.0,
            "known_read_latencies_ms": [round(x, 2) for x in read_latencies],
            "known_read_peak_ms": round(max(read_latencies), 2) if read_latencies else 0.0,
            "upgrades_returned": upgrades,
        }
    finally:
        server.shutdown()
        server.server_close()
        store.close()
        shutil.rmtree(temp_dir, ignore_errors=True)


def main():
    paired = run_paired(default_quarters())
    latency = measure_http_plan_latency()
    banded = measure_banded_max_scale_latency()
    report = {"paired": paired, "max_scale_http": latency, "banded_max_scale_http": banded}
    print(json.dumps(report, indent=2, sort_keys=True))
    summary = paired["summary"]
    ok = (
        summary["mean_candidate_loss"] < summary["mean_reference_loss"]
        and summary["worst_regression_pct"] <= 5.0
        and latency["plan_peak_ms"] < 500.0
        and banded["plan_peak_ms"] < 500.0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
