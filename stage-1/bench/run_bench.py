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
from bench.paired import default_quarters, run_paired, _versions  # noqa: E402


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
    packages = ["pkg%03d" % i for i in range(100)]
    releases = []
    advisories = []
    ranges_by_pkg = {}
    for p in packages:
        versions = _versions(30)
        for v in versions:
            releases.append({"package": p, "version": v, "day": 0})
        advs = []
        for k in range(6):
            fixed_idx = rng.randint(3, len(versions) - 1)
            severity = rng.choice([10, 25, 40, 50, 70, 75, 85, 90, 95, 100])
            likelihood = rng.choice([0, 100, 300, 500, 700, 900, 1000])
            ranges = [{"introduced": "1.0.0", "fixed": versions[fixed_idx]}]
            aid = "adv-%s-%d" % (p, k)
            advs.append({"aid": aid, "severity": severity, "ranges": ranges})
            advisories.append(
                {
                    "advisory_id": aid,
                    "package": p,
                    "ranges": ranges,
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": 0,
                    "exploited_day": None if rng.random() < 0.7 else 0,
                }
            )
        ranges_by_pkg[p] = advs
    deployments = []
    exposures = []
    for i in range(300):
        dep_id = "dep%04d" % i
        chosen = sorted(rng.sample(packages, 30))
        dep_packages = [{"package": p, "version": "1.0.0"} for p in chosen]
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
        for p in chosen:
            for adv in ranges_by_pkg[p]:
                exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv["aid"],
                        "package": p,
                        "version": "1.0.0",
                        "opened_day": 0,
                        "fix_by": sla_days(adv["severity"]),
                        "closed_day": None,
                    }
                )
    data = {
        "highest_day": 0,
        "teams": teams,
        "tokens": tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "scans": [],
        "changes": [],
        "exposures": exposures,
        "plans": [],
        "idempotency": [],
    }
    checksum = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
    return {
        "format": "exposure-stage1-export",
        "version": 1,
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
        upgrades = None
        for day in range(5):
            t0 = time.perf_counter()
            status, body = _http(
                port,
                "POST",
                "/plans",
                body={"day": day, "slots": 1000},
                token="bench-ops-token",
                idem="bench-plan-%d" % day,
                timeout=10,
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
            if status != 201:
                raise RuntimeError("plan failed: %s %s" % (status, body))
            if upgrades is None:
                upgrades = len(body["plan"]["upgrades"])
        data = doc["data"]
        return {
            "max_volume": {
                "teams": len(data["teams"]),
                "deployments": len(data["deployments"]),
                "packages": 100,
                "releases": len(data["releases"]),
                "advisories": len(data["advisories"]),
                "open_exposures": len(data["exposures"]),
                "packages_per_deployment": 30,
                "slots": 1000,
            },
            "import_ms": round(import_ms, 2),
            "plan_latencies_ms": [round(x, 2) for x in latencies],
            "plan_min_ms": round(min(latencies), 2),
            "plan_median_ms": round(statistics.median(latencies), 2),
            "plan_peak_ms": round(max(latencies), 2),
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
    report = {"paired": paired, "max_scale_http": latency}
    print(json.dumps(report, indent=2, sort_keys=True))
    summary = paired["summary"]
    ok = (
        summary["mean_candidate_loss"] < summary["mean_reference_loss"]
        and summary["worst_regression_pct"] <= 5.0
        and latency["plan_peak_ms"] < 500.0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
