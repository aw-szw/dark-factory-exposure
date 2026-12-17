import hashlib
import http.client
import json
import os
import shutil
import tempfile
import threading

from app.server import make_server
from app.service import Service
from app.store import Store
from app.validation import canonical_json


def stage3_export_doc():
    history = []
    for day, version, last_scan in [(0, None, None), (5, "1.0.0", 5), (10, "1.1.0", 10)]:
        history.append(
            {
                "deployment_id": "d1",
                "effective_day": day,
                "criticality": 3,
                "windows": [0, 3],
                "packages": [] if version is None else [{"ecosystem": "plain", "package": "libz", "version": version}],
                "last_scan_day": last_scan,
            }
        )
    data = {
        "highest_day": 10,
        "min_as_of": 0,
        "teams": [{"team_id": "t1"}],
        "tokens": [
            {"token": "ops-one", "caller": "ops", "current": True, "day": 0},
            {"token": "feed-one", "caller": "feed", "current": True, "day": 0},
            {"token": "scan-one", "caller": "scanner", "current": True, "day": 0},
            {"token": "team-one", "caller": "team:t1", "current": True, "day": 0},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 3],
                "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
                "last_scan_day": 10,
            }
        ],
        "releases": [
            {"ecosystem": "plain", "package": "libz", "version": v, "day": 0, "yanked_day": None, "requires": []}
            for v in ["1.0.0", "1.1.0", "1.2.0"]
        ],
        "advisories": [
            {
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 80,
                "likelihood": 500,
                "published_day": 6,
                "exploited_day": None,
            }
        ],
        "scans": [
            {"deployment_id": "d1", "day": 5, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
            {"deployment_id": "d1", "day": 10, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]},
        ],
        "changes": [],
        "exposures": [
            {
                "id": 1,
                "deployment_id": "d1",
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "version": "1.0.0",
                "opened_day": 6,
                "fix_by": 36,
                "closed_day": 10,
            }
        ],
        "plans": [],
        "freezes": [],
        "idempotency": [],
        "deployment_history": history,
        "exposure_versions": [{"exposure_id": 1, "effective_day": 6, "version": "1.0.0"}],
    }
    return {
        "format": "exposure-stage3-export",
        "version": 3,
        "checksum": hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest(),
        "data": data,
    }


class Harness:
    def __init__(self, data_dir=None, keep_dir=False):
        self.keep_dir = keep_dir
        self.data_dir = data_dir or tempfile.mkdtemp(prefix="exposure-test-")
        self.store = None
        self.service = None
        self.server = None
        self.thread = None
        self.port = None

    def start(self):
        self.store = Store(self.data_dir)
        self.service = Service(self.store)
        self.server = make_server(self.service, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        return self

    def stop(self, cleanup=True):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.store is not None:
            self.store.close()
            self.store = None
        if cleanup and not self.keep_dir and os.path.isdir(self.data_dir):
            shutil.rmtree(self.data_dir, ignore_errors=True)

    def request(self, method, path, body=None, token=None, idem=None, headers=None, raw_body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {}
        if headers:
            hdrs.update(headers)
        if token is not None:
            hdrs["Authorization"] = "Bearer " + token
        if idem is not None:
            hdrs["Idempotency-Key"] = idem
        data = None
        if raw_body is not None:
            data = raw_body
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
        try:
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        parsed = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = raw
        return status, parsed

    def reset(self, teams=None, deployments=None, tokens=None):
        if teams is None:
            teams = [{"team_id": "t1", "token": "team-one"}]
        if deployments is None:
            deployments = [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}
            ]
        if tokens is None:
            tokens = {"feed_token": "feed-one", "scanner_token": "scan-one", "ops_token": "ops-one"}
        body = {
            "teams": teams,
            "deployments": deployments,
            "feed_token": tokens["feed_token"],
            "scanner_token": tokens["scanner_token"],
            "ops_token": tokens["ops_token"],
        }
        status, _ = self.request("POST", "/_test/reset", body=body)
        assert status == 204, status
        return body
