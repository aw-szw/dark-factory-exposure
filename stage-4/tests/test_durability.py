import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from helpers import stage3_export_doc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ServerProcess:
    def __init__(self, data_dir, port):
        self.data_dir = data_dir
        self.port = port
        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = data_dir
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "app.main"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError("server exited: %s" % err)
            try:
                s, _ = self.request("GET", "/health", timeout=0.3)
                if s == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("server did not become healthy")

    def request(self, method, path, body=None, token=None, idem=None, timeout=10):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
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

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        if self.proc.stderr:
            self.proc.stderr.close()


class TestDurability(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="exposure-durability-")
        self.port = free_port()
        self.server = None

    def tearDown(self):
        if self.server is not None:
            self.server.stop()
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def test_survives_kill_and_restart(self):
        self.server = ServerProcess(self.data_dir, self.port)
        r = self.server.request
        s, _ = r("POST", "/_test/reset", body={
            "teams": [{"team_id": "t1", "token": "team-one"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": "feed-one", "scanner_token": "scan-one", "ops_token": "ops-one",
        })
        self.assertEqual(s, 204)
        s, first_rel = r("POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token="feed-one", idem="rel")
        self.assertEqual(s, 201)
        s, first_scan = r("POST", "/deployments/d1/scans", body={
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]
        }, token="scan-one", idem="scan")
        self.assertEqual(s, 200)
        s, _ = r("POST", "/advisories", body={
            "advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 80, "likelihood": 500, "day": 1,
        }, token="feed-one", idem="adv")
        self.assertEqual(s, 201)
        s, _ = r("POST", "/advisories/A1/exploited", body={"day": 2}, token="feed-one", idem="exp")
        self.assertEqual(s, 200)
        s, _ = r("POST", "/releases", body={"package": "libz", "version": "1.1.0", "day": 2}, token="feed-one", idem="rel2")
        self.assertEqual(s, 201)
        s, first_plan = r("POST", "/plans", body={"day": 2, "slots": 1}, token="ops-one", idem="plan")
        self.assertEqual(s, 201)
        self.assertEqual(first_plan["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}])
        s, first_refusal = r("POST", "/deployments/d1/scans", body={
            "day": 3, "packages": [{"package": "nope", "version": "1.0.0"}]
        }, token="scan-one", idem="bad-scan")
        self.assertEqual(s, 409)
        self.assertEqual(first_refusal["error"]["code"], "unknown_release")
        s, _ = r("POST", "/deployments/d1/scans", body={
            "day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]
        }, token="scan-one", idem="scan-close")
        self.assertEqual(s, 200)
        s, _ = r("POST", "/tokens", body={"role": "feed", "token": "feed-two", "day": 4}, token="ops-one", idem="rot")
        self.assertEqual(s, 200)
        s, _ = r("POST", "/tokens", body={"team_id": "t1", "token": "team-two", "day": 4}, token="ops-one", idem="rot-t")
        self.assertEqual(s, 200)
        s, summary_before = r("GET", "/summary", token="ops-one")
        self.assertEqual(s, 200)
        s, doc_before = r("GET", "/_test/export")
        self.assertEqual(s, 200)

        # simulate abrupt termination
        self.server.stop()
        self.server = ServerProcess(self.data_dir, self.port)
        r = self.server.request

        s, doc_after = r("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(doc_after, doc_before)
        s, summary_after = r("GET", "/summary", token="ops-one")
        self.assertEqual(summary_after, summary_before)
        self.assertGreaterEqual(summary_after["open_exposures"], 0)
        # duplicates and historical tokens are durable
        s, again = r("POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token="feed-two", idem="rel")
        self.assertEqual((s, again), (201, first_rel))
        s, again = r("POST", "/plans", body={"day": 2, "slots": 1}, token="ops-one", idem="plan")
        self.assertEqual((s, again), (201, first_plan))
        s, again = r("POST", "/plans", body={"day": 2, "slots": 1}, token="ops-one", idem="plan-new")
        self.assertEqual((s, again["error"]["code"]), (409, "stale_time"))
        s, plan4 = r("POST", "/plans", body={"day": 4, "slots": 0}, token="ops-one", idem="plan4")
        self.assertEqual(s, 201)
        s, again = r("POST", "/plans", body={"day": 4, "slots": 0}, token="ops-one", idem="plan4-new")
        self.assertEqual((s, again["error"]["code"]), (409, "already_planned"))
        s, again = r("POST", "/plans", body={"day": 4, "slots": 0}, token="ops-one", idem="plan4")
        self.assertEqual((s, again), (201, plan4))
        s, again = r("POST", "/deployments/d1/scans", body={
            "day": 3, "packages": [{"package": "nope", "version": "1.0.0"}]
        }, token="scan-one", idem="bad-scan")
        self.assertEqual((s, again), (409, first_refusal))
        s, _ = r("GET", "/summary", token="feed-one")
        self.assertEqual(s, 401)
        s, _ = r("GET", "/summary", token="team-one")
        self.assertEqual(s, 401)
        s, _ = r("GET", "/summary", token="feed-two")
        self.assertEqual(s, 403)
        s, _ = r("GET", "/deployments/d1", token="team-two")
        self.assertEqual(s, 200)
        s, _ = r("POST", "/tokens", body={"role": "feed", "token": "feed-one", "day": 5}, token="ops-one", idem="taken")
        self.assertEqual(s, 409)
        # new writes work after restart and advance day
        s, _ = r("POST", "/releases", body={"package": "libz", "version": "1.2.0", "day": 5}, token="feed-two", idem="rel3")
        self.assertEqual(s, 201)
        s, b = r("POST", "/plans", body={"day": 4, "slots": 0}, token="ops-one", idem="stale")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))

    def test_stage3_import_bounds_survive_kill_and_restart(self):
        self.server = ServerProcess(self.data_dir, self.port)
        r = self.server.request
        s, b = r("POST", "/_test/import", body=stage3_export_doc(), token="ops-one", idem="imp")
        self.assertEqual((s, b), (204, None))
        s, doc_before = r("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(
            (
                doc_before["data"]["min_known"],
                doc_before["data"]["min_scan_day"],
                doc_before["data"]["base_day"],
            ),
            (10, 10, 10),
        )
        self.server.stop()
        self.server = ServerProcess(self.data_dir, self.port)
        r = self.server.request
        s, doc_after = r("GET", "/_test/export")
        self.assertEqual(doc_after, doc_before)
        s, b = r("POST", "/deployments/d1/scans", body={
            "day": 9, "packages": [{"package": "libz", "version": "1.1.0"}]
        }, token="scan-one", idem="late")
        self.assertEqual((s, b["error"]["code"]), (409, "stale_time"))
        s, b = r("GET", "/exposures?as_of=8&known=9", token="ops-one")
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = r("GET", "/exposures?as_of=8&known=10", token="ops-one")
        self.assertEqual((s, len(b["exposures"])), (200, 1))
        s, b = r("GET", "/exposures?as_of=6", token="ops-one")
        self.assertEqual((s, b["exposures"][0]["version"], b["exposures"][0]["fix_by"]), (200, "1.0.0", 36))

    def test_data_dir_from_env_and_files_created(self):
        self.server = ServerProcess(self.data_dir, self.port)
        self.assertTrue(os.path.exists(os.path.join(self.data_dir, "state.db")))
        s, b = self.server.request("GET", "/health")
        self.assertEqual((s, b), (200, {"status": "ok"}))


if __name__ == "__main__":
    unittest.main()
