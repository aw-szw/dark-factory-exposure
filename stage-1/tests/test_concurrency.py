import threading
import unittest

from tests.helpers import Harness


class TestConcurrency(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()
        self.h.reset()

    def tearDown(self):
        self.h.stop()

    def run_parallel(self, count, fn):
        barrier = threading.Barrier(count)
        results = [None] * count
        errors = []

        def worker(i):
            try:
                barrier.wait(timeout=10)
                results[i] = fn(i)
            except Exception as exc:
                errors.append((i, exc))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        for t in threads:
            self.assertFalse(t.is_alive())
        return results

    def test_50_same_key_same_body_all_replay(self):
        def fn(_i):
            return self.h.request(
                "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0},
                token="feed-one", idem="same-key",
            )

        results = self.run_parallel(50, fn)
        for s, b in results:
            self.assertEqual(s, 201, b)
            self.assertEqual(b, results[0][1])
        doc = self.h.request("GET", "/_test/export")[1]["data"]
        self.assertEqual(len(doc["releases"]), 1)
        self.assertEqual(len(doc["idempotency"]), 1)

    def test_50_conflicting_same_key_one_winner(self):
        def fn(i):
            return self.h.request(
                "POST", "/releases",
                body={"package": "libz", "version": "1.0.%d" % i, "day": 0},
                token="feed-one", idem="race-key",
            )

        results = self.run_parallel(50, fn)
        winners = [(s, b) for s, b in results if s == 201]
        losers = [(s, b) for s, b in results if s == 409]
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(losers), 49)
        for s, b in losers:
            self.assertEqual(b["error"]["code"], "idempotency_key_reuse")
        doc = self.h.request("GET", "/_test/export")[1]["data"]
        self.assertEqual(len(doc["releases"]), 1)
        self.assertEqual(len(doc["idempotency"]), 1)

    def test_50_unique_writes(self):
        def fn(i):
            return self.h.request(
                "POST", "/releases",
                body={"package": "pkg-%02d" % i, "version": "1.0.0", "day": 0},
                token="feed-one", idem="k-%02d" % i,
            )

        results = self.run_parallel(50, fn)
        for s, b in results:
            self.assertEqual(s, 201, b)
        doc = self.h.request("GET", "/_test/export")[1]["data"]
        self.assertEqual(len(doc["releases"]), 50)
        self.assertEqual(len(doc["idempotency"]), 50)

    def test_50_mixed_reads_and_same_scan(self):
        s, _ = self.h.request(
            "POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0},
            token="feed-one", idem="rel",
        )
        self.assertEqual(s, 201)

        def fn(i):
            if i % 2 == 0:
                return self.h.request(
                    "POST", "/deployments/d1/scans",
                    body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token="scan-one", idem="scan-same",
                )
            return self.h.request("GET", "/summary", token="ops-one")

        results = self.run_parallel(50, fn)
        for i, (s, b) in enumerate(results):
            self.assertEqual(s, 200, b)
            if i % 2 == 1:
                self.assertEqual(b["day"], 0)
        doc = self.h.request("GET", "/_test/export")[1]["data"]
        self.assertEqual(len(doc["scans"]), 1)


if __name__ == "__main__":
    unittest.main()
