import copy
import hashlib
import http.client
import json
import re
import unittest

from app.versions import ECOSYSTEMS, try_version_key, version_key
from app.validation import canonical_json
from tests.helpers import Harness
from tests.test_durability import ServerProcess, free_port


ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


def ranges(intro, fixed):
    return [{"introduced": intro, "fixed": fixed}]


def sign_stage1(data):
    return {
        "format": "exposure-stage1-export",
        "version": 1,
        "checksum": hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest(),
        "data": data,
    }


class Stage2Case(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()
        self._seq = 0
        self.reset()

    def tearDown(self):
        self.h.stop()

    def key(self, prefix="key"):
        self._seq += 1
        return "%s-%d" % (prefix, self._seq)

    def req(self, method, path, body=None, token=None, idem=None):
        return self.h.request(method, path, body=body, token=token, idem=idem)

    def dep(self, dep_id="d1", team_id="t1", criticality=3, windows=None):
        return {
            "deployment_id": dep_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": list(ALL_DAYS if windows is None else windows),
        }

    def reset(self, teams=None, deployments=None):
        if teams is None:
            teams = [{"team_id": "t1", "token": "team-one"}]
        if deployments is None:
            deployments = [self.dep()]
        s, b = self.req(
            "POST",
            "/_test/reset",
            body={
                "teams": teams,
                "deployments": deployments,
                "feed_token": "feed-one",
                "scanner_token": "scan-one",
                "ops_token": "ops-one",
            },
        )
        self.assertEqual((s, b), (204, None))

    def release(
        self,
        package,
        version,
        ecosystem=None,
        day=0,
        token="feed-one",
        idem=None,
        expect=201,
    ):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        s, b = self.req(
            "POST",
            "/releases",
            body=body,
            token=token,
            idem=idem if idem is not None else self.key("rel"),
        )
        self.assertEqual(s, expect, b)
        return s, b

    def advisory(
        self,
        advisory_id,
        package,
        range_list,
        ecosystem=None,
        severity=75,
        likelihood=500,
        day=0,
        token="feed-one",
        idem=None,
        expect=201,
    ):
        body = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": range_list,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        s, b = self.req(
            "POST",
            "/advisories",
            body=body,
            token=token,
            idem=idem if idem is not None else self.key("adv"),
        )
        self.assertEqual(s, expect, b)
        return s, b

    def scan_item(self, item):
        if isinstance(item, dict):
            return item
        if len(item) == 2:
            package, version = item
            return {"package": package, "version": version}
        ecosystem, package, version = item
        return {"ecosystem": ecosystem, "package": package, "version": version}

    def scan(
        self,
        deployment_id,
        packages,
        day=0,
        token="scan-one",
        idem=None,
        expect=200,
    ):
        body = {"day": day, "packages": [self.scan_item(p) for p in packages]}
        s, b = self.req(
            "POST",
            "/deployments/%s/scans" % deployment_id,
            body=body,
            token=token,
            idem=idem if idem is not None else self.key("scan"),
        )
        self.assertEqual(s, expect, b)
        return s, b

    def yank(
        self,
        package,
        version,
        ecosystem=None,
        day=0,
        token="feed-one",
        idem=None,
        expect=200,
    ):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        s, b = self.req(
            "POST",
            "/yanks",
            body=body,
            token=token,
            idem=idem if idem is not None else self.key("yank"),
        )
        self.assertEqual(s, expect, b)
        return s, b

    def freeze(
        self,
        deployment_id,
        start,
        until,
        day=0,
        token="ops-one",
        idem=None,
        expect=201,
    ):
        body = {
            "deployment_id": deployment_id,
            "from": start,
            "until": until,
            "day": day,
        }
        s, b = self.req(
            "POST",
            "/freezes",
            body=body,
            token=token,
            idem=idem if idem is not None else self.key("freeze"),
        )
        self.assertEqual(s, expect, b)
        return s, b

    def plan(self, day, slots, token="ops-one", idem=None, expect=201):
        s, b = self.req(
            "POST",
            "/plans",
            body={"day": day, "slots": slots},
            token=token,
            idem=idem if idem is not None else self.key("plan"),
        )
        self.assertEqual(s, expect, b)
        return s, b

    def exposures(self, query="", token="ops-one"):
        s, b = self.req("GET", "/exposures" + query, token=token)
        self.assertEqual(s, 200, b)
        return b

    def summary(self, token="ops-one"):
        s, b = self.req("GET", "/summary", token=token)
        self.assertEqual(s, 200, b)
        return b


class TestVersionSemantics(unittest.TestCase):
    def test_ecosystems_constant(self):
        self.assertEqual(ECOSYSTEMS, ("plain", "wren", "heron", "crane"))

    def test_plain_versions(self):
        self.assertLess(
            version_key("plain", "1.2.3"),
            version_key("plain", "1.2.4"),
        )
        self.assertLess(
            version_key("plain", "1.2.4"),
            version_key("plain", "1.10.0"),
        )
        for bad in [
            "1.2",
            "01.2.3",
            "1.2.3\n",
            "1.2.3-alpha",
            "1.2.3.4",
            "1000000000.0.0",
            "",
            "1" * 65,
            123,
        ]:
            self.assertIsNone(try_version_key("plain", bad), repr(bad))

    def test_wren_versions(self):
        chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.beta",
            "1.0.0-alpha.beta.1",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0-1",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0",
        ]
        for left, right in zip(chain, chain[1:]):
            self.assertLess(
                version_key("wren", left), version_key("wren", right), (left, right)
            )
        self.assertEqual(
            version_key("wren", "1.0.0+exp.7"),
            version_key("wren", "1.0.0+other"),
        )
        self.assertEqual(
            version_key("wren", "1.0.0-rc.2+exp.7"),
            version_key("wren", "1.0.0-rc.2"),
        )
        self.assertNotEqual(
            version_key("wren", "1.0.0-rc.2"),
            version_key("wren", "1.0.0"),
        )
        for bad in [
            "1.0.0-01",
            "1.0.0-1234567890",
            "1.0.0-",
            "1.0.0-rc..1",
            "1.0.0-rc_1",
            "01.0.0",
            "1.0.0\n",
        ]:
            self.assertIsNone(try_version_key("wren", bad), repr(bad))
        self.assertIsNotNone(try_version_key("wren", "1.0.0-rc.1+00build"))
        self.assertIsNotNone(try_version_key("wren", "1.0.0+00build"))

    def test_heron_versions(self):
        chain = [
            "1.0.dev0",
            "1.0a0",
            "1.0a1",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0.post1",
            "1.0.1",
            "1.1",
            "1.10",
            "2!0.1",
        ]
        for left, right in zip(chain, chain[1:]):
            self.assertLess(
                version_key("heron", left), version_key("heron", right), (left, right)
            )
        self.assertEqual(
            version_key("heron", "1.0"),
            version_key("heron", "1.0.0.0.0"),
        )
        self.assertEqual(
            version_key("heron", "0!1.0"),
            version_key("heron", "1.0"),
        )
        for bad in [
            "1.0alpha1",
            "1.0.post01",
            "1.2.3.4.5.6",
            "1.0-dev0",
            "1.0a",
            "1.0a0.post1",
            "01.0",
            "1.0\n",
        ]:
            self.assertIsNone(try_version_key("heron", bad), repr(bad))

    def test_crane_versions(self):
        upstream_chain = [
            "1.0~rc1",
            "1.0~rc2",
            "1.0",
            "1.0a",
            "1.0.",
            "1.0.1",
            "1.0+",
        ]
        for left, right in zip(upstream_chain, upstream_chain[1:]):
            self.assertLess(
                version_key("crane", left), version_key("crane", right), (left, right)
            )
        revision_chain = ["1.0", "1.0-1", "1.0-2", "1.0-10", "1.0-a"]
        for left, right in zip(revision_chain, revision_chain[1:]):
            self.assertLess(
                version_key("crane", left), version_key("crane", right), (left, right)
            )
        self.assertEqual(
            version_key("crane", "1.0"),
            version_key("crane", "1.0-0"),
        )
        self.assertEqual(
            version_key("crane", "1.0"),
            version_key("crane", "1.0-00"),
        )
        self.assertEqual(
            version_key("crane", "1.0"),
            version_key("crane", "0:1.0"),
        )
        self.assertLess(version_key("crane", "0.9"), version_key("crane", "1:0.1"))
        for bad in [
            "a1.0",
            "1.0-1-2",
            "1.0_1",
            "1234567890.0",
            "1.0-1234567890",
            " 1.0",
            "01:1.0",
            "1.0\n",
        ]:
            self.assertIsNone(try_version_key("crane", bad), repr(bad))

    def test_unknown_ecosystem_and_length_limit(self):
        self.assertIsNone(try_version_key("python", "1.0.0"))
        self.assertIsNone(try_version_key(None, "1.0.0"))
        self.assertIsNone(try_version_key("plain", "1" * 65))
        self.assertIsNone(try_version_key("plain", "1.0." + "1" * 10))
        self.assertIsNotNone(try_version_key("wren", "1.0.0+" + "a" * 58))
        self.assertIsNone(try_version_key("wren", "1.0.0+" + "a" * 59))


class TestEcosystemAPI(Stage2Case):
    def test_reset_and_release_validation(self):
        s, b = self.release("libz", "1.0.0")
        self.assertEqual(
            b["release"],
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
        )
        s, b = self.release("libz", "1.0.0", ecosystem="wren")
        self.assertEqual(
            b["release"],
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
        )
        valid = {"package": "libq", "version": "1.0.0", "day": 0}
        bad_bodies = [
            {"package": "libq", "version": "1.0.0", "day": 0, "ecosystem": "python"},
            {"package": "libq", "version": "1.0.0", "day": 0, "ecosystem": ""},
            {"package": "libq", "version": "1.0.0", "day": 0, "ecosystem": "PYTHON"},
            {"package": "libq", "version": "1.0.0\n", "day": 0},
            {"package": "libq", "version": "1.0.0", "day": True},
            {"package": "libq", "version": "1.0.0"},
            {"package": "libq", "version": "1.0.0", "day": 0, "extra": 1},
            {"package": "bad pkg", "version": "1.0.0", "day": 0},
        ]
        for body in bad_bodies:
            s, b = self.req(
                "POST", "/releases", body=body, token="feed-one", idem=self.key("bad")
            )
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        for body, eco in [
            ({"package": "libw", "version": "1.0.0-01", "day": 0, "ecosystem": "wren"}, "wren"),
            ({"package": "libh", "version": "1.0alpha", "day": 0, "ecosystem": "heron"}, "heron"),
            ({"package": "libc", "version": "a1.0", "day": 0, "ecosystem": "crane"}, "crane"),
            ({"package": "libp", "version": "1.0.0-alpha", "day": 0, "ecosystem": "plain"}, "plain"),
        ]:
            s, b = self.req(
                "POST", "/releases", body=body, token="feed-one", idem=self.key("badver")
            )
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), eco)
        s, b = self.req(
            "POST", "/releases", body=valid, token="team-one", idem=self.key("auth")
        )
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.req(
            "POST", "/releases", body=valid, token="scan-one", idem=self.key("auth")
        )
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.req("POST", "/releases", body=valid, idem=self.key("auth"))
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))

    def test_equivalent_release_identity(self):
        self.release("libz", "1.0.0+exp.1", ecosystem="wren")
        s, b = self.release(
            "libz", "1.0.0+exp.2", ecosystem="wren", expect=409
        )
        self.assertEqual(b["error"]["code"], "already_released")
        self.release("libz", "1.0.0", ecosystem="plain")
        s, b = self.release("libz", "1.0.0", ecosystem="wren", expect=409)
        self.assertEqual(b["error"]["code"], "already_released")
        self.release("libz", "1.0", ecosystem="crane")
        s, b = self.release("libz", "1.0-0", ecosystem="crane", expect=409)
        self.assertEqual(b["error"]["code"], "already_released")
        self.release("libz", "1.0", ecosystem="heron")
        s, b = self.release("libz", "1.0.0.0.0", ecosystem="heron", expect=409)
        self.assertEqual(b["error"]["code"], "already_released")
        self.release("libz", "1.0.0-rc.1", ecosystem="wren")

    def test_advisory_validation_and_identity(self):
        self.release("libz", "1.0.0", ecosystem="plain")
        self.release("libz", "1.0.0-alpha", ecosystem="wren")
        self.release("libz", "1.0.0", ecosystem="wren")
        self.release("libz", "1.0.dev0", ecosystem="heron")
        self.release("libz", "1.0", ecosystem="heron")
        self.release("libz", "1.0-1", ecosystem="crane")
        self.release("libz", "1.0-2", ecosystem="crane")
        self.scan(
            "d1",
            [
                ("libz", "1.0.0"),
                ("wren", "libz", "1.0.0-alpha"),
                ("heron", "libz", "1.0.dev0"),
                ("crane", "libz", "1.0-1"),
            ],
        )
        s, b = self.advisory(
            "A1",
            "libz",
            ranges("1.0.0", "1.1.0"),
            severity=80,
            likelihood=500,
            day=0,
        )
        self.assertEqual(
            b["advisory"],
            {
                "advisory_id": "A1",
                "ecosystem": "plain",
                "package": "libz",
                "ranges": ranges("1.0.0", "1.1.0"),
                "severity": 80,
                "likelihood": 500,
                "published_day": 0,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            },
        )
        s, b = self.advisory(
            "A1",
            "libz",
            ranges("1.0.0", "1.1.0"),
            ecosystem="wren",
            expect=409,
        )
        self.assertEqual(b["error"]["code"], "already_exists")
        self.advisory(
            "BAD",
            "libz",
            ranges("1.0.0", None),
            ecosystem="PYTHON",
            expect=422,
        )
        self.advisory(
            "BAD2",
            "libz",
            ranges("1.0.0-01", None),
            ecosystem="wren",
            expect=422,
        )
        self.advisory(
            "BAD3",
            "libz",
            ranges("1.1.0", "1.0.0"),
            ecosystem="plain",
            expect=422,
        )
        self.advisory("BAD4", "libz", [], ecosystem="plain", expect=422)
        self.advisory(
            "BAD5",
            "libz",
            [{"introduced": "1.0.0", "fixed": "2.0.0"}] * 11,
            ecosystem="plain",
            expect=422,
        )
        s, b = self.req(
            "POST",
            "/advisories/A1/exploited",
            body={"day": 0},
            token="feed-one",
            idem="explode-a1",
        )
        self.assertEqual(s, 200, b)
        self.assertEqual(b["advisory"]["ecosystem"], "plain")
        self.assertEqual(b["advisory"]["exploited_day"], 0)
        s, b = self.req(
            "POST",
            "/advisories/A1/exploited",
            body={"day": 0},
            token="feed-one",
            idem="explode-a1-again",
        )
        self.assertEqual((s, b["error"]["code"]), (409, "already_exploited"))
        s, b = self.advisory(
            "AW",
            "libz",
            ranges("1.0.0-alpha", "1.0.0"),
            ecosystem="wren",
            day=0,
        )
        self.assertEqual(b["advisory"]["ecosystem"], "wren")
        exp = self.exposures("?ecosystem=wren", token="team-one")["exposures"]
        self.assertEqual(len(exp), 1)
        self.assertEqual(exp[0]["advisory_id"], "AW")
        self.assertEqual(exp[0]["ecosystem"], "wren")
        self.assertEqual(exp[0]["package"], "libz")
        self.assertEqual(exp[0]["version"], "1.0.0-alpha")

    def test_scan_sorting_and_ecosystem_isolation(self):
        self.release("libz", "1.0-1", ecosystem="crane")
        self.release("liba", "1.0", ecosystem="heron")
        self.release("alpha", "1.0.0", ecosystem="plain")
        self.release("zeta", "1.0.0", ecosystem="plain")
        self.release("libz", "1.0.0", ecosystem="wren")
        self.release("libx", "1.0.0", ecosystem="wren")
        s, b = self.scan(
            "d1",
            [
                ("plain", "zeta", "1.0.0"),
                ("wren", "libz", "1.0.0"),
                ("plain", "alpha", "1.0.0"),
                ("heron", "liba", "1.0"),
                ("crane", "libz", "1.0-1"),
                ("wren", "libx", "1.0.0+build.9"),
            ],
            day=0,
        )
        expected = [
            {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
            {"ecosystem": "heron", "package": "liba", "version": "1.0"},
            {"ecosystem": "plain", "package": "alpha", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "zeta", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libx", "version": "1.0.0+build.9"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ]
        self.assertEqual(b["deployment"]["packages"], expected)
        s, doc = self.req("GET", "/deployments/d1", token="team-one")
        self.assertEqual((s, doc["deployment"]["packages"]), (200, expected))
        s, exp = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(exp["data"]["deployments"][0]["packages"], expected)
        s, b = self.scan(
            "d1",
            [("crane", "libz", "1.0-1"), ("wren", "libz", "1.0.0")],
            day=0,
        )
        self.assertEqual(
            b["deployment"]["packages"],
            [
                {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        )
        s, b = self.scan(
            "d1",
            [("wren", "libz", "1.0.0"), ("wren", "libz", "9.9.9")],
            day=0,
            expect=422,
        )
        self.assertEqual(b["error"]["code"], "validation_failed")
        s, b = self.scan(
            "d1",
            [{"ecosystem": "wren", "package": "libz", "version": "1.0.0", "extra": 1}],
            day=0,
            expect=422,
        )
        self.assertEqual(b["error"]["code"], "validation_failed")
        s, b = self.scan(
            "d1",
            [{"ecosystem": "python", "package": "libz", "version": "1.0.0"}],
            day=0,
            expect=422,
        )
        self.assertEqual(b["error"]["code"], "validation_failed")
        s, b = self.scan(
            "d1",
            [("crane", "libz", "1.0_1")],
            day=0,
            expect=422,
        )
        self.assertEqual(b["error"]["code"], "validation_failed")
        s, b = self.scan(
            "d1",
            [("plain", "libz", "1.0.0")],
            day=0,
            expect=409,
        )
        self.assertEqual(b["error"]["code"], "unknown_release")
        s, doc = self.req("GET", "/deployments/d1", token="team-one")
        self.assertEqual(
            doc["deployment"]["packages"],
            [
                {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        )

    def test_exposures_filter_and_shapes(self):
        self.reset(
            teams=[
                {"team_id": "t1", "token": "team-one"},
                {"team_id": "t2", "token": "team-two"},
            ],
            deployments=[
                self.dep("d1", "t1"),
                self.dep("d2", "t2"),
            ],
        )
        self.release("libp", "1.0.0", ecosystem="plain")
        self.release("libw", "1.0.0", ecosystem="wren")
        self.release("libh", "1.0.dev0", ecosystem="heron")
        self.release("libc", "1.0-1", ecosystem="crane")
        self.scan(
            "d1",
            [
                ("plain", "libp", "1.0.0"),
                ("wren", "libw", "1.0.0"),
                ("heron", "libh", "1.0.dev0"),
                ("crane", "libc", "1.0-1"),
            ],
            day=0,
        )
        self.scan("d2", [("plain", "libp", "1.0.0")], day=0)
        self.advisory("AP", "libp", ranges("1.0.0", None), day=0)
        self.advisory("AW", "libw", ranges("1.0.0", None), ecosystem="wren", day=0)
        self.advisory(
            "AH",
            "libh",
            ranges("1.0.dev0", None),
            ecosystem="heron",
            severity=95,
            day=0,
        )
        self.advisory(
            "AC",
            "libc",
            ranges("1.0-1", None),
            ecosystem="crane",
            day=0,
        )
        s, b = self.req(
            "POST",
            "/advisories/AH/exploited",
            body={"day": 0},
            token="feed-one",
            idem="exploit-ah",
        )
        self.assertEqual(s, 200, b)
        doc = self.exposures()
        self.assertEqual(doc["has_more"], False)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in doc["exposures"]],
            [("d1", "AC"), ("d1", "AH"), ("d1", "AP"), ("d1", "AW"), ("d2", "AP")],
        )
        first = doc["exposures"][0]
        self.assertEqual(
            set(first.keys()),
            {
                "deployment_id",
                "advisory_id",
                "ecosystem",
                "package",
                "version",
                "opened_day",
                "fix_by",
                "exploited",
                "overdue",
                "accepted_until",
                "via",
            },
        )
        self.assertEqual(first["ecosystem"], "crane")
        self.assertEqual(first["package"], "libc")
        self.assertEqual(first["version"], "1.0-1")
        self.assertEqual(first["fix_by"], 30)
        self.assertEqual(first["exploited"], False)
        self.assertEqual(first["overdue"], False)
        for eco, expected_ids in [
            ("wren", [("d1", "AW")]),
            ("heron", [("d1", "AH")]),
            ("plain", [("d1", "AP"), ("d2", "AP")]),
            ("crane", [("d1", "AC")]),
        ]:
            got = self.exposures("?ecosystem=" + eco)["exposures"]
            self.assertEqual(
                [(e["deployment_id"], e["advisory_id"]) for e in got],
                expected_ids,
                eco,
            )
        got = self.exposures("?ecosystem=plain")["exposures"]
        self.assertTrue(all(e["ecosystem"] == "plain" for e in got))
        for query in [
            "?ecosystem=python",
            "?ecosystem=",
            "?ecosystem=PLAIN",
            "?ecosystem=plain%0A",
            "?ecosystem=wren&ecosystem=heron",
            "?foo=1",
            "?limit=0",
            "?limit=501",
            "?limit=abc",
            "?limit=2&limit=3",
            "?after=d1",
            "?after=d1/A/B",
            "?after=d1/",
            "?after=/AP",
            "?after=d1/AP&after=d1/AW",
            "?&ecosystem=plain",
        ]:
            s, b = self.req("GET", "/exposures" + query, token="ops-one")
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), query)
        page = self.exposures("?limit=2")
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]],
            [("d1", "AC"), ("d1", "AH")],
        )
        self.assertEqual(page["has_more"], True)
        page = self.exposures("?limit=2&after=d1/AH")
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]],
            [("d1", "AP"), ("d1", "AW")],
        )
        self.assertEqual(page["has_more"], True)
        page = self.exposures("?limit=2&after=d1/AW")
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]],
            [("d2", "AP")],
        )
        self.assertEqual(page["has_more"], False)
        self.assertEqual(len(self.exposures("?deployment_id=d1")["exposures"]), 4)
        self.assertEqual(
            len(self.exposures("?deployment_id=d1&ecosystem=wren")["exposures"]), 1
        )
        s, b = self.req("GET", "/exposures?deployment_id=d2", token="team-one")
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.req("GET", "/exposures?deployment_id=nope", token="ops-one")
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        self.assertEqual(
            len(self.exposures(token="team-one")["exposures"]), 4
        )
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"]) for e in self.exposures(token="team-two")["exposures"]],
            [("d2", "AP")],
        )
        self.assertEqual(
            self.exposures("?ecosystem=wren", token="team-two")["exposures"], []
        )
        s, b = self.req("GET", "/exposures", token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.req("GET", "/exposures", token="scan-one")
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))
        s, b = self.req("GET", "/exposures")
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        ah = [e for e in self.exposures("?deployment_id=d1")["exposures"] if e["advisory_id"] == "AH"][0]
        self.assertEqual((ah["exploited"], ah["overdue"]), (True, False))
        self.release("tick", "1.0.0", ecosystem="plain", day=10)
        self.assertEqual(
            self.summary(),
            {
                "day": 10,
                "open_exposures": 5,
                "overdue": 1,
                "exploited_open": 1,
                "risk": 15150,
            },
        )
        flags = {
            (e["deployment_id"], e["advisory_id"]): (e["exploited"], e["overdue"])
            for e in self.exposures()["exposures"]
        }
        self.assertEqual(flags[("d1", "AH")], (True, True))
        self.assertEqual(flags[("d1", "AC")], (False, False))
        self.assertEqual(flags[("d2", "AP")], (False, False))


class TestYanks(Stage2Case):
    def test_yank_validation_roles_and_original_text(self):
        self.release("libz", "1.1.0+build.7", ecosystem="wren", day=0)
        self.release("libz", "1.0.0", ecosystem="plain", day=0)
        s, b = self.yank(
            "libz", "1.1.0", ecosystem="wren", day=0, idem="yank-one"
        )
        self.assertEqual(
            b["yank"],
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0+build.7", "day": 0},
        )
        s, b = self.yank("libz", "1.1.0", ecosystem="wren", day=0, idem="yank-one")
        self.assertEqual(
            b["yank"],
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0+build.7", "day": 0},
        )
        s, b = self.yank(
            "libz", "1.1.0", ecosystem="wren", day=1, idem="yank-one", expect=409
        )
        self.assertEqual(b["error"]["code"], "idempotency_key_reuse")
        s, b = self.yank(
            "libz", "1.1.0+other", ecosystem="wren", day=0, expect=409
        )
        self.assertEqual(b["error"]["code"], "already_yanked")
        s, b = self.yank("nope", "1.0.0", ecosystem="wren", day=0, expect=409)
        self.assertEqual(b["error"]["code"], "unknown_release")
        s, b = self.yank("libz", "9.0.0", ecosystem="wren", day=0, expect=409)
        self.assertEqual(b["error"]["code"], "unknown_release")
        s, b = self.yank("libz", "1.1.0", day=0, expect=409)
        self.assertEqual(b["error"]["code"], "unknown_release")
        s, b = self.yank("libz", "1.0.0", ecosystem="python", day=0, expect=422)
        self.assertEqual(b["error"]["code"], "validation_failed")
        s, b = self.yank("libz", "1.0_1", ecosystem="crane", day=0, expect=422)
        self.assertEqual(b["error"]["code"], "validation_failed")
        s, b = self.yank(
            "libz", "1.0.0", ecosystem="plain", day=0, token="team-one", expect=403
        )
        self.assertEqual(b["error"]["code"], "forbidden")
        s, b = self.yank(
            "libz", "1.0.0", ecosystem="plain", day=0, token="ops-one", expect=403
        )
        self.assertEqual(b["error"]["code"], "forbidden")
        s, b = self.yank(
            "libz", "1.0.0", ecosystem="plain", day=0, token="scan-one", expect=403
        )
        self.assertEqual(b["error"]["code"], "forbidden")
        s, b = self.req(
            "POST",
            "/yanks",
            body={"package": "libz", "version": "1.0.0", "ecosystem": "plain", "day": 0},
            idem=self.key("yank-noauth"),
        )
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        s, b = self.req(
            "POST",
            "/yanks",
            body={"package": "libz", "version": "1.0.0", "ecosystem": "plain", "day": 0},
            token="feed-one",
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, b = self.yank("libz", "1.0.0", ecosystem="plain", day=0)
        self.assertEqual(
            b["yank"],
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0},
        )

    def test_yanked_release_excluded_from_plans(self):
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        self.release("libz", "1.2.0", ecosystem="wren", day=0)
        self.scan("d1", [("wren", "libz", "1.0.0")], day=0)
        self.advisory(
            "A",
            "libz",
            ranges("1.0.0", "1.2.0"),
            ecosystem="wren",
            severity=90,
            day=0,
        )
        self.yank("libz", "1.1.0", ecosystem="wren", day=0)
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.2.0"}],
        )
        self.scan("d1", [("wren", "libz", "1.1.0")], day=0)
        exp = self.exposures()["exposures"]
        self.assertEqual(len(exp), 1)
        self.assertEqual(exp[0]["version"], "1.1.0")
        s, b = self.plan(0, 1, idem="already-done", expect=409)
        self.assertEqual(b["error"]["code"], "already_planned")

    def test_plan_still_upgrades_deployment_on_yanked_current(self):
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        self.yank("libz", "1.0.0", ecosystem="wren", day=1)
        self.scan("d1", [("wren", "libz", "1.0.0")], day=2)
        self.advisory(
            "A",
            "libz",
            ranges("1.0.0", "1.1.0"),
            ecosystem="wren",
            severity=90,
            day=3,
        )
        s, b = self.plan(3, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}],
        )
        self.scan("d1", [("wren", "libz", "1.1.0")], day=4)
        self.assertEqual(self.summary()["open_exposures"], 0)
        self.assertGreaterEqual(self.summary()["day"], 4)

    def test_yanked_unknown_fix_leaves_plan_empty(self):
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        self.release("libz", "1.2.0", ecosystem="wren", day=0)
        self.scan("d1", [("wren", "libz", "1.0.0")], day=0)
        self.advisory(
            "A",
            "libz",
            ranges("1.0.0", "1.3.0"),
            ecosystem="wren",
            severity=90,
            day=0,
        )
        self.yank("libz", "1.1.0", ecosystem="wren", day=0)
        self.yank("libz", "1.2.0", ecosystem="wren", day=0)
        s, b = self.plan(0, 1)
        self.assertEqual(b["plan"]["upgrades"], [])
        self.assertEqual(self.summary()["open_exposures"], 1)


class TestFreezes(Stage2Case):
    def test_freeze_validation_roles_ownership_and_replay(self):
        self.reset(
            teams=[
                {"team_id": "t1", "token": "team-one"},
                {"team_id": "t2", "token": "team-two"},
            ],
            deployments=[
                self.dep("d1", "t1"),
                self.dep("d2", "t2"),
            ],
        )
        s, b = self.freeze("d1", 0, 2, day=0, token="team-one", idem="f-one")
        self.assertEqual(
            b["freeze"],
            {"deployment_id": "d1", "from": 0, "until": 2, "day": 0},
        )
        s, b = self.freeze("d1", 0, 2, day=0, token="team-one", idem="f-one")
        self.assertEqual(
            b["freeze"],
            {"deployment_id": "d1", "from": 0, "until": 2, "day": 0},
        )
        s, b = self.freeze(
            "d1", 0, 3, day=0, token="team-one", idem="f-one", expect=409
        )
        self.assertEqual(b["error"]["code"], "idempotency_key_reuse")
        s, b = self.freeze(
            "d1", 0, 2, day=0, token="team-two", idem="f-other", expect=404
        )
        self.assertEqual(b["error"]["code"], "not_found")
        s, b = self.freeze(
            "d1", 0, 2, day=0, token="team-two", idem="f-other", expect=404
        )
        self.assertEqual(b["error"]["code"], "not_found")
        s, b = self.freeze(
            "d2", 0, 2, day=0, token="team-two", idem="f-other", expect=409
        )
        self.assertEqual(b["error"]["code"], "idempotency_key_reuse")
        s, b = self.freeze(
            "nope", 0, 2, day=0, token="team-one", idem="f-nope", expect=404
        )
        self.assertEqual(b["error"]["code"], "not_found")
        s, b = self.freeze(
            "d2", 1, 1, day=0, token="ops-one", idem="f-ops", expect=201
        )
        self.assertEqual(
            b["freeze"],
            {"deployment_id": "d2", "from": 1, "until": 1, "day": 0},
        )
        s, b = self.freeze(
            "nope", 0, 0, day=0, token="ops-one", idem="f-ops-nope", expect=404
        )
        self.assertEqual(b["error"]["code"], "not_found")
        s, b = self.freeze(
            "d1", 0, 1, day=0, token="ops-one", idem="f-overlap"
        )
        self.assertEqual(b["freeze"]["deployment_id"], "d1")
        s, b = self.freeze(
            "d1", 1, 3, day=0, token="team-one", idem="f-overlap-2"
        )
        self.assertEqual(b["freeze"]["from"], 1)
        for token, expect in [
            ("feed-one", 403),
            ("scan-one", 403),
        ]:
            s, b = self.freeze(
                "d1",
                0,
                0,
                day=0,
                token=token,
                idem=self.key("f-role"),
                expect=expect,
            )
            self.assertEqual(b["error"]["code"], "forbidden")
        s, b = self.req(
            "POST",
            "/freezes",
            body={"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
            idem=self.key("f-noauth"),
        )
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        for body in [
            {"deployment_id": "d1", "from": 0, "until": 0, "day": 1},
            {"deployment_id": "d1", "from": 3, "until": 2, "day": 0},
            {"deployment_id": "d1", "from": -1, "until": 2, "day": 0},
            {"deployment_id": "d1", "from": 0, "until": 2},
            {"deployment_id": "d1", "from": 0, "until": 2, "day": 0, "x": 1},
            {"deployment_id": "d1", "from": 0, "until": 2, "day": True},
        ]:
            s, b = self.req(
                "POST",
                "/freezes",
                body=body,
                token="ops-one",
                idem=self.key("f-bad"),
            )
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), body)
        s, b = self.req(
            "POST",
            "/freezes",
            body={"deployment_id": "d1", "from": 0, "until": 0, "day": 0},
            token="ops-one",
        )
        self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"))
        s, doc = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(
            [f["deployment_id"] for f in doc["data"]["freezes"]],
            ["d1", "d2", "d1", "d1"],
        )

    def test_freeze_blocks_inclusive_days_and_does_not_change_summary(self):
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.scan("d1", [("libz", "1.0.0")], day=0)
        self.advisory("A", "libz", ranges("1.0.0", "1.1.0"), day=0)
        before_summary = self.summary()
        before_exposures = self.exposures()
        self.freeze("d1", 1, 2, day=0)
        self.assertEqual(self.summary(), before_summary)
        self.assertEqual(self.exposures(), before_exposures)
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )
        self.release("tick1", "1.0.0", day=1)
        s, b = self.plan(1, 1)
        self.assertEqual(b["plan"]["upgrades"], [])
        self.release("tick2", "1.0.0", day=2)
        s, b = self.plan(2, 1)
        self.assertEqual(b["plan"]["upgrades"], [])
        self.release("tick3", "1.0.0", day=3)
        s, b = self.plan(3, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )
        self.assertEqual(self.exposures()["exposures"][0]["version"], "1.0.0")

    def test_zero_length_freeze_blocks_only_that_day(self):
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.scan("d1", [("libz", "1.0.0")], day=0)
        self.advisory("A", "libz", ranges("1.0.0", "1.1.0"), day=0)
        self.freeze("d1", 0, 0, day=0)
        s, b = self.plan(0, 1)
        self.assertEqual(b["plan"]["upgrades"], [])
        self.release("tick", "1.0.0", day=1)
        s, b = self.plan(1, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )

    def test_frozen_deployment_skipped_in_plan(self):
        self.reset(
            deployments=[
                self.dep("d1", "t1", criticality=5),
                self.dep("d2", "t1", criticality=1),
            ]
        )
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.release("libq", "1.0.0", day=0)
        self.release("libq", "1.1.0", day=0)
        self.scan("d1", [("libz", "1.0.0")], day=0)
        self.scan("d2", [("libq", "1.0.0")], day=0)
        self.advisory(
            "A", "libz", ranges("1.0.0", "1.1.0"), severity=100, day=0
        )
        self.advisory(
            "B", "libq", ranges("1.0.0", "1.1.0"), severity=50, day=0
        )
        self.freeze("d1", 0, 0, day=0)
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d2", "ecosystem": "plain", "package": "libq", "version": "1.1.0"}],
        )
        self.release("tick", "1.0.0", day=1)
        s, b = self.plan(1, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )

    def test_future_freeze_keeps_deployment_eligible_today(self):
        self.reset(
            deployments=[
                self.dep("d1", "t1", criticality=5),
                self.dep("d2", "t1", criticality=1),
            ]
        )
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.release("libq", "1.0.0", day=0)
        self.release("libq", "1.1.0", day=0)
        self.scan("d1", [("libz", "1.0.0")], day=0)
        self.scan("d2", [("libq", "1.0.0")], day=0)
        self.advisory(
            "A", "libz", ranges("1.0.0", "1.1.0"), severity=100, day=0
        )
        self.advisory(
            "B", "libq", ranges("1.0.0", "1.1.0"), severity=50, day=0
        )
        self.freeze("d1", 1, 2, day=0)
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )


class TestSharedSlots(Stage2Case):
    def test_shared_slot_multiple_deployments(self):
        self.reset(
            deployments=[
                self.dep("d1"),
                self.dep("d2", criticality=2),
                self.dep("d3", criticality=1),
            ]
        )
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        for dep_id in ("d1", "d2", "d3"):
            self.scan(dep_id, [("wren", "libz", "1.0.0")], day=0)
        self.advisory(
            "A",
            "libz",
            ranges("1.0.0", "1.1.0"),
            ecosystem="wren",
            severity=90,
            day=0,
        )
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [
                {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
                {"deployment_id": "d2", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
                {"deployment_id": "d3", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
            ],
        )

    def test_plain_slot_per_deployment(self):
        self.reset(
            deployments=[
                self.dep("d1"),
                self.dep("d2"),
            ]
        )
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.scan("d1", [("libz", "1.0.0")], day=0)
        self.scan("d2", [("libz", "1.0.0")], day=0)
        self.advisory("A", "libz", ranges("1.0.0", "1.1.0"), day=0)
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}],
        )
        self.release("tick", "1.0.0", day=1)
        s, b = self.plan(1, 2)
        self.assertEqual(
            b["plan"]["upgrades"],
            [
                {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
                {"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            ],
        )

    def test_cross_ecosystem_same_name_version_each_cost_slot(self):
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        self.release("libz", "1.0", ecosystem="heron", day=0)
        self.release("libz", "1.1", ecosystem="heron", day=0)
        self.release("libz", "1.0.0", ecosystem="plain", day=0)
        self.release("libz", "1.1.0", ecosystem="plain", day=0)
        self.scan(
            "d1",
            [
                ("wren", "libz", "1.0.0"),
                ("heron", "libz", "1.0"),
                ("plain", "libz", "1.0.0"),
            ],
            day=0,
        )
        self.advisory(
            "W", "libz", ranges("1.0.0", "1.1.0"), ecosystem="wren", severity=100, day=0
        )
        self.advisory(
            "H", "libz", ranges("1.0", "1.1"), ecosystem="heron", severity=100, day=0
        )
        self.advisory(
            "P", "libz", ranges("1.0.0", "1.1.0"), ecosystem="plain", severity=100, day=0
        )
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "1.1"}],
        )
        self.release("tick1", "1.0.0", day=1)
        s, b = self.plan(1, 3)
        self.assertEqual(len(b["plan"]["upgrades"]), 3)
        self.assertEqual(
            {u["ecosystem"] for u in b["plan"]["upgrades"]},
            {"plain", "wren", "heron"},
        )
        self.release("tick2", "1.0.0", day=2)
        s, b = self.plan(2, 2)
        self.assertEqual(
            [(u["ecosystem"], u["version"]) for u in b["plan"]["upgrades"]],
            [("heron", "1.1"), ("plain", "1.1.0")],
        )

    def test_rule4_fills_remaining_slots_with_zero_value(self):
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        self.scan("d1", [("wren", "libz", "1.0.0")], day=0)
        self.advisory(
            "A",
            "libz",
            ranges("1.0.0", "1.1.0"),
            ecosystem="wren",
            severity=0,
            day=0,
        )
        s, b = self.plan(0, 1)
        self.assertEqual(
            b["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}],
        )

    def test_slots_zero_returns_empty(self):
        self.release("libz", "1.0.0", ecosystem="wren", day=0)
        self.release("libz", "1.1.0", ecosystem="wren", day=0)
        self.scan("d1", [("wren", "libz", "1.0.0")], day=0)
        self.advisory(
            "A",
            "libz",
            ranges("1.0.0", "1.1.0"),
            ecosystem="wren",
            severity=90,
            day=0,
        )
        s, b = self.plan(0, 0)
        self.assertEqual(b["plan"]["upgrades"], [])


class TestDashboard(Stage2Case):
    REQUIRED_TESTIDS = [
        "dashboard-token",
        "dashboard-open",
        "dashboard-refresh",
        "dashboard-error",
        "summary-day",
        "summary-open-exposures",
        "summary-overdue",
        "summary-exploited-open",
        "summary-risk",
        "exposures-ecosystem",
        "exposures",
    ]

    def fetch_dashboard(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.h.port, timeout=15)
        try:
            conn.request("GET", "/dashboard")
            resp = conn.getresponse()
            status = resp.status
            content_type = resp.getheader("Content-Type")
            body = resp.read()
        finally:
            conn.close()
        return status, content_type, body

    def test_dashboard_contract_and_static_assets(self):
        status, content_type, raw = self.fetch_dashboard()
        self.assertEqual(status, 200)
        self.assertTrue(content_type.startswith("text/html"), content_type)
        html = raw.decode("utf-8")
        self.assertIn('<meta name="viewport"', html)
        self.assertIn("<style>", html)
        self.assertIn("<script>", html)
        self.assertNotRegex(html, r"<script[^>]+src=")
        self.assertNotRegex(html, r"<link[^>]+stylesheet")
        self.assertNotRegex(html, r"<link[^>]+href=[\"'](?!data:)")
        self.assertNotRegex(html, r"<img[^>]+src=")
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("url(", html.lower())
        self.assertIn("data:image/svg+xml", html)
        self.assertIn("%3A%2F%2Fwww.w3.org", html)
        markup = html.split("<script>", 1)[0]
        for tid in self.REQUIRED_TESTIDS:
            self.assertEqual(
                markup.count('data-testid="%s"' % tid), 1, "testid %s" % tid
            )
        options = re.findall(r'<option value="([^"]*)">', html)
        self.assertEqual(options, ["", "plain", "wren", "heron", "crane"])
        self.assertIn(
            '<div class="exposures" data-testid="exposures"></div>', html
        )
        self.assertRegex(
            html,
            r'<div class="exposures" data-testid="exposures">\s*</div>\s*'
            r'<div id="exposures-empty"[^>]*hidden>',
        )
        self.assertRegex(
            html,
            r'<section class="panel error" data-testid="dashboard-error" '
            r'role="alert" hidden></section>',
        )
        self.assertIn('<section id="fleet" hidden aria-live="polite">', html)
        for snippet in [
            "Authorization",
            "Bearer ",
            "fetch(",
            "AbortController",
            "seq",
            "mySeq !== seq",
            "encodeURIComponent(eco)",
            '"/summary"',
            '"/exposures"',
            "?limit=50",
            "exposure-",
            "-package",
            "-version",
            "-due",
            "-state",
            '"exploited"',
            '"overdue"',
            '"open"',
            "fleet.hidden = true",
            "exposuresBox.textContent = \"\"",
            "emptyNote.hidden = true",
            "showError(",
            "renderExposures(",
            "setSummary(",
            "addEventListener",
        ]:
            self.assertIn(snippet, html, snippet)
        self.assertIn("@media", html)
        self.assertIn("focus-visible", html)
        self.assertIn("grid-template-columns", html)
        self.assertIn("data-testid=\"dashboard-token\"", html)
        self.assertIn("data-testid=\"exposures-ecosystem\"", html)
        self.assertIn("data-testid=\"dashboard-refresh\"", html)

    def test_dashboard_requires_no_auth_and_other_methods_not_served(self):
        s, b = self.req("GET", "/dashboard")
        self.assertEqual(s, 200)
        self.assertIsInstance(b, bytes)
        s, b = self.req("GET", "/dashboard", token="bogus")
        self.assertEqual(s, 200)
        self.assertIsInstance(b, bytes)
        s, b = self.req("POST", "/dashboard")
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        s, b = self.req("POST", "/dashboard", token="ops-one")
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.req("GET", "/dashboard/extra", token="ops-one")
        self.assertEqual((s, b["error"]["code"]), (404, "not_found"))
        s, b = self.req("GET", "/dashboard/extra")
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))


class TestStage1Import(Stage2Case):
    def stage1_data(self):
        return {
            "highest_day": 2,
            "teams": [{"team_id": "t1"}],
            "tokens": [
                {"token": "ops-one", "caller": "ops", "current": True, "day": 0},
                {"token": "feed-one", "caller": "feed", "current": True, "day": 0},
                {"token": "scan-one", "caller": "scanner", "current": True, "day": 0},
                {"token": "team-one", "caller": "team:t1", "current": True, "day": 0},
                {"token": "feed-old", "caller": "feed", "current": False, "day": 0},
            ],
            "deployments": [
                {
                    "deployment_id": "d1",
                    "team_id": "t1",
                    "criticality": 3,
                    "windows": ALL_DAYS,
                    "packages": [{"package": "libz", "version": "1.0.0"}],
                    "last_scan_day": 0,
                }
            ],
            "releases": [
                {"package": "libz", "version": "1.0.0", "day": 0},
                {"package": "libz", "version": "1.1.0", "day": 2},
            ],
            "advisories": [
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": ranges("1.0.0", "1.1.0"),
                    "severity": 75,
                    "likelihood": 500,
                    "published_day": 1,
                    "exploited_day": None,
                }
            ],
            "scans": [
                {
                    "deployment_id": "d1",
                    "day": 0,
                    "packages": [{"package": "libz", "version": "1.0.0"}],
                }
            ],
            "changes": [],
            "exposures": [
                {
                    "deployment_id": "d1",
                    "advisory_id": "A1",
                    "package": "libz",
                    "version": "1.0.0",
                    "opened_day": 1,
                    "fix_by": 31,
                    "closed_day": None,
                }
            ],
            "plans": [
                {
                    "day": 2,
                    "slots": 1,
                    "upgrades": [
                        {
                            "deployment_id": "d1",
                            "package": "libz",
                            "version": "1.1.0",
                        }
                    ],
                }
            ],
            "idempotency": [
                {
                    "caller": "feed",
                    "key": "rel-key",
                    "path": "/releases",
                    "body": {"package": "libz", "version": "1.0.0", "day": 0},
                    "status": 201,
                    "response": {
                        "release": {
                            "package": "libz",
                            "version": "1.0.0",
                            "day": 0,
                        }
                    },
                },
                {
                    "caller": "ops",
                    "key": "plan-stale",
                    "path": "/plans",
                    "body": {"day": 1, "slots": 1},
                    "status": 409,
                    "response": {
                        "error": {
                            "code": "stale_time",
                            "message": "day is older than highest accepted day",
                        }
                    },
                },
                {
                    "caller": "scanner",
                    "key": "bad-scan",
                    "path": "/deployments/d1/scans",
                    "body": {
                        "day": 0,
                        "packages": [{"package": "ghost", "version": "1.0.0"}],
                    },
                    "status": 409,
                    "response": {
                        "error": {
                            "code": "unknown_release",
                            "message": "package version not released",
                        }
                    },
                },
            ],
        }

    def test_stage1_export_import_and_verbatim_replay(self):
        doc = sign_stage1(self.stage1_data())
        s, b = self.req("POST", "/_test/import", body=doc)
        self.assertEqual((s, b), (204, None))
        s, b = self.req("GET", "/deployments/d1", token="team-one")
        self.assertEqual(s, 200)
        self.assertEqual(
            b["deployment"]["packages"],
            [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        )
        self.assertEqual(b["deployment"]["last_scan_day"], 0)
        s, b = self.req("GET", "/advisories/A1", token="ops-one")
        self.assertEqual(s, 200)
        self.assertEqual(b["advisory"]["ecosystem"], "plain")
        self.assertEqual(b["advisory"]["package"], "libz")
        self.assertEqual(
            self.summary(),
            {
                "day": 2,
                "open_exposures": 1,
                "overdue": 0,
                "exploited_open": 0,
                "risk": 225,
            },
        )
        exp = self.exposures(token="team-one")
        self.assertEqual(exp["has_more"], False)
        self.assertEqual(len(exp["exposures"]), 1)
        row = exp["exposures"][0]
        self.assertEqual(row["ecosystem"], "plain")
        self.assertEqual(row["package"], "libz")
        self.assertEqual(row["version"], "1.0.0")
        self.assertEqual(row["opened_day"], 1)
        self.assertEqual(row["fix_by"], 31)
        self.assertEqual((row["exploited"], row["overdue"]), (False, False))
        s, exported = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(exported["format"], "exposure-stage4-export")
        self.assertEqual(exported["version"], 4)
        data = exported["data"]
        self.assertEqual(
            set(data.keys()),
            {
                "advisories",
                "changes",
                "deployment_history",
                "deployments",
                "exposure_versions",
                "exposures",
                "freezes",
                "highest_day",
                "idempotency",
                "min_as_of",
                "plans",
                "releases",
                "scans",
                "teams",
                "tokens",
                "min_known",
                "min_scan_day",
                "base_day",
                "has_base",
                "base_seq",
                "event_seq",
                "deployment_base",
                "advisory_base",
                "base_exposures",
                "advisory_events",
                "acceptances",
            },
        )
        self.assertEqual(data["freezes"], [])
        self.assertEqual(data["highest_day"], 2)
        self.assertEqual(
            data["releases"],
            [
                {
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.0.0",
                    "day": 0,
                    "yanked_day": None,
                    "requires": [],
                },
                {
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.1.0",
                    "day": 2,
                    "yanked_day": None,
                    "requires": [],
                },
            ],
        )
        self.assertEqual(
            data["plans"][0]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "plain",
                    "package": "libz",
                    "version": "1.1.0",
                }
            ],
        )
        s, b = self.req(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 0},
            token="feed-one",
            idem="rel-key",
        )
        self.assertEqual(
            (s, b),
            (
                201,
                {"release": {"package": "libz", "version": "1.0.0", "day": 0}},
            ),
        )
        s, b = self.req(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 1},
            token="feed-one",
            idem="rel-key",
        )
        self.assertEqual((s, b["error"]["code"]), (409, "idempotency_key_reuse"))
        s, b = self.req(
            "POST",
            "/plans",
            body={"day": 1, "slots": 1},
            token="ops-one",
            idem="plan-stale",
        )
        self.assertEqual(
            (s, b),
            (
                409,
                {
                    "error": {
                        "code": "stale_time",
                        "message": "day is older than highest accepted day",
                    }
                },
            ),
        )
        s, b = self.req(
            "POST",
            "/deployments/d1/scans",
            body={"day": 0, "packages": [{"package": "ghost", "version": "1.0.0"}]},
            token="scan-one",
            idem="bad-scan",
        )
        self.assertEqual(
            (s, b),
            (
                409,
                {
                    "error": {
                        "code": "unknown_release",
                        "message": "package version not released",
                    }
                },
            ),
        )
        s, b = self.req("GET", "/summary", token="feed-old")
        self.assertEqual((s, b["error"]["code"]), (401, "unauthenticated"))
        s, b = self.req(
            "POST",
            "/tokens",
            body={"role": "feed", "token": "feed-old", "day": 3},
            token="ops-one",
            idem="claim-old",
        )
        self.assertEqual((s, b["error"]["code"]), (409, "token_taken"))
        s, b = self.req("GET", "/summary", token="feed-one")
        self.assertEqual((s, b["error"]["code"]), (403, "forbidden"))

    def test_invalid_stage1_exports_rejected_atomically(self):
        s, before = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        before_data = before["data"]
        base = self.stage1_data()
        self.assertEqual(self.req("POST", "/_test/import", body=sign_stage1(base))[0], 204)
        s, after_ok = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        baseline = after_ok["data"]

        def mutated(fn):
            data = copy.deepcopy(base)
            fn(data)
            return sign_stage1(data)

        bad_docs = []
        extra = mutated(lambda d: d.__setitem__("freezes", []))
        bad_docs.append(extra)
        missing = mutated(lambda d: d.pop("changes"))
        bad_docs.append(missing)
        bad_release = mutated(
            lambda d: d["releases"][0].__setitem__("ecosystem", "wren")
        )
        bad_docs.append(bad_release)
        bad_package = mutated(
            lambda d: d["deployments"][0]["packages"][0].__setitem__(
                "ecosystem", "plain"
            )
        )
        bad_docs.append(bad_package)
        bad_version = mutated(
            lambda d: d["releases"][0].__setitem__("version", "1.0.0-alpha")
        )
        bad_docs.append(bad_version)
        bad_range = mutated(
            lambda d: d["advisories"][0].__setitem__(
                "ranges", ranges("01.0.0", None)
            )
        )
        bad_docs.append(bad_range)
        bad_fix = mutated(
            lambda d: d["exposures"][0].__setitem__("fix_by", 32)
        )
        bad_docs.append(bad_fix)
        bad_dup = mutated(
            lambda d: d["exposures"].append(copy.deepcopy(d["exposures"][0]))
        )
        bad_docs.append(bad_dup)
        bad_token = mutated(
            lambda d: d["tokens"].append(
                {"token": "feed-two", "caller": "feed", "current": True, "day": 0}
            )
        )
        bad_docs.append(bad_token)
        bad_caller = mutated(
            lambda d: d["tokens"][0].__setitem__("caller", "team:missing")
        )
        bad_docs.append(bad_caller)
        bad_idem_dup = mutated(
            lambda d: d["idempotency"].append(copy.deepcopy(d["idempotency"][0]))
        )
        bad_docs.append(bad_idem_dup)
        wrong_stage = sign_stage1(base)
        wrong_stage["version"] = 2
        bad_docs.append(wrong_stage)
        no_checksum = sign_stage1(base)
        no_checksum["checksum"] = "0" * 64
        bad_docs.append(no_checksum)
        for idx, bad in enumerate(bad_docs):
            s, b = self.req("POST", "/_test/import", body=bad)
            self.assertEqual((s, b["error"]["code"]), (422, "validation_failed"), idx)
        s, after_bad = self.req("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(after_bad["data"], baseline)
        self.assertNotEqual(before_data, baseline)


class TestStage2Durability(unittest.TestCase):
    def setUp(self):
        self.data_dir = None
        self.server = None
        self.port = free_port()

    def tearDown(self):
        if self.server is not None:
            self.server.stop()
        if self.data_dir is not None:
            import shutil

            shutil.rmtree(self.data_dir, ignore_errors=True)

    def test_kill_restart_preserves_yanks_freezes_and_ecosystem_state(self):
        import os
        import tempfile

        self.data_dir = tempfile.mkdtemp(prefix="exposure-s2-durability-")
        self.server = ServerProcess(self.data_dir, self.port)
        r = self.server.request
        s, _ = r(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": "team-one"}],
                "deployments": [
                    {
                        "deployment_id": "d1",
                        "team_id": "t1",
                        "criticality": 3,
                        "windows": ALL_DAYS,
                    }
                ],
                "feed_token": "feed-one",
                "scanner_token": "scan-one",
                "ops_token": "ops-one",
            },
        )
        self.assertEqual(s, 204)
        for ver, key in [("1.0.0", "r1"), ("1.1.0", "r2"), ("1.2.0", "r3")]:
            s, _ = r(
                "POST",
                "/releases",
                body={
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": ver,
                    "day": 0,
                },
                token="feed-one",
                idem=key,
            )
            self.assertEqual(s, 201)
        s, yank_resp = r(
            "POST",
            "/yanks",
            body={
                "ecosystem": "wren",
                "package": "libz",
                "version": "1.1.0",
                "day": 0,
            },
            token="feed-one",
            idem="yank-1",
        )
        self.assertEqual(s, 200)
        self.assertEqual(yank_resp["yank"]["version"], "1.1.0")
        s, _ = r(
            "POST",
            "/freezes",
            body={
                "deployment_id": "d1",
                "from": 5,
                "until": 9,
                "day": 0,
            },
            token="ops-one",
            idem="freeze-1",
        )
        self.assertEqual(s, 201)
        s, _ = r(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 0,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}
                ],
            },
            token="scan-one",
            idem="scan-1",
        )
        self.assertEqual(s, 200)
        s, _ = r(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": ranges("1.0.0", "1.2.0"),
                "severity": 90,
                "likelihood": 500,
                "day": 0,
            },
            token="feed-one",
            idem="adv-1",
        )
        self.assertEqual(s, 201)
        s, plan_resp = r(
            "POST",
            "/plans",
            body={"day": 0, "slots": 1},
            token="ops-one",
            idem="plan-0",
        )
        self.assertEqual(s, 201)
        self.assertEqual(
            plan_resp["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": "1.2.0",
                }
            ],
        )
        s, export_before = r("GET", "/_test/export")
        self.assertEqual(s, 200)
        s, summary_before = r("GET", "/summary", token="ops-one")
        self.assertEqual(s, 200)
        s, exp_before = r("GET", "/exposures", token="ops-one")
        self.assertEqual(s, 200)
        self.server.stop()
        self.server = ServerProcess(self.data_dir, self.port)
        r = self.server.request
        s, export_after = r("GET", "/_test/export")
        self.assertEqual((s, export_after), (200, export_before))
        s, summary_after = r("GET", "/summary", token="ops-one")
        self.assertEqual((s, summary_after), (200, summary_before))
        s, exp_after = r("GET", "/exposures", token="ops-one")
        self.assertEqual((s, exp_after), (200, exp_before))
        s, again = r(
            "POST",
            "/yanks",
            body={
                "ecosystem": "wren",
                "package": "libz",
                "version": "1.1.0",
                "day": 0,
            },
            token="feed-one",
            idem="yank-1",
        )
        self.assertEqual((s, again), (200, yank_resp))
        s, again = r(
            "POST",
            "/plans",
            body={"day": 0, "slots": 1},
            token="ops-one",
            idem="plan-0",
        )
        self.assertEqual((s, again), (201, plan_resp))
        s, b = r(
            "POST",
            "/yanks",
            body={
                "ecosystem": "wren",
                "package": "libz",
                "version": "1.1.0",
                "day": 0,
            },
            token="feed-one",
            idem="yank-again",
        )
        self.assertEqual((s, b["error"]["code"]), (409, "already_yanked"))
        s, b = r(
            "POST",
            "/plans",
            body={"day": 0, "slots": 1},
            token="ops-one",
            idem="plan-again",
        )
        self.assertEqual((s, b["error"]["code"]), (409, "already_planned"))
        s, _ = r(
            "POST",
            "/releases",
            body={
                "ecosystem": "plain",
                "package": "tick5",
                "version": "1.0.0",
                "day": 5,
            },
            token="feed-one",
            idem="tick-5",
        )
        self.assertEqual(s, 201)
        s, plan5 = r(
            "POST",
            "/plans",
            body={"day": 5, "slots": 1},
            token="ops-one",
            idem="plan-5",
        )
        self.assertEqual(s, 201)
        self.assertEqual(plan5["plan"]["upgrades"], [])
        s, _ = r(
            "POST",
            "/releases",
            body={
                "ecosystem": "plain",
                "package": "tick10",
                "version": "1.0.0",
                "day": 10,
            },
            token="feed-one",
            idem="tick-10",
        )
        self.assertEqual(s, 201)
        s, plan10 = r(
            "POST",
            "/plans",
            body={"day": 10, "slots": 1},
            token="ops-one",
            idem="plan-10",
        )
        self.assertEqual(s, 201)
        self.assertEqual(
            plan10["plan"]["upgrades"],
            [
                {
                    "deployment_id": "d1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "version": "1.2.0",
                }
            ],
        )
        s, doc = r("GET", "/_test/export")
        self.assertEqual(s, 200)
        self.assertEqual(doc["data"]["freezes"][0]["from"], 5)
        self.assertEqual(doc["data"]["highest_day"], 10)


if __name__ == "__main__":
    unittest.main()
