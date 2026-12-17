import hashlib
import json
import re
import threading

from .errors import (
    ApiError,
    forbidden,
    not_found,
    unauthenticated,
    validation_error,
)
from .pages import DASHBOARD_HTML
from .policy import (
    PlanningContext,
    candidate_policy,
    exposure_weight,
    sla_days,
    version_in_ranges,
)
from .responses import RawResponse
from .validation import (
    canonical_json,
    check_object,
    is_int,
    parse_json_body,
    validate_bool_int,
    validate_day,
    validate_deployment_query,
    validate_ecosystem,
    validate_exposures_query,
    validate_id,
    validate_idem_key,
    validate_package,
    validate_ranges,
    validate_requires,
    validate_reset_body,
    validate_summary_query,
    validate_token_text,
    validate_version,
    validate_version_text,
    validate_windows,
)
from .versions import try_version_key, version_key

STAGE1_EXPORT_FORMAT = "exposure-stage1-export"
STAGE1_EXPORT_VERSION = 1
STAGE2_EXPORT_FORMAT = "exposure-stage2-export"
STAGE2_EXPORT_VERSION = 2
EXPORT_FORMAT = "exposure-stage3-export"
EXPORT_VERSION = 3


def key_json(key):
    return json.dumps(key, separators=(",", ":"), ensure_ascii=True)


def ranges_from_json(text, ecosystem):
    raw = json.loads(text)
    return [
        (
            None if r["introduced"] is None else version_key(ecosystem, r["introduced"]),
            None if r["fixed"] is None else version_key(ecosystem, r["fixed"]),
        )
        for r in raw
    ]


def err_body(code, message):
    return {"error": {"code": code, "message": message}}


class Service:
    def __init__(self, store):
        self.store = store
        self.lock = threading.RLock()
        self._plan_static = None

    def handle(self, method, path, headers, query_string, raw_body):
        with self.lock:
            try:
                result = self._dispatch(method, path, headers, query_string, raw_body)
            except ApiError as exc:
                result = exc.status, exc.body()
            if method != "GET" and path.rstrip("/") != "/plans":
                self._plan_static = None
            return result

    # ------------------------------------------------------------------
    # Dispatch and shared checks
    # ------------------------------------------------------------------
    def _dispatch(self, method, path, headers, query_string, raw_body):
        if not path.startswith("/"):
            return 404, err_body("not_found", "not found")
        raw_segments = path[1:].split("/")
        segments = []
        from urllib.parse import unquote

        for seg in raw_segments:
            try:
                segments.append(unquote(seg))
            except Exception:
                segments.append(seg)

        if method == "GET" and segments == ["health"]:
            return 200, {"status": "ok"}
        if method == "GET" and segments == ["dashboard"]:
            return 200, RawResponse("text/html; charset=utf-8", DASHBOARD_HTML)
        if segments and segments[0] == "_test":
            if segments == ["_test", "reset"] and method == "POST":
                return self._handle_reset(raw_body)
            if segments == ["_test", "export"] and method == "GET":
                return self._handle_export()
            if segments == ["_test", "import"] and method == "POST":
                return self._handle_import(raw_body)
            return 404, err_body("not_found", "not found")

        caller = self._authenticate(headers)
        route = self._match_route(method, segments)
        if route is None:
            return 404, err_body("not_found", "not found")
        kind, path_id = route

        allowed = {
            "tokens": {"ops"},
            "release": {"feed"},
            "yanks": {"feed"},
            "freezes": {"team", "ops"},
            "advisory_create": {"feed"},
            "advisory_exploited": {"feed"},
            "advisory_get": {"ops"},
            "scan": {"scanner"},
            "deployment_get": {"team", "ops"},
            "change": {"ops"},
            "exposures": {"team", "ops"},
            "summary": {"ops"},
            "plans": {"ops"},
        }[kind]

        role, team_id = self._role_of(caller)
        if role not in allowed:
            raise forbidden()

        if kind in ("scan", "deployment_get", "change"):
            dep_row = self._get_deployment_row(path_id)
            if dep_row is None:
                raise not_found()
            if kind == "deployment_get" and role == "team" and dep_row["team_id"] != team_id:
                raise not_found()
            if kind == "scan":
                return self._handle_scan(caller, path, "deployment", dep_row, headers, raw_body)
            if kind == "change":
                return self._handle_change(caller, path, "deployment", dep_row, headers, raw_body)
            return self._deployment_response(dep_row, query_string)

        if kind in ("advisory_exploited", "advisory_get"):
            adv_row = self._get_advisory_row(path_id)
            if adv_row is None:
                raise not_found()
            if kind == "advisory_exploited":
                return self._handle_exploited(caller, path, adv_row, headers, raw_body)
            return 200, {"advisory": self._advisory_shape(adv_row)}

        if kind == "tokens":
            return self._handle_new_token(caller, path, headers, raw_body)
        if kind == "release":
            return self._handle_release(caller, path, headers, raw_body)
        if kind == "yanks":
            return self._handle_yank(caller, path, headers, raw_body)
        if kind == "freezes":
            return self._handle_freeze(caller, role, team_id, path, headers, raw_body)
        if kind == "advisory_create":
            return self._handle_advisory_create(caller, path, headers, raw_body)
        if kind == "plans":
            return self._handle_plan(caller, path, headers, raw_body)
        if kind == "exposures":
            return self._handle_exposures(role, team_id, query_string)
        if kind == "summary":
            return self._handle_summary(query_string)
        return 404, err_body("not_found", "not found")

    def _match_route(self, method, seg):
        n = len(seg)
        if method == "POST" and seg == ["tokens"]:
            return ("tokens", None)
        if method == "POST" and seg == ["releases"]:
            return ("release", None)
        if method == "POST" and seg == ["yanks"]:
            return ("yanks", None)
        if method == "POST" and seg == ["freezes"]:
            return ("freezes", None)
        if method == "POST" and seg == ["advisories"]:
            return ("advisory_create", None)
        if method == "POST" and n == 3 and seg[0] == "advisories" and seg[2] == "exploited":
            return ("advisory_exploited", seg[1])
        if method == "GET" and n == 2 and seg[0] == "advisories":
            return ("advisory_get", seg[1])
        if method == "POST" and n == 3 and seg[0] == "deployments" and seg[2] == "scans":
            return ("scan", seg[1])
        if method == "GET" and n == 2 and seg[0] == "deployments":
            return ("deployment_get", seg[1])
        if method == "POST" and n == 3 and seg[0] == "deployments" and seg[2] == "changes":
            return ("change", seg[1])
        if method == "GET" and seg == ["exposures"]:
            return ("exposures", None)
        if method == "GET" and seg == ["summary"]:
            return ("summary", None)
        if method == "POST" and seg == ["plans"]:
            return ("plans", None)
        return None

    def _authenticate(self, headers):
        auth = headers.get("authorization")
        if not isinstance(auth, str):
            raise unauthenticated()
        m = re.match(r"^Bearer ([^\x00-\x1f\x7f]+)\Z", auth)
        if not m:
            raise unauthenticated()
        raw_token = m.group(1)
        row = self.store.conn.execute(
            "SELECT caller FROM token_registry WHERE token = ? AND current = 1", (raw_token,)
        ).fetchone()
        if row is None:
            raise unauthenticated()
        return row[0]

    @staticmethod
    def _role_of(caller):
        if caller in ("ops", "feed", "scanner"):
            return caller, None
        if caller.startswith("team:"):
            return "team", caller[5:]
        return None, None

    def _get_deployment_row(self, dep_id):
        return self.store.conn.execute(
            "SELECT * FROM deployments WHERE deployment_id = ?", (dep_id,)
        ).fetchone()

    def _get_advisory_row(self, adv_id):
        return self.store.conn.execute(
            "SELECT * FROM advisories WHERE advisory_id = ?", (adv_id,)
        ).fetchone()

    @staticmethod
    def _advisory_shape(row):
        return {
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "ranges": json.loads(row["ranges"]),
            "severity": row["severity"],
            "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"],
        }

    def _deployment_packages(self, conn, dep_id):
        packages = conn.execute(
            "SELECT ecosystem, package, version FROM deployment_packages "
            "WHERE deployment_id = ? ORDER BY ecosystem ASC, package ASC",
            (dep_id,),
        ).fetchall()
        return [
            {"ecosystem": p[0], "package": p[1], "version": p[2]} for p in packages
        ]

    def _deployment_response(self, row, query_string=""):
        conn = self.store.conn
        q = validate_deployment_query(query_string)
        if "as_of" in q:
            as_of = q["as_of"]
            self._check_as_of_range(as_of)
            hist = conn.execute(
                "SELECT criticality, windows, packages, last_scan_day FROM deployment_history "
                "WHERE deployment_id = ? AND effective_day <= ? "
                "ORDER BY effective_day DESC LIMIT 1",
                (row["deployment_id"], as_of),
            ).fetchone()
            if hist is not None:
                packages = json.loads(hist["packages"])
                return 200, {
                    "deployment": {
                        "deployment_id": row["deployment_id"],
                        "team_id": row["team_id"],
                        "criticality": hist["criticality"],
                        "windows": json.loads(hist["windows"]),
                        "packages": packages,
                        "last_scan_day": hist["last_scan_day"],
                    }
                }
        return 200, {
            "deployment": {
                "deployment_id": row["deployment_id"],
                "team_id": row["team_id"],
                "criticality": row["criticality"],
                "windows": json.loads(row["windows"]),
                "packages": self._deployment_packages(conn, row["deployment_id"]),
                "last_scan_day": row["last_scan_day"],
            }
        }

    def _check_as_of_range(self, as_of):
        lo = self.store.min_as_of()
        hi = self.store.highest_day()
        if as_of < lo or as_of > hi:
            raise validation_error("as_of out of range")

    @staticmethod
    def _snapshot_deployment(conn, dep_id, day):
        row = conn.execute(
            "SELECT criticality, windows, last_scan_day FROM deployments WHERE deployment_id = ?",
            (dep_id,),
        ).fetchone()
        packages = [
            {"ecosystem": p[0], "package": p[1], "version": p[2]}
            for p in conn.execute(
                "SELECT ecosystem, package, version FROM deployment_packages "
                "WHERE deployment_id = ? ORDER BY ecosystem ASC, package ASC",
                (dep_id,),
            ).fetchall()
        ]
        conn.execute(
            "INSERT OR REPLACE INTO deployment_history"
            "(deployment_id, effective_day, criticality, windows, packages, last_scan_day) "
            "VALUES (?,?,?,?,?,?)",
            (
                dep_id,
                day,
                row["criticality"],
                row["windows"],
                canonical_json(packages),
                row["last_scan_day"],
            ),
        )

    @staticmethod
    def _record_exposure_version(conn, exposure_id, day, version):
        conn.execute(
            "INSERT OR REPLACE INTO exposure_versions(exposure_id, effective_day, version) "
            "VALUES (?,?,?)",
            (exposure_id, day, version),
        )

    # ------------------------------------------------------------------
    # Idempotency flow
    # ------------------------------------------------------------------
    def _read_idem_key(self, headers):
        key = headers.get("idempotency-key")
        return validate_idem_key(key)

    def _idempotent_flow(self, caller, path, headers, raw_body, validator, executor):
        key = self._read_idem_key(headers)
        body_obj = parse_json_body(raw_body)
        parsed = validator(body_obj)
        body_canon = canonical_json(body_obj)
        conn = self.store.conn
        row = conn.execute(
            "SELECT path, body, status, response FROM idempotency WHERE caller = ? AND key = ?",
            (caller, key),
        ).fetchone()
        if row is not None:
            if row["path"] == path and row["body"] == body_canon:
                stored = json.loads(row["response"]) if row["response"] is not None else None
                return row["status"], stored
            return 409, err_body("idempotency_key_reuse", "idempotency key reused")

        day = parsed["day"]
        if day < self.store.highest_day():
            status = 409
            resp_body = err_body("stale_time", "day is older than highest accepted day")
            with self.store.tx():
                self._record_idempotency(caller, key, path, body_canon, status, resp_body)
            return status, resp_body

        with self.store.tx():
            status, resp_body = executor(parsed)
            self._record_idempotency(caller, key, path, body_canon, status, resp_body)
            if status in (200, 201):
                if day > self.store.highest_day():
                    self.store.set_highest_day(day)
        return status, resp_body

    def _record_idempotency(self, caller, key, path, body_canon, status, resp_body):
        resp_text = (
            None
            if resp_body is None
            else json.dumps(resp_body, separators=(",", ":"), ensure_ascii=False)
        )
        self.store.conn.execute(
            "INSERT INTO idempotency(caller, key, path, body, status, response) VALUES (?,?,?,?,?,?)",
            (caller, key, path, body_canon, status, resp_text),
        )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------
    @staticmethod
    def _optional_ecosystem(body):
        if "ecosystem" in body:
            return validate_ecosystem(body["ecosystem"])
        return "plain"

    def _validate_release(self, body):
        check_object(body, ["package", "version", "day"], ["ecosystem", "requires"])
        eco = self._optional_ecosystem(body)
        pkg = validate_package(body["package"])
        ver = validate_version_text(body["version"], eco)
        vkey = validate_version(ver, eco)
        day = validate_day(body["day"])
        if "requires" in body:
            reqs_raw, reqs_parsed = validate_requires(body["requires"], eco, pkg)
        else:
            reqs_raw, reqs_parsed = [], []
        return {
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "vkey": vkey,
            "day": day,
            "requires_raw": reqs_raw,
            "requires_parsed": reqs_parsed,
        }

    def _validate_advisory(self, body):
        check_object(
            body,
            ["advisory_id", "package", "ranges", "severity", "likelihood", "day"],
            ["ecosystem"],
        )
        adv_id = validate_id(body["advisory_id"], "advisory_id")
        eco = self._optional_ecosystem(body)
        pkg = validate_package(body["package"])
        ranges_raw, ranges_parsed = validate_ranges(body["ranges"], eco)
        severity = validate_bool_int(body["severity"], 0, 100, "severity")
        likelihood = validate_bool_int(body["likelihood"], 0, 1000, "likelihood")
        day = validate_day(body["day"])
        return {
            "advisory_id": adv_id,
            "ecosystem": eco,
            "package": pkg,
            "ranges_raw": ranges_raw,
            "ranges_parsed": ranges_parsed,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }

    def _validate_exploited(self, body):
        check_object(body, ["day"])
        return {"day": validate_day(body["day"])}

    def _validate_scan(self, body):
        check_object(body, ["day", "packages"])
        day = validate_day(body["day"])
        pkgs_raw = body["packages"]
        if not isinstance(pkgs_raw, list):
            raise validation_error("packages must be a list")
        seen = set()
        packages = []
        for item in pkgs_raw:
            check_object(item, ["package", "version"], ["ecosystem"])
            eco = self._optional_ecosystem(item)
            pkg = validate_package(item["package"])
            ver = validate_version_text(item["version"], eco)
            vkey = validate_version(ver, eco)
            key = (eco, pkg)
            if key in seen:
                raise validation_error("duplicate package")
            seen.add(key)
            packages.append(
                {"ecosystem": eco, "package": pkg, "version": ver, "vkey": vkey}
            )
        packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
        return {"day": day, "packages": packages}

    def _validate_change(self, body):
        check_object(body, ["day"], ["criticality", "windows"])
        day = validate_day(body["day"])
        has_crit = "criticality" in body
        has_win = "windows" in body
        if not has_crit and not has_win:
            raise validation_error("change requires criticality or windows")
        crit = validate_bool_int(body["criticality"], 1, 5, "criticality") if has_crit else None
        wins = validate_windows(body["windows"]) if has_win else None
        return {"day": day, "criticality": crit, "windows": wins}

    def _validate_new_token(self, body):
        check_object(body, ["token", "day"], ["role", "team_id"])
        raw_token = validate_token_text(body["token"])
        day = validate_day(body["day"])
        has_role = "role" in body
        has_team = "team_id" in body
        if has_role == has_team:
            raise validation_error("name exactly one of role or team_id")
        if has_role:
            role = body["role"]
            if role not in ("feed", "scanner"):
                raise validation_error("invalid role")
            return {"token": raw_token, "day": day, "role": role, "team_id": None}
        team_id = validate_id(body["team_id"], "team_id")
        return {"token": raw_token, "day": day, "role": None, "team_id": team_id}

    def _validate_plan(self, body):
        check_object(body, ["day", "slots"])
        day = validate_day(body["day"])
        slots = validate_bool_int(body["slots"], 0, 1000, "slots")
        return {"day": day, "slots": slots}

    def _validate_yank(self, body):
        check_object(body, ["package", "version", "day"], ["ecosystem"])
        eco = self._optional_ecosystem(body)
        pkg = validate_package(body["package"])
        ver = validate_version_text(body["version"], eco)
        vkey = validate_version(ver, eco)
        day = validate_day(body["day"])
        return {"ecosystem": eco, "package": pkg, "version": ver, "vkey": vkey, "day": day}

    def _validate_freeze(self, body):
        check_object(body, ["deployment_id", "from", "until", "day"])
        dep_id = validate_id(body["deployment_id"], "deployment_id")
        day = validate_day(body["day"])
        start = validate_day(body["from"])
        end = validate_day(body["until"])
        if start < day or end < start:
            raise validation_error("invalid freeze bounds")
        return {"deployment_id": dep_id, "day": day, "from": start, "until": end}

    # ------------------------------------------------------------------
    # Mutation handlers
    # ------------------------------------------------------------------
    def _handle_release(self, caller, path, headers, raw_body):
        def execute(p):
            conn = self.store.conn
            exists = conn.execute(
                "SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND version_key = ?",
                (p["ecosystem"], p["package"], key_json(p["vkey"])),
            ).fetchone()
            if exists is not None:
                return 409, err_body("already_released", "release already exists")
            conn.execute(
                "INSERT INTO releases(ecosystem, package, version, version_key, day, yanked_day, requires) "
                "VALUES (?,?,?,?,?,NULL,?)",
                (
                    p["ecosystem"],
                    p["package"],
                    p["version"],
                    key_json(p["vkey"]),
                    p["day"],
                    canonical_json(p["requires_raw"]),
                ),
            )
            return 201, {
                "release": {
                    "ecosystem": p["ecosystem"],
                    "package": p["package"],
                    "version": p["version"],
                    "day": p["day"],
                    "requires": p["requires_raw"],
                }
            }

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_release, execute
        )

    def _handle_yank(self, caller, path, headers, raw_body):
        def execute(p):
            conn = self.store.conn
            row = conn.execute(
                "SELECT version, yanked_day FROM releases "
                "WHERE ecosystem = ? AND package = ? AND version_key = ?",
                (p["ecosystem"], p["package"], key_json(p["vkey"])),
            ).fetchone()
            if row is None:
                return 409, err_body("unknown_release", "release not found")
            if row["yanked_day"] is not None:
                return 409, err_body("already_yanked", "release already yanked")
            conn.execute(
                "UPDATE releases SET yanked_day = ? "
                "WHERE ecosystem = ? AND package = ? AND version_key = ?",
                (p["day"], p["ecosystem"], p["package"], key_json(p["vkey"])),
            )
            return 200, {
                "yank": {
                    "ecosystem": p["ecosystem"],
                    "package": p["package"],
                    "version": row["version"],
                    "day": p["day"],
                }
            }

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_yank, execute
        )

    def _handle_freeze(self, caller, role, team_id, path, headers, raw_body):
        def execute(p):
            conn = self.store.conn
            dep = conn.execute(
                "SELECT team_id FROM deployments WHERE deployment_id = ?",
                (p["deployment_id"],),
            ).fetchone()
            if dep is None:
                return 404, err_body("not_found", "deployment not found")
            if role == "team" and dep["team_id"] != team_id:
                return 404, err_body("not_found", "deployment not found")
            conn.execute(
                "INSERT INTO freezes(deployment_id, from_day, until_day, day) VALUES (?,?,?,?)",
                (p["deployment_id"], p["from"], p["until"], p["day"]),
            )
            return 201, {
                "freeze": {
                    "deployment_id": p["deployment_id"],
                    "from": p["from"],
                    "until": p["until"],
                    "day": p["day"],
                }
            }

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_freeze, execute
        )

    def _handle_advisory_create(self, caller, path, headers, raw_body):
        def execute(p):
            conn = self.store.conn
            exists = conn.execute(
                "SELECT 1 FROM advisories WHERE advisory_id = ?", (p["advisory_id"],)
            ).fetchone()
            if exists is not None:
                return 409, err_body("already_exists", "advisory already exists")
            conn.execute(
                "INSERT INTO advisories(advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day) "
                "VALUES (?,?,?,?,?,?,?,NULL)",
                (
                    p["advisory_id"],
                    p["ecosystem"],
                    p["package"],
                    canonical_json(p["ranges_raw"]),
                    p["severity"],
                    p["likelihood"],
                    p["day"],
                ),
            )
            fix_by = p["day"] + sla_days(p["severity"])
            rows = conn.execute(
                "SELECT deployment_id, version FROM deployment_packages "
                "WHERE ecosystem = ? AND package = ?",
                (p["ecosystem"], p["package"]),
            ).fetchall()
            for dep_id, ver in rows:
                if version_in_ranges(version_key(p["ecosystem"], ver), p["ranges_parsed"]):
                    cur = conn.execute(
                        "INSERT INTO exposures(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by, closed_day) "
                        "VALUES (?,?,?,?,?,?,?,NULL)",
                        (
                            dep_id,
                            p["advisory_id"],
                            p["ecosystem"],
                            p["package"],
                            ver,
                            p["day"],
                            fix_by,
                        ),
                    )
                    self._record_exposure_version(conn, cur.lastrowid, p["day"], ver)
            return 201, {
                "advisory": {
                    "advisory_id": p["advisory_id"],
                    "ecosystem": p["ecosystem"],
                    "package": p["package"],
                    "ranges": p["ranges_raw"],
                    "severity": p["severity"],
                    "likelihood": p["likelihood"],
                    "published_day": p["day"],
                    "exploited_day": None,
                }
            }

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_advisory, execute
        )

    def _handle_exploited(self, caller, path, adv_row, headers, raw_body):
        adv_id = adv_row["advisory_id"]

        def execute(p):
            conn = self.store.conn
            row = conn.execute(
                "SELECT exploited_day FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            if row["exploited_day"] is not None:
                return 409, err_body("already_exploited", "advisory already exploited")
            conn.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (p["day"], adv_id),
            )
            new_row = conn.execute(
                "SELECT * FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            return 200, {"advisory": self._advisory_shape(new_row)}

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_exploited, execute
        )

    def _handle_scan(self, caller, path, dep_kind, dep_row, headers, raw_body):
        dep_id = dep_row["deployment_id"]

        def execute(p):
            conn = self.store.conn
            row = conn.execute(
                "SELECT * FROM deployments WHERE deployment_id = ?", (dep_id,)
            ).fetchone()
            if row is None:
                return 404, err_body("not_found", "deployment not found")
            for item in p["packages"]:
                rel = conn.execute(
                    "SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND version_key = ?",
                    (item["ecosystem"], item["package"], key_json(item["vkey"])),
                ).fetchone()
                if rel is None:
                    return 409, err_body("unknown_release", "package version not released")
            conn.execute("DELETE FROM deployment_packages WHERE deployment_id = ?", (dep_id,))
            for item in p["packages"]:
                conn.execute(
                    "INSERT INTO deployment_packages(deployment_id, ecosystem, package, version) VALUES (?,?,?,?)",
                    (dep_id, item["ecosystem"], item["package"], item["version"]),
                )
            conn.execute(
                "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                (p["day"], dep_id),
            )
            stored_packages = [
                {
                    "ecosystem": item["ecosystem"],
                    "package": item["package"],
                    "version": item["version"],
                }
                for item in p["packages"]
            ]
            conn.execute(
                "INSERT INTO scans(deployment_id, day, packages) VALUES (?,?,?)",
                (dep_id, p["day"], canonical_json(stored_packages)),
            )
            self._reconcile_deployment_exposures(conn, dep_id, stored_packages, p["day"])
            self._snapshot_deployment(conn, dep_id, p["day"])
            row = conn.execute(
                "SELECT * FROM deployments WHERE deployment_id = ?", (dep_id,)
            ).fetchone()
            return self._deployment_response(row)

        return self._idempotent_flow(caller, path, headers, raw_body, self._validate_scan, execute)

    def _reconcile_deployment_exposures(self, conn, dep_id, packages, day):
        package_map = {(item["ecosystem"], item["package"]): item["version"] for item in packages}
        adv_rows = conn.execute("SELECT * FROM advisories").fetchall()
        open_rows = conn.execute(
            "SELECT id, advisory_id FROM exposures WHERE deployment_id = ? AND closed_day IS NULL",
            (dep_id,),
        ).fetchall()
        open_by_adv = {r["advisory_id"]: r["id"] for r in open_rows}
        exposed_advs = set()
        for adv in adv_rows:
            eco = adv["ecosystem"]
            pkg = adv["package"]
            key = (eco, pkg)
            if key not in package_map:
                continue
            ranges = ranges_from_json(adv["ranges"], eco)
            ver = package_map[key]
            if not version_in_ranges(version_key(eco, ver), ranges):
                continue
            exposed_advs.add(adv["advisory_id"])
            open_id = open_by_adv.get(adv["advisory_id"])
            if open_id is not None:
                conn.execute("UPDATE exposures SET version = ? WHERE id = ?", (ver, open_id))
                self._record_exposure_version(conn, open_id, day, ver)
            else:
                fix_by = day + sla_days(adv["severity"])
                cur = conn.execute(
                    "INSERT INTO exposures(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by, closed_day) "
                    "VALUES (?,?,?,?,?,?,?,NULL)",
                    (dep_id, adv["advisory_id"], eco, pkg, ver, day, fix_by),
                )
                self._record_exposure_version(conn, cur.lastrowid, day, ver)
        for adv_id, open_id in open_by_adv.items():
            if adv_id not in exposed_advs:
                conn.execute("UPDATE exposures SET closed_day = ? WHERE id = ?", (day, open_id))

    def _handle_change(self, caller, path, dep_kind, dep_row, headers, raw_body):
        dep_id = dep_row["deployment_id"]

        def execute(p):
            conn = self.store.conn
            row = conn.execute(
                "SELECT * FROM deployments WHERE deployment_id = ?", (dep_id,)
            ).fetchone()
            if row is None:
                return 404, err_body("not_found", "deployment not found")
            crit = p["criticality"]
            wins = p["windows"]
            if crit is not None and wins is not None:
                conn.execute(
                    "UPDATE deployments SET criticality = ?, windows = ? WHERE deployment_id = ?",
                    (crit, canonical_json(wins), dep_id),
                )
            elif crit is not None:
                conn.execute(
                    "UPDATE deployments SET criticality = ? WHERE deployment_id = ?",
                    (crit, dep_id),
                )
            else:
                conn.execute(
                    "UPDATE deployments SET windows = ? WHERE deployment_id = ?",
                    (canonical_json(wins), dep_id),
                )
            conn.execute(
                "INSERT INTO changes(deployment_id, day, criticality, windows) VALUES (?,?,?,?)",
                (
                    dep_id,
                    p["day"],
                    crit,
                    None if wins is None else canonical_json(wins),
                ),
            )
            self._snapshot_deployment(conn, dep_id, p["day"])
            row = conn.execute(
                "SELECT * FROM deployments WHERE deployment_id = ?", (dep_id,)
            ).fetchone()
            return self._deployment_response(row)

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_change, execute
        )

    def _handle_new_token(self, caller, path, headers, raw_body):
        def execute(p):
            conn = self.store.conn
            if p["team_id"] is not None:
                found = conn.execute(
                    "SELECT 1 FROM teams WHERE team_id = ?", (p["team_id"],)
                ).fetchone()
                if found is None:
                    return 404, err_body("not_found", "team not found")
                target = "team:" + p["team_id"]
            else:
                target = p["role"]
            taken = conn.execute(
                "SELECT 1 FROM token_registry WHERE token = ?", (p["token"],)
            ).fetchone()
            if taken is not None:
                return 409, err_body("token_taken", "token has already been used")
            conn.execute(
                "UPDATE token_registry SET current = 0 WHERE caller = ? AND current = 1",
                (target,),
            )
            conn.execute(
                "INSERT INTO token_registry(token, caller, current, day) VALUES (?,?,1,?)",
                (p["token"], target, p["day"]),
            )
            if p["team_id"] is not None:
                resp = {"token": {"team_id": p["team_id"], "day": p["day"]}}
            else:
                resp = {"token": {"role": p["role"], "day": p["day"]}}
            return 200, resp

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_new_token, execute
        )

    def _handle_plan(self, caller, path, headers, raw_body):
        def execute(p):
            conn = self.store.conn
            day = p["day"]
            slots = p["slots"]
            existing = conn.execute("SELECT 1 FROM plans WHERE day = ?", (day,)).fetchone()
            if existing is not None:
                return 409, err_body("already_planned", "plan already exists for day")
            ctx = self._build_plan_context(conn, day, slots)
            upgrades = candidate_policy(ctx)
            conn.execute(
                "INSERT INTO plans(day, slots, upgrades) VALUES (?,?,?)",
                (day, slots, canonical_json(upgrades)),
            )
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

        return self._idempotent_flow(caller, path, headers, raw_body, self._validate_plan, execute)

    # ------------------------------------------------------------------
    # Planning context
    # ------------------------------------------------------------------
    def _build_plan_context(self, conn, day, slots):
        static = self._plan_static
        if static is None:
            exposure_rows = conn.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, fix_by "
                "FROM exposures WHERE closed_day IS NULL ORDER BY deployment_id, advisory_id"
            ).fetchall()
            if slots <= 0 or not exposure_rows:
                return PlanningContext(day, slots, {}, {}, {}, [])
        else:
            exposure_rows = static[5]
            if slots <= 0 or not exposure_rows:
                return PlanningContext(day, slots, {}, {}, {}, [])

        open_exposures = exposure_rows
        needed_deps = sorted({e["deployment_id"] for e in open_exposures})

        if static is None:
            all_deployments = {}
            dep_rows = conn.execute(
                "SELECT deployment_id, criticality, windows FROM deployments"
            ).fetchall()
            for r in dep_rows:
                all_deployments[r["deployment_id"]] = {
                    "criticality": r["criticality"],
                    "windows": json.loads(r["windows"]),
                    "packages": {},
                    "freezes": [],
                }
            freeze_rows = conn.execute(
                "SELECT deployment_id, from_day, until_day FROM freezes ORDER BY id"
            ).fetchall()
            for r in freeze_rows:
                dep = all_deployments.get(r["deployment_id"])
                if dep is not None:
                    dep["freezes"].append((r["from_day"], r["until_day"]))
            pkg_rows = conn.execute(
                "SELECT deployment_id, ecosystem, package, version FROM deployment_packages"
            ).fetchall()
            for r in pkg_rows:
                d = all_deployments.get(r["deployment_id"])
                if d is not None:
                    d["packages"][(r["ecosystem"], r["package"])] = r["version"]

            all_releases = {}
            all_yanked = set()
            all_requires = {}
            rel_rows = conn.execute(
                "SELECT ecosystem, package, version, version_key, yanked_day, requires FROM releases"
            ).fetchall()
            for r in rel_rows:
                key = (r["ecosystem"], r["package"])
                vkey = try_version_key(r["ecosystem"], r["version"])
                if vkey is None:
                    continue
                all_releases.setdefault(key, []).append((vkey, r["version"]))
                if r["yanked_day"] is not None:
                    all_yanked.add((r["ecosystem"], r["package"], vkey))
                raw_reqs = json.loads(r["requires"])
                parsed_reqs = []
                for item in raw_reqs:
                    rng = item["range"]
                    intro = (
                        None
                        if rng["introduced"] is None
                        else version_key(r["ecosystem"], rng["introduced"])
                    )
                    fixed = (
                        None
                        if rng["fixed"] is None
                        else version_key(r["ecosystem"], rng["fixed"])
                    )
                    parsed_reqs.append((item["package"], [(intro, fixed)]))
                all_requires[(r["ecosystem"], r["package"], vkey)] = tuple(parsed_reqs)
            for key in all_releases:
                all_releases[key].sort(key=lambda item: item[0])

            all_advisories = {}
            adv_rows = conn.execute("SELECT * FROM advisories").fetchall()
            for r in adv_rows:
                all_advisories[r["advisory_id"]] = {
                    "advisory_id": r["advisory_id"],
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "ranges": ranges_from_json(r["ranges"], r["ecosystem"]),
                    "severity": r["severity"],
                    "likelihood": r["likelihood"],
                    "published_day": r["published_day"],
                    "exploited_day": r["exploited_day"],
                }
            static = (
                all_deployments,
                all_releases,
                all_yanked,
                all_requires,
                all_advisories,
                exposure_rows,
            )
            self._plan_static = static
        (
            all_deployments,
            all_releases,
            all_yanked,
            all_requires,
            all_advisories,
            _exposure_rows,
        ) = static

        deployments = {}
        for dep_id in needed_deps:
            base = all_deployments.get(dep_id)
            if base is None:
                continue
            frozen = False
            for from_day, until_day in base["freezes"]:
                if from_day <= day <= until_day:
                    frozen = True
                    break
            deployments[dep_id] = {
                "criticality": base["criticality"],
                "windows": base["windows"],
                "packages": base["packages"],
                "freezes": base["freezes"],
                "frozen": frozen,
            }
        needed_set = set()
        for d in deployments.values():
            needed_set.update(d["packages"].keys())
        releases = {
            key: vals for key, vals in all_releases.items() if key in needed_set
        }
        yanked = all_yanked
        requires = all_requires
        advisories = {
            aid: adv
            for aid, adv in all_advisories.items()
            if (adv["ecosystem"], adv["package"]) in needed_set
        }
        return PlanningContext(
            day,
            slots,
            deployments,
            releases,
            advisories,
            open_exposures,
            yanked=yanked,
            requires=requires,
        )

    # ------------------------------------------------------------------
    # Read handlers
    # ------------------------------------------------------------------
    def _load_require_targets(self, conn):
        out = {}
        for r in conn.execute(
            "SELECT ecosystem, package, version_key, requires FROM releases"
        ).fetchall():
            try:
                raw = json.loads(r["requires"])
                names = tuple(item["package"] for item in raw)
            except (ValueError, TypeError, KeyError):
                names = ()
            out[(r["ecosystem"], r["package"], r["version_key"])] = names
        return out

    def _via_results(self, conn, packages, req_map, cache):
        sig = []
        vertices = {}
        for p in packages:
            eco = p["ecosystem"]
            pkg = p["package"]
            vk = try_version_key(eco, p["version"])
            vk_text = key_json(vk) if vk is not None else ""
            sig.append((eco, pkg, vk_text))
            vertices[(eco, pkg)] = vk_text
        sig = tuple(sorted(sig))
        cached = cache.get(sig)
        if cached is not None:
            return cached
        adj = {v: [] for v in vertices}
        rev = {v: [] for v in vertices}
        indeg = {v: 0 for v in vertices}
        for (eco, pkg), vk_text in vertices.items():
            targets = req_map.get((eco, pkg, vk_text), ())
            for target in targets:
                tv = (eco, target)
                if tv == (eco, pkg) or tv not in vertices:
                    continue
                if target not in adj[(eco, pkg)]:
                    adj[(eco, pkg)].append(target)
                    rev[tv].append((eco, pkg))
                    indeg[tv] += 1
        tops = [v for v, d in indeg.items() if d == 0]
        via_map = {}
        for v in vertices:
            seen = {v}
            stack = [v]
            found = []
            while stack:
                cur = stack.pop()
                for prev in rev[cur]:
                    if prev not in seen:
                        seen.add(prev)
                        stack.append(prev)
            for top in tops:
                if top in seen:
                    found.append(top[1])
            found.sort()
            via_map[v] = found
        cache[sig] = via_map
        return via_map

    def _history_packages(self, conn, dep_id, as_of):
        hist = conn.execute(
            "SELECT packages FROM deployment_history WHERE deployment_id = ? "
            "AND effective_day <= ? ORDER BY effective_day DESC LIMIT 1",
            (dep_id, as_of),
        ).fetchone()
        if hist is not None:
            return json.loads(hist["packages"])
        return self._deployment_packages(conn, dep_id)

    def _handle_exposures(self, role, team_id, query_string):
        q = validate_exposures_query(query_string)
        conn = self.store.conn
        if "as_of" in q:
            self._check_as_of_range(q["as_of"])
        dep_filter = q.get("deployment_id")
        if dep_filter is not None:
            row = conn.execute(
                "SELECT team_id FROM deployments WHERE deployment_id = ?", (dep_filter,)
            ).fetchone()
            if row is None:
                return 404, err_body("not_found", "deployment not found")
            if role == "team" and row["team_id"] != team_id:
                return 404, err_body("not_found", "deployment not found")
        highest = self.store.highest_day()
        as_of = q.get("as_of")
        eval_day = highest if as_of is None else as_of
        if as_of is None:
            where = ["e.closed_day IS NULL"]
            params = []
        else:
            where = [
                "e.opened_day <= ?",
                "(e.closed_day IS NULL OR e.closed_day > ?)",
            ]
            params = [as_of, as_of]
        if dep_filter is not None:
            where.append("e.deployment_id = ?")
            params.append(dep_filter)
        if "ecosystem" in q:
            where.append("e.ecosystem = ?")
            params.append(q["ecosystem"])
        if role == "team":
            where.append(
                "e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id = ?)"
            )
            params.append(team_id)
        if "after" in q:
            adep, aadv = q["after"]
            where.append("(e.deployment_id > ? OR (e.deployment_id = ? AND e.advisory_id > ?))")
            params.extend([adep, adep, aadv])
        limit = q["limit"]
        if as_of is None:
            version_expr = "e.version"
            select_params = []
        else:
            version_expr = (
                "COALESCE((SELECT ev.version FROM exposure_versions ev "
                "WHERE ev.exposure_id = e.id AND ev.effective_day <= ? "
                "ORDER BY ev.effective_day DESC LIMIT 1), e.version)"
            )
            select_params = [as_of]
        sql = (
            "SELECT e.id, e.deployment_id, e.advisory_id, e.ecosystem, e.package, "
            + version_expr
            + " AS version, e.opened_day, e.fix_by, a.exploited_day "
            "FROM exposures e JOIN advisories a ON a.advisory_id = e.advisory_id "
            "WHERE " + " AND ".join(where) + " "
            "ORDER BY e.deployment_id ASC, e.advisory_id ASC LIMIT ?"
        )
        sql_params = select_params + params + [limit + 1]
        rows = conn.execute(sql, sql_params).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        exposures = []
        if rows:
            req_map = self._load_require_targets(conn)
            via_cache = {}
            pkg_cache = {}
            for r in rows:
                dep_id = r["deployment_id"]
                if dep_id not in pkg_cache:
                    if as_of is None:
                        pkg_cache[dep_id] = self._deployment_packages(conn, dep_id)
                    else:
                        pkg_cache[dep_id] = self._history_packages(conn, dep_id, as_of)
                via_map = self._via_results(conn, pkg_cache[dep_id], req_map, via_cache)
                exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": r["advisory_id"],
                        "ecosystem": r["ecosystem"],
                        "package": r["package"],
                        "version": r["version"],
                        "opened_day": r["opened_day"],
                        "fix_by": r["fix_by"],
                        "exploited": (
                            r["exploited_day"] is not None
                            and r["exploited_day"] <= eval_day
                        ),
                        "overdue": eval_day > r["fix_by"],
                        "via": via_map.get((r["ecosystem"], r["package"]), []),
                    }
                )
        return 200, {"exposures": exposures, "has_more": has_more}

    def _handle_summary(self, query_string):
        q = validate_summary_query(query_string)
        conn = self.store.conn
        if "as_of" in q:
            self._check_as_of_range(q["as_of"])
            day = q["as_of"]
            rows = conn.execute(
                "SELECT e.fix_by, a.severity, a.exploited_day, "
                "COALESCE((SELECT dh.criticality FROM deployment_history dh "
                "WHERE dh.deployment_id = e.deployment_id AND dh.effective_day <= ? "
                "ORDER BY dh.effective_day DESC LIMIT 1), d.criticality) AS criticality "
                "FROM exposures e "
                "JOIN advisories a ON a.advisory_id = e.advisory_id "
                "JOIN deployments d ON d.deployment_id = e.deployment_id "
                "WHERE e.opened_day <= ? AND (e.closed_day IS NULL OR e.closed_day > ?)",
                (day, day, day),
            ).fetchall()
        else:
            day = self.store.highest_day()
            rows = conn.execute(
                "SELECT e.fix_by, a.severity, a.exploited_day, d.criticality "
                "FROM exposures e "
                "JOIN advisories a ON a.advisory_id = e.advisory_id "
                "JOIN deployments d ON d.deployment_id = e.deployment_id "
                "WHERE e.closed_day IS NULL"
            ).fetchall()
        open_count = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for r in rows:
            open_count += 1
            if day > r["fix_by"]:
                overdue += 1
            if r["exploited_day"] is not None and r["exploited_day"] <= day:
                exploited_open += 1
            risk += exposure_weight(
                r["criticality"], r["severity"], r["exploited_day"], r["fix_by"], day
            )
        return 200, {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    # ------------------------------------------------------------------
    # Test endpoints
    # ------------------------------------------------------------------
    def _handle_reset(self, raw_body):
        body = parse_json_body(raw_body)
        data = validate_reset_body(body)
        store = self.store
        with store.tx():
            conn = store.conn
            store.clear_all()
            store.set_highest_day(0)
            store.set_min_as_of(0)
            for team in data["teams"]:
                conn.execute("INSERT INTO teams(team_id) VALUES (?)", (team["team_id"],))
            conn.execute(
                "INSERT INTO token_registry(token, caller, current, day) VALUES (?,?,1,0)",
                (data["ops_token"], "ops"),
            )
            conn.execute(
                "INSERT INTO token_registry(token, caller, current, day) VALUES (?,?,1,0)",
                (data["feed_token"], "feed"),
            )
            conn.execute(
                "INSERT INTO token_registry(token, caller, current, day) VALUES (?,?,1,0)",
                (data["scanner_token"], "scanner"),
            )
            for team in data["teams"]:
                conn.execute(
                    "INSERT INTO token_registry(token, caller, current, day) VALUES (?,?,1,0)",
                    (team["token"], "team:" + team["team_id"]),
                )
            for dep in data["deployments"]:
                conn.execute(
                    "INSERT INTO deployments(deployment_id, team_id, criticality, windows, last_scan_day) "
                    "VALUES (?,?,?,?,NULL)",
                    (
                        dep["deployment_id"],
                        dep["team_id"],
                        dep["criticality"],
                        canonical_json(dep["windows"]),
                    ),
                )
                self._snapshot_deployment(conn, dep["deployment_id"], 0)
        return 204, None

    def _handle_export(self):
        conn = self.store.conn
        data = {
            "highest_day": self.store.highest_day(),
            "min_as_of": self.store.min_as_of(),
            "teams": [
                {"team_id": r[0]}
                for r in conn.execute("SELECT team_id FROM teams ORDER BY rowid").fetchall()
            ],
            "tokens": [
                {
                    "token": r["token"],
                    "caller": r["caller"],
                    "current": bool(r["current"]),
                    "day": r["day"],
                }
                for r in conn.execute(
                    "SELECT token, caller, current, day FROM token_registry ORDER BY rowid"
                ).fetchall()
            ],
            "deployments": [],
            "releases": [
                {
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "version": r["version"],
                    "day": r["day"],
                    "yanked_day": r["yanked_day"],
                    "requires": json.loads(r["requires"]),
                }
                for r in conn.execute(
                    "SELECT ecosystem, package, version, day, yanked_day, requires FROM releases ORDER BY rowid"
                ).fetchall()
            ],
            "advisories": [
                self._advisory_shape(r)
                for r in conn.execute("SELECT * FROM advisories ORDER BY rowid").fetchall()
            ],
            "scans": [
                {
                    "deployment_id": r["deployment_id"],
                    "day": r["day"],
                    "packages": json.loads(r["packages"]),
                }
                for r in conn.execute(
                    "SELECT deployment_id, day, packages FROM scans ORDER BY id"
                ).fetchall()
            ],
            "changes": [
                {
                    "deployment_id": r["deployment_id"],
                    "day": r["day"],
                    "criticality": r["criticality"],
                    "windows": None if r["windows"] is None else json.loads(r["windows"]),
                }
                for r in conn.execute(
                    "SELECT deployment_id, day, criticality, windows FROM changes ORDER BY id"
                ).fetchall()
            ],
            "exposures": [
                {
                    "id": r["id"],
                    "deployment_id": r["deployment_id"],
                    "advisory_id": r["advisory_id"],
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "version": r["version"],
                    "opened_day": r["opened_day"],
                    "fix_by": r["fix_by"],
                    "closed_day": r["closed_day"],
                }
                for r in conn.execute(
                    "SELECT id, deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by, closed_day "
                    "FROM exposures ORDER BY id"
                ).fetchall()
            ],
            "plans": [
                {"day": r["day"], "slots": r["slots"], "upgrades": json.loads(r["upgrades"])}
                for r in conn.execute(
                    "SELECT day, slots, upgrades FROM plans ORDER BY day"
                ).fetchall()
            ],
            "freezes": [
                {
                    "deployment_id": r["deployment_id"],
                    "from": r["from_day"],
                    "until": r["until_day"],
                    "day": r["day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id"
                ).fetchall()
            ],
            "deployment_history": [
                {
                    "deployment_id": r["deployment_id"],
                    "effective_day": r["effective_day"],
                    "criticality": r["criticality"],
                    "windows": json.loads(r["windows"]),
                    "packages": json.loads(r["packages"]),
                    "last_scan_day": r["last_scan_day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, effective_day, criticality, windows, packages, last_scan_day "
                    "FROM deployment_history ORDER BY deployment_id, effective_day"
                ).fetchall()
            ],
            "exposure_versions": [
                {
                    "exposure_id": r["exposure_id"],
                    "effective_day": r["effective_day"],
                    "version": r["version"],
                }
                for r in conn.execute(
                    "SELECT exposure_id, effective_day, version FROM exposure_versions "
                    "ORDER BY exposure_id, effective_day"
                ).fetchall()
            ],
            "idempotency": [
                {
                    "caller": r["caller"],
                    "key": r["key"],
                    "path": r["path"],
                    "body": json.loads(r["body"]),
                    "status": r["status"],
                    "response": None if r["response"] is None else json.loads(r["response"]),
                }
                for r in conn.execute(
                    "SELECT caller, key, path, body, status, response FROM idempotency "
                    "ORDER BY rowid"
                ).fetchall()
            ],
        }
        for r in conn.execute("SELECT * FROM deployments ORDER BY rowid").fetchall():
            data["deployments"].append(
                {
                    "deployment_id": r["deployment_id"],
                    "team_id": r["team_id"],
                    "criticality": r["criticality"],
                    "windows": json.loads(r["windows"]),
                    "packages": self._deployment_packages(conn, r["deployment_id"]),
                    "last_scan_day": r["last_scan_day"],
                }
            )
        checksum = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
        return 200, {
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "checksum": checksum,
            "data": data,
        }

    def _handle_import(self, raw_body):
        body = parse_json_body(raw_body)
        if not isinstance(body, dict):
            raise validation_error("invalid export document")
        if set(body.keys()) != {"format", "version", "checksum", "data"}:
            raise validation_error("invalid export document")
        if not is_int(body["version"]):
            raise validation_error("foreign export document")
        if body["format"] == STAGE1_EXPORT_FORMAT and body["version"] == STAGE1_EXPORT_VERSION:
            stage = 1
        elif (
            body["format"] == STAGE2_EXPORT_FORMAT
            and body["version"] == STAGE2_EXPORT_VERSION
        ):
            stage = 2
        elif body["format"] == EXPORT_FORMAT and body["version"] == EXPORT_VERSION:
            stage = 3
        else:
            raise validation_error("foreign export document")
        if not isinstance(body["checksum"], str):
            raise validation_error("invalid checksum")
        data = body["data"]
        if not isinstance(data, dict):
            raise validation_error("invalid export data")
        expected = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
        if body["checksum"] != expected:
            raise validation_error("checksum mismatch")
        normalized = self._validate_import_data(data, stage)
        store = self.store
        with store.tx():
            conn = store.conn
            store.clear_all()
            store.set_highest_day(normalized["highest_day"])
            store.set_min_as_of(normalized["min_as_of"])
            for team in normalized["teams"]:
                conn.execute("INSERT INTO teams(team_id) VALUES (?)", (team["team_id"],))
            for row in normalized["tokens"]:
                conn.execute(
                    "INSERT INTO token_registry(token, caller, current, day) VALUES (?,?,?,?)",
                    (row["token"], row["caller"], 1 if row["current"] else 0, row["day"]),
                )
            for dep in normalized["deployments"]:
                conn.execute(
                    "INSERT INTO deployments(deployment_id, team_id, criticality, windows, last_scan_day) "
                    "VALUES (?,?,?,?,?)",
                    (
                        dep["deployment_id"],
                        dep["team_id"],
                        dep["criticality"],
                        canonical_json(dep["windows"]),
                        dep["last_scan_day"],
                    ),
                )
                for item in dep["packages"]:
                    conn.execute(
                        "INSERT INTO deployment_packages(deployment_id, ecosystem, package, version) "
                        "VALUES (?,?,?,?)",
                        (
                            dep["deployment_id"],
                            item["ecosystem"],
                            item["package"],
                            item["version"],
                        ),
                    )
            for rel in normalized["releases"]:
                eco = rel["ecosystem"]
                vkey = version_key(eco, rel["version"])
                conn.execute(
                    "INSERT INTO releases(ecosystem, package, version, version_key, day, yanked_day, requires) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (
                        eco,
                        rel["package"],
                        rel["version"],
                        key_json(vkey),
                        rel["day"],
                        rel["yanked_day"],
                        canonical_json(rel["requires"]),
                    ),
                )
            for adv in normalized["advisories"]:
                conn.execute(
                    "INSERT INTO advisories(advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (
                        adv["advisory_id"],
                        adv["ecosystem"],
                        adv["package"],
                        canonical_json(adv["ranges"]),
                        adv["severity"],
                        adv["likelihood"],
                        adv["published_day"],
                        adv["exploited_day"],
                    ),
                )
            for scan in normalized["scans"]:
                conn.execute(
                    "INSERT INTO scans(deployment_id, day, packages) VALUES (?,?,?)",
                    (scan["deployment_id"], scan["day"], canonical_json(scan["packages"])),
                )
            for change in normalized["changes"]:
                conn.execute(
                    "INSERT INTO changes(deployment_id, day, criticality, windows) VALUES (?,?,?,?)",
                    (
                        change["deployment_id"],
                        change["day"],
                        change["criticality"],
                        None if change["windows"] is None else canonical_json(change["windows"]),
                    ),
                )
            for exp in normalized["exposures"]:
                if stage == 3:
                    conn.execute(
                        "INSERT INTO exposures(id, deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by, closed_day) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (
                            exp["id"],
                            exp["deployment_id"],
                            exp["advisory_id"],
                            exp["ecosystem"],
                            exp["package"],
                            exp["version"],
                            exp["opened_day"],
                            exp["fix_by"],
                            exp["closed_day"],
                        ),
                    )
                else:
                    cur = conn.execute(
                        "INSERT INTO exposures(deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by, closed_day) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (
                            exp["deployment_id"],
                            exp["advisory_id"],
                            exp["ecosystem"],
                            exp["package"],
                            exp["version"],
                            exp["opened_day"],
                            exp["fix_by"],
                            exp["closed_day"],
                        ),
                    )
                    if exp["closed_day"] is None:
                        conn.execute(
                            "INSERT INTO exposure_versions(exposure_id, effective_day, version) VALUES (?,?,?)",
                            (cur.lastrowid, normalized["highest_day"], exp["version"]),
                        )
            for h in normalized["deployment_history"]:
                conn.execute(
                    "INSERT INTO deployment_history(deployment_id, effective_day, criticality, windows, packages, last_scan_day) "
                    "VALUES (?,?,?,?,?,?)",
                    (
                        h["deployment_id"],
                        h["effective_day"],
                        h["criticality"],
                        canonical_json(h["windows"]),
                        canonical_json(h["packages"]),
                        h["last_scan_day"],
                    ),
                )
            for ev in normalized["exposure_versions"]:
                conn.execute(
                    "INSERT INTO exposure_versions(exposure_id, effective_day, version) VALUES (?,?,?)",
                    (ev["exposure_id"], ev["effective_day"], ev["version"]),
                )
            for fr in normalized["freezes"]:
                conn.execute(
                    "INSERT INTO freezes(deployment_id, from_day, until_day, day) VALUES (?,?,?,?)",
                    (fr["deployment_id"], fr["from"], fr["until"], fr["day"]),
                )
            for plan in normalized["plans"]:
                conn.execute(
                    "INSERT INTO plans(day, slots, upgrades) VALUES (?,?,?)",
                    (plan["day"], plan["slots"], canonical_json(plan["upgrades"])),
                )
            for rec in normalized["idempotency"]:
                conn.execute(
                    "INSERT INTO idempotency(caller, key, path, body, status, response) VALUES (?,?,?,?,?,?)",
                    (
                        rec["caller"],
                        rec["key"],
                        rec["path"],
                        canonical_json(rec["body"]),
                        rec["status"],
                        None if rec["response"] is None else canonical_json(rec["response"]),
                    ),
                )
        return 204, None

    def _validate_import_data(self, data, stage):
        base_keys = {
            "highest_day",
            "teams",
            "tokens",
            "deployments",
            "releases",
            "advisories",
            "scans",
            "changes",
            "exposures",
            "plans",
            "idempotency",
        }
        expected_keys = set(base_keys)
        if stage >= 2:
            expected_keys.add("freezes")
        if stage == 3:
            expected_keys.update(
                {"min_as_of", "deployment_history", "exposure_versions"}
            )
        if set(data.keys()) != expected_keys:
            raise validation_error("invalid export data keys")
        if not is_int(data["highest_day"]) or data["highest_day"] < 0:
            raise validation_error("invalid highest_day")
        highest = data["highest_day"]
        if stage == 3:
            min_as_of = data["min_as_of"]
            if not is_int(min_as_of) or min_as_of < 0 or min_as_of > highest:
                raise validation_error("invalid min_as_of")
        else:
            min_as_of = highest

        def list_of(key):
            val = data[key]
            if not isinstance(val, list):
                raise validation_error("invalid %s" % key)
            return val

        norm = {"highest_day": highest, "min_as_of": min_as_of}

        team_ids = set()
        teams = []
        for item in list_of("teams"):
            check_object(item, ["team_id"])
            tid = validate_id(item["team_id"], "team_id")
            if tid in team_ids:
                raise validation_error("duplicate team")
            team_ids.add(tid)
            teams.append({"team_id": tid})
        norm["teams"] = teams

        token_seen = set()
        current_callers = set()
        tokens = []
        for item in list_of("tokens"):
            check_object(item, ["token", "caller", "current", "day"])
            tok = validate_token_text(item["token"])
            if tok in token_seen:
                raise validation_error("invalid token entry")
            token_seen.add(tok)
            caller = item["caller"]
            if not isinstance(caller, str):
                raise validation_error("invalid caller")
            if caller not in ("ops", "feed", "scanner"):
                if caller.startswith("team:") and caller[5:] in team_ids:
                    pass
                else:
                    raise validation_error("invalid caller")
            if type(item["current"]) is not bool:
                raise validation_error("invalid current flag")
            if not is_int(item["day"]) or item["day"] < 0:
                raise validation_error("invalid token day")
            if item["current"]:
                if caller in current_callers:
                    raise validation_error("duplicate current token caller")
                current_callers.add(caller)
            tokens.append(
                {
                    "token": tok,
                    "caller": caller,
                    "current": item["current"],
                    "day": item["day"],
                }
            )
        norm["tokens"] = tokens

        releases = []
        release_keys = set()
        for item in list_of("releases"):
            if stage == 1:
                check_object(item, ["package", "version", "day"])
                eco = "plain"
                pkg = validate_package(item["package"])
                ver = validate_version_text(item["version"], eco)
                day = validate_day(item["day"])
                yanked_day = None
                requires = []
            elif stage == 2:
                check_object(
                    item, ["ecosystem", "package", "version", "day", "yanked_day"]
                )
                eco = validate_ecosystem(item["ecosystem"])
                pkg = validate_package(item["package"])
                ver = validate_version_text(item["version"], eco)
                day = validate_day(item["day"])
                yanked_day = item["yanked_day"]
                if yanked_day is not None:
                    validate_day(yanked_day)
                requires = []
            else:
                check_object(
                    item,
                    [
                        "ecosystem",
                        "package",
                        "version",
                        "day",
                        "yanked_day",
                        "requires",
                    ],
                )
                eco = validate_ecosystem(item["ecosystem"])
                pkg = validate_package(item["package"])
                ver = validate_version_text(item["version"], eco)
                day = validate_day(item["day"])
                yanked_day = item["yanked_day"]
                if yanked_day is not None:
                    validate_day(yanked_day)
                requires, _parsed = validate_requires(item["requires"], eco, pkg)
            vkey = version_key(eco, ver)
            key = (eco, pkg, vkey)
            if key in release_keys:
                raise validation_error("duplicate release")
            release_keys.add(key)
            releases.append(
                {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "yanked_day": yanked_day,
                    "requires": requires,
                }
            )
        norm["releases"] = releases

        dep_ids = set()
        deployments = []
        for item in list_of("deployments"):
            check_object(
                item,
                [
                    "deployment_id",
                    "team_id",
                    "criticality",
                    "windows",
                    "packages",
                    "last_scan_day",
                ],
            )
            dep_id = validate_id(item["deployment_id"], "deployment_id")
            if dep_id in dep_ids:
                raise validation_error("duplicate deployment")
            dep_ids.add(dep_id)
            tid = validate_id(item["team_id"], "team_id")
            if tid not in team_ids:
                raise validation_error("unknown team")
            validate_bool_int(item["criticality"], 1, 5, "criticality")
            wins = validate_windows(item["windows"])
            if not isinstance(item["packages"], list):
                raise validation_error("invalid packages")
            seen_pkgs = set()
            packages = []
            for p in item["packages"]:
                if stage == 1:
                    check_object(p, ["package", "version"])
                    eco = "plain"
                    pkg = validate_package(p["package"])
                    ver = validate_version_text(p["version"], eco)
                else:
                    check_object(p, ["ecosystem", "package", "version"])
                    eco = validate_ecosystem(p["ecosystem"])
                    pkg = validate_package(p["package"])
                    ver = validate_version_text(p["version"], eco)
                if (eco, pkg) in seen_pkgs:
                    raise validation_error("duplicate package")
                seen_pkgs.add((eco, pkg))
                if (eco, pkg, version_key(eco, ver)) not in release_keys:
                    raise validation_error("deployment package not released")
                packages.append({"ecosystem": eco, "package": pkg, "version": ver})
            if item["last_scan_day"] is not None:
                validate_day(item["last_scan_day"])
            packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
            deployments.append(
                {
                    "deployment_id": dep_id,
                    "team_id": tid,
                    "criticality": item["criticality"],
                    "windows": wins,
                    "packages": packages,
                    "last_scan_day": item["last_scan_day"],
                }
            )
        norm["deployments"] = deployments

        adv_ids = set()
        adv_map = {}
        advisories = []
        for item in list_of("advisories"):
            if stage == 1:
                check_object(
                    item,
                    [
                        "advisory_id",
                        "package",
                        "ranges",
                        "severity",
                        "likelihood",
                        "published_day",
                        "exploited_day",
                    ],
                )
                eco = "plain"
            else:
                check_object(
                    item,
                    [
                        "advisory_id",
                        "ecosystem",
                        "package",
                        "ranges",
                        "severity",
                        "likelihood",
                        "published_day",
                        "exploited_day",
                    ],
                )
                eco = validate_ecosystem(item["ecosystem"])
            adv_id = validate_id(item["advisory_id"], "advisory_id")
            if adv_id in adv_ids:
                raise validation_error("duplicate advisory")
            adv_ids.add(adv_id)
            pkg_name = validate_package(item["package"])
            ranges_raw, parsed_ranges = validate_ranges(item["ranges"], eco)
            sev = validate_bool_int(item["severity"], 0, 100, "severity")
            like = validate_bool_int(item["likelihood"], 0, 1000, "likelihood")
            pub = validate_day(item["published_day"])
            exp_day = item["exploited_day"]
            if exp_day is not None:
                validate_day(exp_day)
            adv_map[adv_id] = (eco, pkg_name, parsed_ranges, sev)
            advisories.append(
                {
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": pkg_name,
                    "ranges": ranges_raw,
                    "severity": sev,
                    "likelihood": like,
                    "published_day": pub,
                    "exploited_day": exp_day,
                }
            )
        norm["advisories"] = advisories

        scans = []
        for item in list_of("scans"):
            check_object(item, ["deployment_id", "day", "packages"])
            if item["deployment_id"] not in dep_ids:
                raise validation_error("unknown deployment")
            validate_day(item["day"])
            if not isinstance(item["packages"], list):
                raise validation_error("invalid packages")
            seen_pkgs = set()
            packages = []
            for p in item["packages"]:
                if stage == 1:
                    check_object(p, ["package", "version"])
                    eco = "plain"
                    pkg = validate_package(p["package"])
                    ver = validate_version_text(p["version"], eco)
                else:
                    check_object(p, ["ecosystem", "package", "version"])
                    eco = validate_ecosystem(p["ecosystem"])
                    pkg = validate_package(p["package"])
                    ver = validate_version_text(p["version"], eco)
                if (eco, pkg) in seen_pkgs:
                    raise validation_error("duplicate scan package")
                seen_pkgs.add((eco, pkg))
                if (eco, pkg, version_key(eco, ver)) not in release_keys:
                    raise validation_error("scan package not released")
                packages.append({"ecosystem": eco, "package": pkg, "version": ver})
            packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
            scans.append(
                {
                    "deployment_id": item["deployment_id"],
                    "day": item["day"],
                    "packages": packages,
                }
            )
        norm["scans"] = scans

        changes = []
        for item in list_of("changes"):
            check_object(item, ["deployment_id", "day", "criticality", "windows"])
            if item["deployment_id"] not in dep_ids:
                raise validation_error("unknown deployment")
            validate_day(item["day"])
            if item["criticality"] is None and item["windows"] is None:
                raise validation_error("empty change")
            if item["criticality"] is not None:
                validate_bool_int(item["criticality"], 1, 5, "criticality")
            if item["windows"] is not None:
                validate_windows(item["windows"])
            changes.append(
                {
                    "deployment_id": item["deployment_id"],
                    "day": item["day"],
                    "criticality": item["criticality"],
                    "windows": item["windows"],
                }
            )
        norm["changes"] = changes

        open_pairs = set()
        seen_exposures = set()
        exp_ids = set()
        exposures = []
        for item in list_of("exposures"):
            exp_id = None
            if stage == 1:
                check_object(
                    item,
                    [
                        "deployment_id",
                        "advisory_id",
                        "package",
                        "version",
                        "opened_day",
                        "fix_by",
                        "closed_day",
                    ],
                )
            elif stage == 2:
                check_object(
                    item,
                    [
                        "deployment_id",
                        "advisory_id",
                        "ecosystem",
                        "package",
                        "version",
                        "opened_day",
                        "fix_by",
                        "closed_day",
                    ],
                )
            else:
                check_object(
                    item,
                    [
                        "id",
                        "deployment_id",
                        "advisory_id",
                        "ecosystem",
                        "package",
                        "version",
                        "opened_day",
                        "fix_by",
                        "closed_day",
                    ],
                )
                exp_id = item["id"]
                if not is_int(exp_id) or exp_id < 1:
                    raise validation_error("invalid exposure id")
                if exp_id in exp_ids:
                    raise validation_error("duplicate exposure id")
                exp_ids.add(exp_id)
            if item["deployment_id"] not in dep_ids:
                raise validation_error("unknown deployment")
            if item["advisory_id"] not in adv_ids:
                raise validation_error("unknown advisory")
            adv_eco, adv_pkg, adv_ranges, adv_sev = adv_map[item["advisory_id"]]
            eco = validate_ecosystem(item["ecosystem"]) if stage >= 2 else adv_eco
            if eco != adv_eco:
                raise validation_error("exposure ecosystem mismatch")
            pkg = validate_package(item["package"])
            ver = validate_version_text(item["version"], eco)
            if pkg != adv_pkg:
                raise validation_error("exposure package mismatch")
            if not version_in_ranges(version_key(eco, ver), adv_ranges):
                raise validation_error("exposure version outside advisory range")
            opened = validate_day(item["opened_day"])
            fix_by = validate_day(item["fix_by"])
            if fix_by != opened + sla_days(adv_sev):
                raise validation_error("invalid exposure fix_by")
            if opened > highest:
                raise validation_error("exposure opened after highest day")
            closed = item["closed_day"]
            if closed is not None:
                validate_day(closed)
                if closed < opened or closed > highest:
                    raise validation_error("invalid exposure closed_day")
            else:
                pair = (item["deployment_id"], item["advisory_id"])
                if pair in open_pairs:
                    raise validation_error("duplicate open exposure")
                open_pairs.add(pair)
            row_key = (
                item["deployment_id"],
                item["advisory_id"],
                opened,
                closed,
                fix_by,
                ver,
            )
            if row_key in seen_exposures:
                raise validation_error("duplicate exposure")
            seen_exposures.add(row_key)
            exposures.append(
                {
                    "id": exp_id,
                    "deployment_id": item["deployment_id"],
                    "advisory_id": item["advisory_id"],
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "closed_day": closed,
                }
            )
        norm["exposures"] = exposures

        if stage < 3:
            dep_by_id = {d["deployment_id"]: d for d in deployments}
            hist = []
            for dep_id in dep_ids:
                d = dep_by_id[dep_id]
                hist.append(
                    {
                        "deployment_id": dep_id,
                        "effective_day": highest,
                        "criticality": d["criticality"],
                        "windows": d["windows"],
                        "packages": d["packages"],
                        "last_scan_day": d["last_scan_day"],
                    }
                )
            norm["deployment_history"] = hist
            norm["exposure_versions"] = []

        freezes = []
        if stage >= 2:
            for item in list_of("freezes"):
                check_object(item, ["deployment_id", "from", "until", "day"])
                if item["deployment_id"] not in dep_ids:
                    raise validation_error("unknown deployment")
                day = validate_day(item["day"])
                start = validate_day(item["from"])
                end = validate_day(item["until"])
                if start < day or end < start:
                    raise validation_error("invalid freeze bounds")
                freezes.append(
                    {
                        "deployment_id": item["deployment_id"],
                        "from": start,
                        "until": end,
                        "day": day,
                    }
                )
        norm["freezes"] = freezes

        if stage == 3:
            dep_by_id = {d["deployment_id"]: d for d in deployments}
            hist = []
            hist_keys = set()
            hist_deps = set()
            for item in list_of("deployment_history"):
                check_object(
                    item,
                    [
                        "deployment_id",
                        "effective_day",
                        "criticality",
                        "windows",
                        "packages",
                        "last_scan_day",
                    ],
                )
                dep_id = item["deployment_id"]
                if dep_id not in dep_by_id:
                    raise validation_error("unknown deployment")
                eff = validate_day(item["effective_day"])
                if eff < min_as_of or eff > highest:
                    raise validation_error("invalid history day")
                key = (dep_id, eff)
                if key in hist_keys:
                    raise validation_error("duplicate deployment history")
                hist_keys.add(key)
                hist_deps.add(dep_id)
                crit = validate_bool_int(item["criticality"], 1, 5, "criticality")
                wins = validate_windows(item["windows"])
                if not isinstance(item["packages"], list):
                    raise validation_error("invalid packages")
                seen_pkgs = set()
                packages = []
                for p in item["packages"]:
                    check_object(p, ["ecosystem", "package", "version"])
                    eco = validate_ecosystem(p["ecosystem"])
                    pkg = validate_package(p["package"])
                    ver = validate_version_text(p["version"], eco)
                    if (eco, pkg) in seen_pkgs:
                        raise validation_error("duplicate package")
                    seen_pkgs.add((eco, pkg))
                    if (eco, pkg, version_key(eco, ver)) not in release_keys:
                        raise validation_error("history package not released")
                    packages.append({"ecosystem": eco, "package": pkg, "version": ver})
                packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
                last_scan = item["last_scan_day"]
                if last_scan is not None:
                    validate_day(last_scan)
                    if last_scan > eff:
                        raise validation_error("invalid history last_scan_day")
                hist.append(
                    {
                        "deployment_id": dep_id,
                        "effective_day": eff,
                        "criticality": crit,
                        "windows": wins,
                        "packages": packages,
                        "last_scan_day": last_scan,
                    }
                )
            for dep_id in dep_ids:
                if dep_id not in hist_deps:
                    raise validation_error("missing deployment history")
                if not any(
                    h["deployment_id"] == dep_id and h["effective_day"] <= min_as_of
                    for h in hist
                ):
                    raise validation_error("missing initial deployment history")
            norm["deployment_history"] = hist

            exp_by_id = {e["id"]: e for e in exposures}
            ev_keys = set()
            ev_by_exp = {}
            evs = []
            for item in list_of("exposure_versions"):
                check_object(item, ["exposure_id", "effective_day", "version"])
                exp_id = item["exposure_id"]
                if not is_int(exp_id) or exp_id not in exp_by_id:
                    raise validation_error("unknown exposure id")
                eff = validate_day(item["effective_day"])
                if eff < min_as_of or eff > highest:
                    raise validation_error("invalid exposure version day")
                key = (exp_id, eff)
                if key in ev_keys:
                    raise validation_error("duplicate exposure version")
                ev_keys.add(key)
                exp = exp_by_id[exp_id]
                adv_eco, adv_pkg, adv_ranges, _sev = adv_map[exp["advisory_id"]]
                ver = validate_version_text(item["version"], exp["ecosystem"])
                if not version_in_ranges(version_key(exp["ecosystem"], ver), adv_ranges):
                    raise validation_error("exposure version outside advisory range")
                if eff < exp["opened_day"]:
                    raise validation_error("version before exposure opened")
                if exp["closed_day"] is not None and eff > exp["closed_day"]:
                    raise validation_error("version after exposure closed")
                evs.append(
                    {"exposure_id": exp_id, "effective_day": eff, "version": ver}
                )
                ev_by_exp.setdefault(exp_id, []).append((eff, ver))
            for exp_id, exp in exp_by_id.items():
                needs_version = (
                    exp["closed_day"] is None or exp["closed_day"] > min_as_of
                )
                versions = ev_by_exp.get(exp_id)
                if not versions:
                    if needs_version:
                        raise validation_error("missing exposure version")
                    continue
                versions.sort()
                if versions[-1][1] != exp["version"]:
                    raise validation_error("exposure version mismatch")
            norm["exposure_versions"] = evs

        plans = []
        for item in list_of("plans"):
            check_object(item, ["day", "slots", "upgrades"])
            validate_day(item["day"])
            validate_bool_int(item["slots"], 0, 1000, "slots")
            if not isinstance(item["upgrades"], list):
                raise validation_error("invalid upgrades")
            upgrades = []
            for u in item["upgrades"]:
                if stage == 1:
                    check_object(u, ["deployment_id", "package", "version"])
                    eco = "plain"
                else:
                    check_object(u, ["deployment_id", "ecosystem", "package", "version"])
                    eco = validate_ecosystem(u["ecosystem"])
                dep_id = validate_id(u["deployment_id"], "deployment_id")
                pkg = validate_package(u["package"])
                ver = validate_version_text(u["version"], eco)
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                    }
                )
            plans.append(
                {
                    "day": item["day"],
                    "slots": item["slots"],
                    "upgrades": upgrades,
                }
            )
        norm["plans"] = plans

        seen_idem = set()
        idempotency = []
        for item in list_of("idempotency"):
            check_object(item, ["caller", "key", "path", "body", "status", "response"])
            if not isinstance(item["caller"], str) or item["caller"] == "":
                raise validation_error("invalid idempotency caller")
            validate_idem_key(item["key"])
            if not isinstance(item["path"], str):
                raise validation_error("invalid idempotency path")
            if not is_int(item["status"]):
                raise validation_error("invalid idempotency status")
            pair = (item["caller"], item["key"])
            if pair in seen_idem:
                raise validation_error("duplicate idempotency key")
            seen_idem.add(pair)
            idempotency.append(
                {
                    "caller": item["caller"],
                    "key": item["key"],
                    "path": item["path"],
                    "body": item["body"],
                    "status": item["status"],
                    "response": item["response"],
                }
            )
        norm["idempotency"] = idempotency
        return norm
