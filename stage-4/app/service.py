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
    _DependencyModel,
    candidate_policy,
    exposure_weight,
    sla_days,
    version_in_ranges,
)
from .responses import RawResponse
from .timeline import (
    acceptance_cover_on_day,
    compute_deployment,
    compute_exposures,
)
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
STAGE3_EXPORT_FORMAT = "exposure-stage3-export"
STAGE3_EXPORT_VERSION = 3
EXPORT_FORMAT = "exposure-stage4-export"
EXPORT_VERSION = 4


def key_json(key):
    return json.dumps(key, separators=(",", ":"), ensure_ascii=True)


def _packages_map(packages):
    return {
        (item["ecosystem"], item["package"]): item["version"] for item in packages
    }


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
        self._dep_model = None

    def handle(self, method, path, headers, query_string, raw_body):
        with self.lock:
            try:
                result = self._dispatch(method, path, headers, query_string, raw_body)
            except ApiError as exc:
                result = exc.status, exc.body()
            if method != "GET":
                clean = path.rstrip("/")
                if clean not in ("/plans", "/acceptances", "/tokens"):
                    self._plan_static = None
                    if self._dep_model is not None:
                        if (
                            clean.startswith("/releases")
                            or clean.startswith("/yanks")
                            or clean.startswith("/_test/")
                        ):
                            self._dep_model = None
                        else:
                            self._dep_model.cache.clear()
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
            "advisory_amend": {"feed"},
            "advisory_withdraw": {"feed"},
            "advisory_get": {"ops"},
            "acceptances": {"team", "ops"},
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

        if kind in ("advisory_exploited", "advisory_amend", "advisory_withdraw", "advisory_get"):
            adv_row = self._get_advisory_row(path_id)
            if adv_row is None:
                raise not_found()
            if kind == "advisory_exploited":
                return self._handle_exploited(caller, path, adv_row, headers, raw_body)
            if kind == "advisory_amend":
                return self._handle_amendment(caller, path, adv_row, headers, raw_body)
            if kind == "advisory_withdraw":
                return self._handle_withdrawal(caller, path, adv_row, headers, raw_body)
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
        if kind == "acceptances":
            return self._handle_acceptance(role, team_id, path, headers, raw_body)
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
        if method == "POST" and n == 3 and seg[0] == "advisories" and seg[2] == "amendments":
            return ("advisory_amend", seg[1])
        if method == "POST" and n == 3 and seg[0] == "advisories" and seg[2] == "withdrawal":
            return ("advisory_withdraw", seg[1])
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
        if method == "POST" and seg == ["acceptances"]:
            return ("acceptances", None)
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
            "amended_day": row["amended_day"],
            "withdrawn_day": row["withdrawn_day"],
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
            state = compute_deployment(self.store, row["deployment_id"], as_of)
            if state is not None:
                return 200, {
                    "deployment": {
                        "deployment_id": row["deployment_id"],
                        "team_id": row["team_id"],
                        "criticality": state["criticality"],
                        "windows": state["windows"],
                        "packages": state["packages"],
                        "last_scan_day": state["last_scan_day"],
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
        is_scan = path.startswith("/deployments/") and path.endswith("/scans")
        if day < self.store.highest_day() and not is_scan:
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
        check_object(body, ["day"], ["since"])
        day = validate_day(body["day"])
        since = day
        if "since" in body:
            since = validate_day(body["since"])
            if since > day:
                raise validation_error("invalid since")
        return {"day": day, "since": since}

    def _validate_amendment(self, body):
        check_object(body, ["day"], ["ranges", "severity"])
        day = validate_day(body["day"])
        has_ranges = "ranges" in body
        has_severity = "severity" in body
        if not has_ranges and not has_severity:
            raise validation_error("amendment requires ranges or severity")
        return {
            "day": day,
            "has_ranges": has_ranges,
            "ranges": body.get("ranges"),
            "has_severity": has_severity,
            "severity": body.get("severity"),
        }

    def _validate_withdrawal(self, body):
        check_object(body, ["day"])
        return {"day": validate_day(body["day"])}

    def _validate_acceptance(self, body):
        check_object(body, ["deployment_id", "advisory_id", "until", "day"])
        dep_id = validate_id(body["deployment_id"], "deployment_id")
        adv_id = validate_id(body["advisory_id"], "advisory_id")
        day = validate_day(body["day"])
        until = validate_day(body["until"])
        if until < day:
            raise validation_error("invalid until")
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "day": day,
            "until": until,
        }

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
                "INSERT INTO advisories(advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day, amended_day, withdrawn_day) "
                "VALUES (?,?,?,?,?,?,?,NULL,NULL,NULL)",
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
            conn.execute(
                "INSERT INTO advisory_events(advisory_id, kind, day, seq, accepted_at_high_day, ranges, severity, exploited_day) "
                "VALUES (?,?,?,?,?,?,?,NULL)",
                (
                    p["advisory_id"],
                    "publish",
                    p["day"],
                    self.store.next_event_seq(),
                    max(self.store.highest_day(), p["day"]),
                    canonical_json(p["ranges_raw"]),
                    p["severity"],
                ),
            )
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
                    "amended_day": None,
                    "withdrawn_day": None,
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
                "SELECT exploited_day, withdrawn_day, published_day FROM advisories WHERE advisory_id = ?",
                (adv_id,),
            ).fetchone()
            if row["withdrawn_day"] is not None:
                return 409, err_body("withdrawn", "advisory is withdrawn")
            if row["exploited_day"] is not None:
                return 409, err_body("already_exploited", "advisory already exploited")
            if p["since"] < row["published_day"]:
                return 409, err_body("before_publication", "exploit predates publication")
            conn.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (p["since"], adv_id),
            )
            conn.execute(
                "INSERT INTO advisory_events(advisory_id, kind, day, seq, accepted_at_high_day, ranges, severity, exploited_day) "
                "VALUES (?,?,?,?,?,NULL,NULL,?)",
                (
                    adv_id,
                    "exploit",
                    p["day"],
                    self.store.next_event_seq(),
                    max(self.store.highest_day(), p["day"]),
                    p["since"],
                ),
            )
            new_row = conn.execute(
                "SELECT * FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            return 200, {"advisory": self._advisory_shape(new_row)}

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_exploited, execute
        )

    def _handle_amendment(self, caller, path, adv_row, headers, raw_body):
        adv_id = adv_row["advisory_id"]
        eco = adv_row["ecosystem"]

        def validator(body):
            p = self._validate_amendment(body)
            if p["has_ranges"]:
                p["ranges_raw"], p["ranges_parsed"] = validate_ranges(p["ranges"], eco)
            if p["has_severity"]:
                p["severity"] = validate_bool_int(
                    p["severity"], 0, 100, "severity"
                )
            return p

        def execute(p):
            conn = self.store.conn
            row = conn.execute(
                "SELECT * FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            if row["withdrawn_day"] is not None:
                return 409, err_body("withdrawn", "advisory is withdrawn")
            ranges_raw = row["ranges"] if not p["has_ranges"] else canonical_json(p["ranges_raw"])
            severity = row["severity"] if not p["has_severity"] else p["severity"]
            conn.execute(
                "UPDATE advisories SET ranges = ?, severity = ?, amended_day = ? WHERE advisory_id = ?",
                (ranges_raw, severity, p["day"], adv_id),
            )
            conn.execute(
                "INSERT INTO advisory_events(advisory_id, kind, day, seq, accepted_at_high_day, ranges, severity, exploited_day) "
                "VALUES (?,?,?,?,?,?,?,NULL)",
                (
                    adv_id,
                    "amend",
                    p["day"],
                    self.store.next_event_seq(),
                    max(self.store.highest_day(), p["day"]),
                    ranges_raw if p["has_ranges"] else None,
                    severity if p["has_severity"] else None,
                ),
            )
            new_row = conn.execute(
                "SELECT * FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            return 200, {"advisory": self._advisory_shape(new_row)}

        return self._idempotent_flow(
            caller, path, headers, raw_body, validator, execute
        )

    def _handle_withdrawal(self, caller, path, adv_row, headers, raw_body):
        adv_id = adv_row["advisory_id"]

        def execute(p):
            conn = self.store.conn
            row = conn.execute(
                "SELECT withdrawn_day FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            if row["withdrawn_day"] is not None:
                return 409, err_body("withdrawn", "advisory is withdrawn")
            conn.execute(
                "UPDATE advisories SET withdrawn_day = ? WHERE advisory_id = ?",
                (p["day"], adv_id),
            )
            conn.execute(
                "INSERT INTO advisory_events(advisory_id, kind, day, seq, accepted_at_high_day, ranges, severity, exploited_day) "
                "VALUES (?,?,?,?,?,NULL,NULL,NULL)",
                (
                    adv_id,
                    "withdraw",
                    p["day"],
                    self.store.next_event_seq(),
                    max(self.store.highest_day(), p["day"]),
                ),
            )
            new_row = conn.execute(
                "SELECT * FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            return 200, {"advisory": self._advisory_shape(new_row)}

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_withdrawal, execute
        )

    def _handle_acceptance(self, role, team_id, path, headers, raw_body):
        caller = "ops" if role == "ops" else "team:" + team_id

        def execute(p):
            conn = self.store.conn
            dep = conn.execute(
                "SELECT team_id FROM deployments WHERE deployment_id = ?",
                (p["deployment_id"],),
            ).fetchone()
            if dep is None or (role == "team" and dep["team_id"] != team_id):
                return 404, err_body("not_found", "deployment not found")
            exposures = compute_exposures(
                self.store,
                p["day"],
                known_cutoff=None,
                acceptance_day=p["day"],
            )
            exposed = any(
                e["deployment_id"] == p["deployment_id"]
                and e["advisory_id"] == p["advisory_id"]
                for e in exposures
            )
            if not exposed:
                return 409, err_body("not_exposed", "deployment has no open exposure")
            seq = self.store.next_event_seq()
            conn.execute(
                "INSERT INTO acceptances(deployment_id, advisory_id, from_day, until_day, day, seq, accepted_at_high_day) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    p["deployment_id"],
                    p["advisory_id"],
                    p["day"],
                    p["until"],
                    p["day"],
                    seq,
                    max(self.store.highest_day(), p["day"]),
                ),
            )
            return 201, {
                "acceptance": {
                    "deployment_id": p["deployment_id"],
                    "advisory_id": p["advisory_id"],
                    "from": p["day"],
                    "until": p["until"],
                }
            }

        return self._idempotent_flow(
            caller, path, headers, raw_body, self._validate_acceptance, execute
        )

    def _handle_scan(self, caller, path, dep_kind, dep_row, headers, raw_body):
        dep_id = dep_row["deployment_id"]

        def execute(p):
            conn = self.store.conn
            lo = max(self.store.min_scan_day(), self.store.highest_day() - 14)
            if p["day"] < lo:
                return 409, err_body("stale_time", "scan is older than the allowed window")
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
            stored_packages = [
                {
                    "ecosystem": item["ecosystem"],
                    "package": item["package"],
                    "version": item["version"],
                }
                for item in p["packages"]
            ]
            seq = self.store.next_event_seq()
            conn.execute(
                "INSERT INTO scans(deployment_id, day, packages, seq, accepted_at_high_day) "
                "VALUES (?,?,?,?,?)",
                (
                    dep_id,
                    p["day"],
                    canonical_json(stored_packages),
                    seq,
                    max(self.store.highest_day(), p["day"]),
                ),
            )
            if row["last_scan_day"] is None or p["day"] >= row["last_scan_day"]:
                conn.execute(
                    "DELETE FROM deployment_packages WHERE deployment_id = ?", (dep_id,)
                )
                for item in p["packages"]:
                    conn.execute(
                        "INSERT INTO deployment_packages(deployment_id, ecosystem, package, version) VALUES (?,?,?,?)",
                        (dep_id, item["ecosystem"], item["package"], item["version"]),
                    )
                conn.execute(
                    "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                    (p["day"], dep_id),
                )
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
                "INSERT INTO changes(deployment_id, day, criticality, windows, seq, accepted_at_high_day) "
                "VALUES (?,?,?,?,?,?)",
                (
                    dep_id,
                    p["day"],
                    crit,
                    None if wins is None else canonical_json(wins),
                    self.store.next_event_seq(),
                    max(self.store.highest_day(), p["day"]),
                ),
            )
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
            plan_seq = self.store.next_event_seq()
            conn.execute(
                "INSERT INTO plans(day, slots, upgrades, seq) VALUES (?,?,?,?)",
                (day, slots, canonical_json(upgrades), plan_seq),
            )
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

        return self._idempotent_flow(caller, path, headers, raw_body, self._validate_plan, execute)

    # ------------------------------------------------------------------
    # Planning context
    # ------------------------------------------------------------------
    def _team_reliability(self, conn, current_day):
        scans_by_dep = {}
        for r in conn.execute(
            "SELECT deployment_id, day, seq, packages FROM scans ORDER BY day, seq, id"
        ).fetchall():
            scans_by_dep.setdefault(r["deployment_id"], []).append(
                (
                    r["day"],
                    r["seq"],
                    _packages_map(json.loads(r["packages"])),
                )
            )
        dep_team = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT deployment_id, team_id FROM deployments"
            ).fetchall()
        }
        groups = {}
        plan_rows = conn.execute(
            "SELECT day, seq, upgrades FROM plans ORDER BY day, seq"
        ).fetchall()
        for plan in plan_rows:
            plan_day = plan["day"]
            plan_seq = plan["seq"]
            for upg in json.loads(plan["upgrades"]):
                dep_id = upg["deployment_id"]
                team_id = dep_team.get(dep_id)
                if team_id is None:
                    continue
                eco = upg["ecosystem"]
                pkg = upg["package"]
                target_vt = try_version_key(eco, upg["version"])
                key = (dep_id, eco, pkg)
                groups.setdefault(key, []).append(
                    (plan_day, plan_seq, team_id, target_vt)
                )
        totals = {}
        successes = {}
        for (dep_id, eco, pkg), items in groups.items():
            items.sort(key=lambda item: (item[0], item[1]))
            scans = scans_by_dep.get(dep_id, ())
            for idx, (plan_day, plan_seq, team_id, target_vt) in enumerate(items):
                if plan_day >= current_day:
                    continue
                next_key = None
                if idx + 1 < len(items):
                    next_key = (items[idx + 1][0], items[idx + 1][1])
                success = False
                for scan_day, scan_seq, pkg_map in scans:
                    scan_key = (scan_day, scan_seq)
                    if scan_key <= (plan_day, plan_seq):
                        continue
                    if next_key is not None and scan_key >= next_key:
                        break
                    if (eco, pkg) not in pkg_map:
                        success = True
                        break
                    actual_vt = try_version_key(eco, pkg_map[(eco, pkg)])
                    if (
                        target_vt is not None
                        and actual_vt is not None
                        and actual_vt >= target_vt
                    ):
                        success = True
                        break
                totals[team_id] = totals.get(team_id, 0) + 1
                if success:
                    successes[team_id] = successes.get(team_id, 0) + 1
        out = {}
        for team_id, total in totals.items():
            success = successes.get(team_id, 0)
            out[team_id] = max(100, ((success + 2) * 1000) // (total + 2))
        return out

    def _build_plan_context(self, conn, day, slots):
        highest = self.store.highest_day()
        open_exposures = compute_exposures(
            self.store,
            highest,
            known_cutoff=None,
            acceptance_day=day,
            plan_mode=True,
        )
        if slots <= 0 or not open_exposures:
            return PlanningContext(day, slots, {}, {}, {}, [])
        reliability = self._team_reliability(conn, day)

        static = self._plan_static
        if static is None:
            all_deployments = {}
            dep_rows = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows FROM deployments"
            ).fetchall()
            for r in dep_rows:
                all_deployments[r["deployment_id"]] = {
                    "team_id": r["team_id"],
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
            adv_rows = conn.execute(
                "SELECT * FROM advisories WHERE withdrawn_day IS NULL"
            ).fetchall()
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
            static = {
                "deployments": all_deployments,
                "releases": all_releases,
                "yanked": all_yanked,
                "requires": all_requires,
                "advisories": all_advisories,
                "require_targets": self._load_require_targets(conn),
            }
            self._plan_static = static
        all_deployments = static["deployments"]
        all_releases = static["releases"]
        all_yanked = static["yanked"]
        all_requires = static["requires"]
        all_advisories = static["advisories"]

        needed_deps = sorted({e["deployment_id"] for e in open_exposures})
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
                "team_id": base["team_id"],
                "criticality": base["criticality"],
                "windows": base["windows"],
                "packages": base["packages"],
                "freezes": base["freezes"],
                "frozen": frozen,
                "reliability": reliability.get(base["team_id"], 1000),
            }
        needed_set = set()
        for d in deployments.values():
            needed_set.update(d["packages"].keys())
        releases = {
            key: vals for key, vals in all_releases.items() if key in needed_set
        }
        advisories = {
            aid: adv
            for aid, adv in all_advisories.items()
            if (adv["ecosystem"], adv["package"]) in needed_set
        }
        ctx = PlanningContext(
            day,
            slots,
            deployments,
            releases,
            advisories,
            open_exposures,
            yanked=all_yanked,
            requires=all_requires,
        )
        model = self._dep_model
        if model is None:
            model = _DependencyModel(ctx)
            self._dep_model = model
        else:
            model.ctx = ctx
        ctx._dependency_model = model
        return ctx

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

    def _validate_known(self, q):
        highest = self.store.highest_day()
        if "known" in q and "as_of" not in q:
            raise validation_error("known requires as_of")
        if "known" in q:
            lo = q["as_of"]
            if self.store.min_known() > lo:
                lo = self.store.min_known()
            if q["known"] < lo or q["known"] > highest:
                raise validation_error("known out of range")
        return q.get("known")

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
        known = self._validate_known(q)
        highest = self.store.highest_day()
        as_of = q.get("as_of")
        eval_day = highest if as_of is None else as_of
        records = compute_exposures(self.store, eval_day, known_cutoff=known)
        team_deps = {
            r[0]
            for r in conn.execute(
                "SELECT deployment_id FROM deployments WHERE team_id = ?", (team_id,)
            ).fetchall()
        }
        filtered = []
        for e in records:
            if dep_filter is not None and e["deployment_id"] != dep_filter:
                continue
            if "ecosystem" in q and e["ecosystem"] != q["ecosystem"]:
                continue
            if role == "team" and e["deployment_id"] not in team_deps:
                continue
            if "after" in q:
                if (e["deployment_id"], e["advisory_id"]) <= q["after"]:
                    continue
            filtered.append(e)
        filtered.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        limit = q["limit"]
        has_more = len(filtered) > limit
        filtered = filtered[:limit]
        exposures = []
        if filtered:
            req_map = self._load_require_targets(conn)
            via_cache = {}
            pkg_cache = {}
            for e in filtered:
                dep_id = e["deployment_id"]
                if dep_id not in pkg_cache:
                    state = compute_deployment(
                        self.store, dep_id, eval_day, known_cutoff=known
                    )
                    if state is None:
                        pkg_cache[dep_id] = []
                    else:
                        pkg_cache[dep_id] = state["packages"]
                via_map = self._via_results(conn, pkg_cache[dep_id], req_map, via_cache)
                exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": e["advisory_id"],
                        "ecosystem": e["ecosystem"],
                        "package": e["package"],
                        "version": e["version"],
                        "opened_day": e["opened_day"],
                        "fix_by": e["fix_by"],
                        "exploited": e["exploited"],
                        "overdue": e["overdue"],
                        "accepted_until": e["accepted_until"],
                        "via": via_map.get(
                            (e["ecosystem"], e["package"]), []
                        ),
                    }
                )
        return 200, {"exposures": exposures, "has_more": has_more}

    def _handle_summary(self, query_string):
        q = validate_summary_query(query_string)
        if "as_of" in q:
            self._check_as_of_range(q["as_of"])
            day = q["as_of"]
        else:
            day = self.store.highest_day()
        known = self._validate_known(q)
        records = compute_exposures(self.store, day, known_cutoff=known)
        open_count = len(records)
        overdue = sum(1 for e in records if e["overdue"])
        exploited_open = sum(1 for e in records if e["exploited"])
        risk = sum(e["weight"] for e in records)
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
            store.set_min_known(0)
            store.set_min_scan_day(0)
            store.set_base_day(0)
            store.set_has_base(False)
            store.set_base_seq(0)
            store.set_event_seq(0)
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
                conn.execute(
                    "INSERT INTO deployment_base(deployment_id, criticality, windows, packages, last_scan_day) "
                    "VALUES (?,?,?,?,NULL)",
                    (
                        dep["deployment_id"],
                        dep["criticality"],
                        canonical_json(dep["windows"]),
                        "[]",
                    ),
                )
        return 204, None

    def _handle_export(self):
        conn = self.store.conn
        data = {
            "highest_day": self.store.highest_day(),
            "min_as_of": self.store.min_as_of(),
            "min_known": self.store.min_known(),
            "min_scan_day": self.store.min_scan_day(),
            "base_day": self.store.base_day(),
            "has_base": self.store.has_base(),
            "base_seq": self.store.base_seq(),
            "event_seq": self.store.event_seq(),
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
                    "seq": r["seq"],
                    "accepted_at_high_day": r["accepted_at_high_day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, day, packages, seq, accepted_at_high_day FROM scans ORDER BY id"
                ).fetchall()
            ],
            "changes": [
                {
                    "deployment_id": r["deployment_id"],
                    "day": r["day"],
                    "criticality": r["criticality"],
                    "windows": None if r["windows"] is None else json.loads(r["windows"]),
                    "seq": r["seq"],
                    "accepted_at_high_day": r["accepted_at_high_day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, day, criticality, windows, seq, accepted_at_high_day FROM changes ORDER BY id"
                ).fetchall()
            ],
            "deployment_base": [
                {
                    "deployment_id": r["deployment_id"],
                    "criticality": r["criticality"],
                    "windows": json.loads(r["windows"]),
                    "packages": json.loads(r["packages"]),
                    "last_scan_day": r["last_scan_day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, criticality, windows, packages, last_scan_day "
                    "FROM deployment_base ORDER BY deployment_id"
                ).fetchall()
            ],
            "advisory_base": [
                {
                    "advisory_id": r["advisory_id"],
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "ranges": json.loads(r["ranges"]),
                    "severity": r["severity"],
                    "likelihood": r["likelihood"],
                    "published_day": r["published_day"],
                    "exploited_day": r["exploited_day"],
                }
                for r in conn.execute(
                    "SELECT advisory_id, ecosystem, package, ranges, severity, likelihood, "
                    "published_day, exploited_day FROM advisory_base ORDER BY advisory_id"
                ).fetchall()
            ],
            "base_exposures": [
                {
                    "deployment_id": r["deployment_id"],
                    "advisory_id": r["advisory_id"],
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "version": r["version"],
                    "opened_day": r["opened_day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day "
                    "FROM base_exposures ORDER BY deployment_id, advisory_id"
                ).fetchall()
            ],
            "advisory_events": [
                {
                    "advisory_id": r["advisory_id"],
                    "kind": r["kind"],
                    "day": r["day"],
                    "seq": r["seq"],
                    "accepted_at_high_day": r["accepted_at_high_day"],
                    "ranges": None if r["ranges"] is None else json.loads(r["ranges"]),
                    "severity": r["severity"],
                    "exploited_day": r["exploited_day"],
                }
                for r in conn.execute(
                    "SELECT advisory_id, kind, day, seq, accepted_at_high_day, ranges, severity, "
                    "exploited_day FROM advisory_events ORDER BY id"
                ).fetchall()
            ],
            "acceptances": [
                {
                    "deployment_id": r["deployment_id"],
                    "advisory_id": r["advisory_id"],
                    "from": r["from_day"],
                    "until": r["until_day"],
                    "day": r["day"],
                    "seq": r["seq"],
                    "accepted_at_high_day": r["accepted_at_high_day"],
                }
                for r in conn.execute(
                    "SELECT deployment_id, advisory_id, from_day, until_day, day, seq, "
                    "accepted_at_high_day FROM acceptances ORDER BY id"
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
                {
                    "day": r["day"],
                    "slots": r["slots"],
                    "upgrades": json.loads(r["upgrades"]),
                    "seq": r["seq"],
                }
                for r in conn.execute(
                    "SELECT day, slots, upgrades, seq FROM plans ORDER BY day"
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
        elif (
            body["format"] == STAGE3_EXPORT_FORMAT
            and body["version"] == STAGE3_EXPORT_VERSION
        ):
            stage = 3
        elif body["format"] == EXPORT_FORMAT and body["version"] == EXPORT_VERSION:
            stage = 4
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
            if stage == 4:
                store.set_min_known(normalized["min_known"])
                store.set_min_scan_day(normalized["min_scan_day"])
                store.set_base_day(normalized["base_day"])
                store.set_has_base(1 if normalized["has_base"] else 0)
                store.set_base_seq(normalized["base_seq"])
                store.set_event_seq(normalized["event_seq"])
            else:
                store.set_min_known(normalized["highest_day"])
                store.set_min_scan_day(normalized["highest_day"])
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
                    "INSERT INTO advisories(advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day, amended_day, withdrawn_day) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        adv["advisory_id"],
                        adv["ecosystem"],
                        adv["package"],
                        canonical_json(adv["ranges"]),
                        adv["severity"],
                        adv["likelihood"],
                        adv["published_day"],
                        adv["exploited_day"],
                        adv.get("amended_day"),
                        adv.get("withdrawn_day"),
                    ),
                )
            for scan in normalized["scans"]:
                day_high = scan.get("accepted_at_high_day")
                conn.execute(
                    "INSERT INTO scans(deployment_id, day, packages, seq, accepted_at_high_day) VALUES (?,?,?,?,?)",
                    (
                        scan["deployment_id"],
                        scan["day"],
                        canonical_json(scan["packages"]),
                        scan.get("seq", 0),
                        day_high,
                    ),
                )
            for change in normalized["changes"]:
                day_high = change.get("accepted_at_high_day")
                conn.execute(
                    "INSERT INTO changes(deployment_id, day, criticality, windows, seq, accepted_at_high_day) VALUES (?,?,?,?,?,?)",
                    (
                        change["deployment_id"],
                        change["day"],
                        change["criticality"],
                        None if change["windows"] is None else canonical_json(change["windows"]),
                        change.get("seq", 0),
                        day_high,
                    ),
                )
            for exp in normalized["exposures"]:
                if stage >= 3 and "id" in exp:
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
                    "INSERT INTO plans(day, slots, upgrades, seq) VALUES (?,?,?,?)",
                    (
                        plan["day"],
                        plan["slots"],
                        canonical_json(plan["upgrades"]),
                        plan["seq"],
                    ),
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
            if stage == 4:
                for row in normalized["deployment_base"]:
                    conn.execute(
                        "INSERT INTO deployment_base(deployment_id, criticality, windows, packages, last_scan_day) "
                        "VALUES (?,?,?,?,?)",
                        (
                            row["deployment_id"],
                            row["criticality"],
                            canonical_json(row["windows"]),
                            canonical_json(row["packages"]),
                            row["last_scan_day"],
                        ),
                    )
                for row in normalized["advisory_base"]:
                    conn.execute(
                        "INSERT INTO advisory_base(advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (
                            row["advisory_id"],
                            row["ecosystem"],
                            row["package"],
                            canonical_json(row["ranges"]),
                            row["severity"],
                            row["likelihood"],
                            row["published_day"],
                            row["exploited_day"],
                        ),
                    )
                for row in normalized["base_exposures"]:
                    conn.execute(
                        "INSERT INTO base_exposures(deployment_id, advisory_id, ecosystem, package, version, opened_day) "
                        "VALUES (?,?,?,?,?,?)",
                        (
                            row["deployment_id"],
                            row["advisory_id"],
                            row["ecosystem"],
                            row["package"],
                            row["version"],
                            row["opened_day"],
                        ),
                    )
                for ev in normalized["advisory_events"]:
                    conn.execute(
                        "INSERT INTO advisory_events(advisory_id, kind, day, seq, accepted_at_high_day, ranges, severity, exploited_day) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (
                            ev["advisory_id"],
                            ev["kind"],
                            ev["day"],
                            ev["seq"],
                            ev["accepted_at_high_day"],
                            None if ev["ranges"] is None else canonical_json(ev["ranges"]),
                            ev["severity"],
                            ev["exploited_day"],
                        ),
                    )
                for acc in normalized["acceptances"]:
                    conn.execute(
                        "INSERT INTO acceptances(deployment_id, advisory_id, from_day, until_day, day, seq, accepted_at_high_day) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (
                            acc["deployment_id"],
                            acc["advisory_id"],
                            acc["from"],
                            acc["until"],
                            acc["day"],
                            acc["seq"],
                            acc["accepted_at_high_day"],
                        ),
                    )
            else:
                for dep in normalized["deployments"]:
                    conn.execute(
                        "INSERT INTO deployment_base(deployment_id, criticality, windows, packages, last_scan_day) "
                        "VALUES (?,?,?,?,?)",
                        (
                            dep["deployment_id"],
                            dep["criticality"],
                            canonical_json(dep["windows"]),
                            canonical_json(dep["packages"]),
                            dep["last_scan_day"],
                        ),
                    )
                for adv in normalized["advisories"]:
                    conn.execute(
                        "INSERT INTO advisory_base(advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day) "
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
                for exp in normalized["exposures"]:
                    if exp["closed_day"] is None:
                        conn.execute(
                            "INSERT INTO base_exposures(deployment_id, advisory_id, ecosystem, package, version, opened_day) "
                            "VALUES (?,?,?,?,?,?)",
                            (
                                exp["deployment_id"],
                                exp["advisory_id"],
                                exp["ecosystem"],
                                exp["package"],
                                exp["version"],
                                exp["opened_day"],
                            ),
                        )
                store.set_base_day(normalized["highest_day"])
                store.set_has_base(1)
                store.set_base_seq(0)
                store.set_event_seq(0)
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
        if stage >= 3:
            expected_keys.update(
                {"min_as_of", "deployment_history", "exposure_versions"}
            )
        if stage == 4:
            expected_keys.update(
                {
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
                }
            )
        if set(data.keys()) != expected_keys:
            raise validation_error("invalid export data keys")
        if not is_int(data["highest_day"]) or data["highest_day"] < 0:
            raise validation_error("invalid highest_day")
        highest = data["highest_day"]
        if stage >= 3:
            min_as_of = data["min_as_of"]
            if not is_int(min_as_of) or min_as_of < 0 or min_as_of > highest:
                raise validation_error("invalid min_as_of")
        else:
            min_as_of = highest
        if stage == 4:
            for key in ("min_known", "min_scan_day", "base_day", "base_seq"):
                value = data[key]
                if not is_int(value) or value < 0 or value > highest:
                    raise validation_error("invalid %s" % key)
            event_seq = data["event_seq"]
            if not is_int(event_seq) or event_seq < 0:
                raise validation_error("invalid event_seq")
            if type(data["has_base"]) is not bool:
                raise validation_error("invalid has_base")

        def list_of(key):
            val = data[key]
            if not isinstance(val, list):
                raise validation_error("invalid %s" % key)
            return val

        norm = {"highest_day": highest, "min_as_of": min_as_of}
        if stage == 4:
            for key in ("min_known", "min_scan_day", "base_day", "base_seq", "event_seq"):
                norm[key] = data[key]
            norm["has_base"] = data["has_base"]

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
                adv_keys = [
                    "advisory_id",
                    "ecosystem",
                    "package",
                    "ranges",
                    "severity",
                    "likelihood",
                    "published_day",
                    "exploited_day",
                ]
                if stage == 4:
                    adv_keys += ["amended_day", "withdrawn_day"]
                check_object(item, adv_keys)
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
            amended = None
            withdrawn = None
            if stage == 4:
                amended = item["amended_day"]
                withdrawn = item["withdrawn_day"]
                if amended is not None:
                    validate_day(amended)
                if withdrawn is not None:
                    validate_day(withdrawn)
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
                    "amended_day": amended,
                    "withdrawn_day": withdrawn,
                }
            )
        norm["advisories"] = advisories

        scans = []
        for item in list_of("scans"):
            scan_keys = ["deployment_id", "day", "packages"]
            if stage == 4:
                scan_keys += ["seq", "accepted_at_high_day"]
            check_object(item, scan_keys)
            scan_seq = 0
            scan_high = highest
            if stage == 4:
                scan_seq = item["seq"]
                scan_high = item["accepted_at_high_day"]
                if not is_int(scan_seq) or scan_seq < 0:
                    raise validation_error("invalid scan seq")
                if not is_int(scan_high) or scan_high < item["day"] or scan_high > highest:
                    raise validation_error("invalid scan accepted_at_high_day")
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
                    "seq": scan_seq,
                    "accepted_at_high_day": scan_high,
                }
            )
        norm["scans"] = scans

        changes = []
        for item in list_of("changes"):
            change_keys = ["deployment_id", "day", "criticality", "windows"]
            if stage == 4:
                change_keys += ["seq", "accepted_at_high_day"]
            check_object(item, change_keys)
            change_seq = 0
            change_high = highest
            if stage == 4:
                change_seq = item["seq"]
                change_high = item["accepted_at_high_day"]
                if not is_int(change_seq) or change_seq < 0:
                    raise validation_error("invalid change seq")
                if not is_int(change_high) or change_high < item["day"] or change_high > highest:
                    raise validation_error("invalid change accepted_at_high_day")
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
                    "seq": change_seq,
                    "accepted_at_high_day": change_high,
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
            if stage != 4 and not version_in_ranges(version_key(eco, ver), adv_ranges):
                raise validation_error("exposure version outside advisory range")
            opened = validate_day(item["opened_day"])
            fix_by = validate_day(item["fix_by"])
            if stage != 4 and fix_by != opened + sla_days(adv_sev):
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

        if stage >= 3:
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
            legacy_required = stage == 3 or data["has_base"]
            if legacy_required:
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
                if stage != 4 and not version_in_ranges(version_key(exp["ecosystem"], ver), adv_ranges):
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

        if stage == 4:
            base_seq = data["base_seq"]
            event_seq = data["event_seq"]
            if base_seq > event_seq:
                raise validation_error("invalid base sequence")
            dep_base_ids = set()
            dep_bases = []
            for item in list_of("deployment_base"):
                check_object(
                    item,
                    [
                        "deployment_id",
                        "criticality",
                        "windows",
                        "packages",
                        "last_scan_day",
                    ],
                )
                dep_id = item["deployment_id"]
                if dep_id not in dep_ids or dep_id in dep_base_ids:
                    raise validation_error("invalid deployment base")
                dep_base_ids.add(dep_id)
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
                        raise validation_error("base package not released")
                    packages.append({"ecosystem": eco, "package": pkg, "version": ver})
                packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
                last_scan = item["last_scan_day"]
                if last_scan is not None:
                    validate_day(last_scan)
                    if last_scan > highest:
                        raise validation_error("invalid base last_scan_day")
                dep_bases.append(
                    {
                        "deployment_id": dep_id,
                        "criticality": crit,
                        "windows": wins,
                        "packages": packages,
                        "last_scan_day": last_scan,
                    }
                )
            norm["deployment_base"] = dep_bases

            adv_base_ids = set()
            adv_bases = []
            for item in list_of("advisory_base"):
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
                adv_id = item["advisory_id"]
                if adv_id not in adv_ids or adv_id in adv_base_ids:
                    raise validation_error("invalid advisory base")
                adv_base_ids.add(adv_id)
                eco = validate_ecosystem(item["ecosystem"])
                pkg_name = validate_package(item["package"])
                if adv_map[adv_id][0] != eco or adv_map[adv_id][1] != pkg_name:
                    raise validation_error("advisory base mismatch")
                ranges_raw, _parsed = validate_ranges(item["ranges"], eco)
                sev = validate_bool_int(item["severity"], 0, 100, "severity")
                like = validate_bool_int(item["likelihood"], 0, 1000, "likelihood")
                pub = validate_day(item["published_day"])
                exp_day = item["exploited_day"]
                if exp_day is not None:
                    validate_day(exp_day)
                adv_bases.append(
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
            norm["advisory_base"] = adv_bases

            base_exposures = []
            seen_base_exp = set()
            for item in list_of("base_exposures"):
                check_object(
                    item,
                    [
                        "deployment_id",
                        "advisory_id",
                        "ecosystem",
                        "package",
                        "version",
                        "opened_day",
                    ],
                )
                dep_id = item["deployment_id"]
                adv_id = item["advisory_id"]
                if dep_id not in dep_ids or adv_id not in adv_ids:
                    raise validation_error("invalid base exposure reference")
                eco = validate_ecosystem(item["ecosystem"])
                pkg_name = validate_package(item["package"])
                if adv_map[adv_id][0] != eco or adv_map[adv_id][1] != pkg_name:
                    raise validation_error("base exposure mismatch")
                ver = validate_version_text(item["version"], eco)
                opened = validate_day(item["opened_day"])
                if opened > highest:
                    raise validation_error("invalid base exposure day")
                key = (dep_id, adv_id)
                if key in seen_base_exp:
                    raise validation_error("duplicate base exposure")
                seen_base_exp.add(key)
                base_exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": eco,
                        "package": pkg_name,
                        "version": ver,
                        "opened_day": opened,
                    }
                )
            norm["base_exposures"] = base_exposures

            event_seqs = set()
            advisory_events = []
            for item in list_of("advisory_events"):
                check_object(
                    item,
                    [
                        "advisory_id",
                        "kind",
                        "day",
                        "seq",
                        "accepted_at_high_day",
                        "ranges",
                        "severity",
                        "exploited_day",
                    ],
                )
                adv_id = item["advisory_id"]
                if adv_id not in adv_ids:
                    raise validation_error("unknown advisory event target")
                kind = item["kind"]
                if kind not in (
                    "publish",
                    "amend",
                    "withdraw",
                    "exploit",
                ):
                    raise validation_error("invalid advisory event kind")
                day = validate_day(item["day"])
                seq = item["seq"]
                if not is_int(seq) or seq < 0 or seq > event_seq:
                    raise validation_error("invalid event seq")
                high = item["accepted_at_high_day"]
                if not is_int(high) or high < day or high > highest:
                    raise validation_error("invalid event accepted_at_high_day")
                ranges_raw = None
                if item["ranges"] is not None:
                    ranges_raw, _parsed = validate_ranges(
                        item["ranges"], adv_map[adv_id][0]
                    )
                sev = item["severity"]
                if sev is not None:
                    validate_bool_int(sev, 0, 100, "severity")
                exp_day = item["exploited_day"]
                if exp_day is not None:
                    validate_day(exp_day)
                    if exp_day > day:
                        raise validation_error("invalid exploit event day")
                if kind == "publish":
                    if ranges_raw is None or sev is None or exp_day is not None:
                        raise validation_error("invalid publish event")
                elif kind == "amend":
                    if (ranges_raw is None and sev is None) or exp_day is not None:
                        raise validation_error("invalid amend event")
                elif kind == "exploit":
                    if ranges_raw is not None or sev is not None or exp_day is None:
                        raise validation_error("invalid exploit event")
                else:
                    if ranges_raw is not None or sev is not None or exp_day is not None:
                        raise validation_error("invalid withdraw event")
                advisory_events.append(
                    {
                        "advisory_id": adv_id,
                        "kind": kind,
                        "day": day,
                        "seq": seq,
                        "accepted_at_high_day": high,
                        "ranges": ranges_raw,
                        "severity": sev,
                        "exploited_day": exp_day,
                    }
                )
                event_seqs.add(seq)
            norm["advisory_events"] = advisory_events

            acceptances = []
            for item in list_of("acceptances"):
                check_object(
                    item,
                    [
                        "deployment_id",
                        "advisory_id",
                        "from",
                        "until",
                        "day",
                        "seq",
                        "accepted_at_high_day",
                    ],
                )
                if (
                    item["deployment_id"] not in dep_ids
                    or item["advisory_id"] not in adv_ids
                ):
                    raise validation_error("invalid acceptance reference")
                start = validate_day(item["from"])
                until = validate_day(item["until"])
                day = validate_day(item["day"])
                if start != day or until < start:
                    raise validation_error("invalid acceptance bounds")
                seq = item["seq"]
                if not is_int(seq) or seq < 0 or seq > event_seq:
                    raise validation_error("invalid acceptance seq")
                high = item["accepted_at_high_day"]
                if not is_int(high) or high < day or high > highest:
                    raise validation_error("invalid acceptance accepted_at_high_day")
                if seq in event_seqs:
                    raise validation_error("duplicate event sequence")
                event_seqs.add(seq)
                acceptances.append(
                    {
                        "deployment_id": item["deployment_id"],
                        "advisory_id": item["advisory_id"],
                        "from": start,
                        "until": until,
                        "day": day,
                        "seq": seq,
                        "accepted_at_high_day": high,
                    }
                )
            norm["acceptances"] = acceptances

        plans = []
        for item in list_of("plans"):
            check_object(item, ["day", "slots", "upgrades"], ["seq"])
            validate_day(item["day"])
            validate_bool_int(item["slots"], 0, 1000, "slots")
            plan_seq = item.get("seq", 0)
            if stage == 4:
                if (
                    not is_int(plan_seq)
                    or plan_seq < 0
                    or plan_seq > event_seq
                ):
                    raise validation_error("invalid plan seq")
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
                    "seq": plan_seq,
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
