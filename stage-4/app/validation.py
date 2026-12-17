import json
import re

from .errors import validation_error
from .versions import ECOSYSTEMS, try_version_key

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
INT_QUERY_RE = re.compile(r"^(0|[1-9][0-9]*)\Z")
AS_OF_RE = re.compile(r"^(0|[1-9][0-9]{0,18})\Z")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def is_int(value):
    return type(value) is int


def has_control_chars(value):
    return isinstance(value, str) and CONTROL_RE.search(value) is not None


def validate_token_text(value):
    if not isinstance(value, str) or value == "" or has_control_chars(value):
        raise validation_error("invalid token")
    return value


def validate_idem_key(value):
    if (
        not isinstance(value, str)
        or len(value) < 1
        or len(value) > 200
        or has_control_chars(value)
    ):
        raise validation_error("invalid Idempotency-Key")
    return value


def parse_json_body(raw):
    if raw is None:
        raise validation_error("missing body")
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise validation_error("body is not utf-8")
    else:
        text = raw
    if text == "":
        raise validation_error("empty body")

    def reject_constant(_value):
        raise ValueError("non-finite number")

    try:
        return json.loads(text, parse_constant=reject_constant)
    except (ValueError, TypeError):
        raise validation_error("malformed json")


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check_object(value, required, optional=()):
    if not isinstance(value, dict):
        raise validation_error("expected object")
    allowed = set(required) | set(optional)
    keys = set(value.keys())
    if not keys <= allowed:
        raise validation_error("unknown field")
    if not set(required) <= keys:
        raise validation_error("missing field")
    return value


def validate_id(value, what="id"):
    if not isinstance(value, str) or not ID_RE.match(value):
        raise validation_error("invalid %s" % what)
    return value


def validate_package(value):
    if not isinstance(value, str) or not PACKAGE_RE.match(value):
        raise validation_error("invalid package")
    return value


def validate_ecosystem(value):
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise validation_error("invalid ecosystem")
    return value


def validate_version(value, ecosystem="plain"):
    if not isinstance(value, str):
        raise validation_error("invalid version")
    key = try_version_key(ecosystem, value)
    if key is None:
        raise validation_error("invalid version")
    return key


def validate_version_text(value, ecosystem="plain"):
    validate_version(value, ecosystem)
    return value


def validate_day(value):
    if not is_int(value) or value < 0:
        raise validation_error("invalid day")
    return value


def validate_bool_int(value, lo, hi, what):
    if not is_int(value) or value < lo or value > hi:
        raise validation_error("invalid %s" % what)
    return value


def validate_ranges(value, ecosystem="plain"):
    if not isinstance(value, list) or len(value) < 1 or len(value) > 10:
        raise validation_error("invalid ranges")
    out = []
    parsed = []
    for item in value:
        if not isinstance(item, dict):
            raise validation_error("invalid range")
        if set(item.keys()) != {"introduced", "fixed"}:
            raise validation_error("invalid range fields")
        intro_raw = item["introduced"]
        fixed_raw = item["fixed"]
        intro = None if intro_raw is None else validate_version(intro_raw, ecosystem)
        fixed = None if fixed_raw is None else validate_version(fixed_raw, ecosystem)
        if intro is not None and fixed is not None and not intro < fixed:
            raise validation_error("invalid range bounds")
        out.append({"introduced": intro_raw, "fixed": fixed_raw})
        parsed.append((intro, fixed))
    return out, parsed


def validate_requires(value, ecosystem, package):
    if not isinstance(value, list) or len(value) > 10:
        raise validation_error("invalid requires")
    raw_out = []
    parsed_out = []
    seen = set()
    for item in value:
        check_object(item, ["package", "range"])
        target = validate_package(item["package"])
        if target == package:
            raise validation_error("package requires itself")
        if target in seen:
            raise validation_error("duplicate requirement")
        seen.add(target)
        rng = item["range"]
        check_object(rng, ["introduced", "fixed"])
        intro_raw = rng["introduced"]
        fixed_raw = rng["fixed"]
        intro = None if intro_raw is None else validate_version(intro_raw, ecosystem)
        fixed = None if fixed_raw is None else validate_version(fixed_raw, ecosystem)
        if intro is not None and fixed is not None and not intro < fixed:
            raise validation_error("invalid requirement range")
        raw_out.append(
            {
                "package": target,
                "range": {"introduced": intro_raw, "fixed": fixed_raw},
            }
        )
        parsed_out.append((target, [(intro, fixed)]))
    return raw_out, parsed_out


def validate_as_of_value(raw):
    if not isinstance(raw, str) or not AS_OF_RE.match(raw):
        raise validation_error("invalid as_of")
    return int(raw)


def validate_summary_query(query_string):
    params = parse_query_pairs(query_string)
    if set(params.keys()) - {"as_of", "known"}:
        raise validation_error("unknown query parameter")
    result = {}
    if "as_of" in params:
        result["as_of"] = validate_as_of_value(params["as_of"])
    if "known" in params:
        result["known"] = validate_as_of_value(params["known"])
    return result


def validate_deployment_query(query_string):
    params = parse_query_pairs(query_string)
    if set(params.keys()) - {"as_of"}:
        raise validation_error("unknown query parameter")
    result = {}
    if "as_of" in params:
        result["as_of"] = validate_as_of_value(params["as_of"])
    return result


def validate_windows(value):
    if not isinstance(value, list) or len(value) == 0 or len(value) > 7:
        raise validation_error("invalid windows")
    seen = set()
    out = []
    for item in value:
        if not is_int(item) or item < 0 or item > 6:
            raise validation_error("invalid windows")
        if item in seen:
            raise validation_error("duplicate window")
        seen.add(item)
        out.append(item)
    return out


def parse_query_pairs(query_string):
    if query_string == "":
        return {}
    out = {}
    for part in query_string.split("&"):
        if part == "":
            raise validation_error("invalid query")
        if "=" in part:
            key_raw, val_raw = part.split("=", 1)
        else:
            key_raw, val_raw = part, ""
        try:
            from urllib.parse import unquote_plus

            key = unquote_plus(key_raw)
            val = unquote_plus(val_raw)
        except Exception:
            raise validation_error("invalid query")
        if key in out:
            raise validation_error("duplicate query parameter")
        out[key] = val
    return out


def validate_exposures_query(query_string):
    params = parse_query_pairs(query_string)
    unknown = set(params.keys()) - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}
    if unknown:
        raise validation_error("unknown query parameter")
    result = {}
    if "ecosystem" in params:
        result["ecosystem"] = validate_ecosystem(params["ecosystem"])
    if "deployment_id" in params:
        result["deployment_id"] = validate_id(params["deployment_id"], "deployment_id")
    if "limit" in params:
        raw = params["limit"]
        if not INT_QUERY_RE.match(raw):
            raise validation_error("invalid limit")
        n = int(raw)
        if n < 1 or n > 500:
            raise validation_error("invalid limit")
        result["limit"] = n
    else:
        result["limit"] = 100
    if "after" in params:
        raw = params["after"]
        parts = raw.split("/")
        if len(parts) != 2:
            raise validation_error("invalid after")
        dep, adv = parts
        if not ID_RE.match(dep) or not ID_RE.match(adv):
            raise validation_error("invalid after")
        result["after"] = (dep, adv)
    if "as_of" in params:
        result["as_of"] = validate_as_of_value(params["as_of"])
    if "known" in params:
        result["known"] = validate_as_of_value(params["known"])
    return result


def validate_reset_body(body):
    check_object(body, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
    teams_raw = body["teams"]
    deps_raw = body["deployments"]
    if not isinstance(teams_raw, list):
        raise validation_error("invalid teams")
    if not isinstance(deps_raw, list):
        raise validation_error("invalid deployments")

    tokens_seen = set()
    data_tokens = {}
    for key in ("feed_token", "scanner_token", "ops_token"):
        val = validate_token_text(body[key])
        if val in tokens_seen:
            raise validation_error("duplicate token")
        tokens_seen.add(val)
        data_tokens[key] = val

    teams = []
    team_ids = set()
    for item in teams_raw:
        check_object(item, ["team_id", "token"])
        team_id = validate_id(item["team_id"], "team_id")
        token = validate_token_text(item["token"])
        if team_id in team_ids:
            raise validation_error("duplicate team_id")
        if token in tokens_seen:
            raise validation_error("duplicate token")
        team_ids.add(team_id)
        tokens_seen.add(token)
        teams.append({"team_id": team_id, "token": token})

    deployments = []
    dep_ids = set()
    for item in deps_raw:
        check_object(item, ["deployment_id", "team_id", "criticality", "windows"])
        dep_id = validate_id(item["deployment_id"], "deployment_id")
        if dep_id in dep_ids:
            raise validation_error("duplicate deployment_id")
        team_id = validate_id(item["team_id"], "team_id")
        if team_id not in team_ids:
            raise validation_error("unknown team")
        crit = validate_bool_int(item["criticality"], 1, 5, "criticality")
        windows = validate_windows(item["windows"])
        dep_ids.add(dep_id)
        deployments.append(
            {
                "deployment_id": dep_id,
                "team_id": team_id,
                "criticality": crit,
                "windows": windows,
            }
        )
    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": data_tokens["feed_token"],
        "scanner_token": data_tokens["scanner_token"],
        "ops_token": data_tokens["ops_token"],
    }
