#!/usr/bin/env python3
"""Exposure Stage 1: a small, durable, synthetic-data HTTP service."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


PORT = int(os.environ.get("PORT", "8000"))
DB_PATH = os.environ.get("EXPOSURE_DB", os.environ.get("DB_PATH", "exposure.sqlite3"))
KEY_FILE = os.environ.get("EXPOSURE_SIGNING_KEY_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".signing-key"))


def load_signing_key():
    """Load build/service-held signing material, never from the export itself."""
    try:
        with open(KEY_FILE, "rb") as handle:
            value = handle.read()
        if len(value) >= 32:
            return value
    except FileNotFoundError:
        pass
    value = secrets.token_bytes(32)
    parent = os.path.dirname(KEY_FILE)
    if parent:
        os.makedirs(parent, exist_ok=True)
    try:
        descriptor = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(value)
        return value
    except FileExistsError:
        with open(KEY_FILE, "rb") as handle:
            value = handle.read()
        if len(value) < 32:
            raise RuntimeError("signing key is invalid")
        return value


SIGNING_KEY = load_signing_key()
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
KEY_RE = re.compile(r"^.{1,200}$", re.DOTALL)


class Validation(Exception):
    pass


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        self.status = status
        self.code = code
        self.message = message or code.replace("_", " ")


def fail_validation(message="validation failed"):
    raise APIError(422, "validation_failed", message)


def require_obj(value, allowed=None, required=()):
    if not isinstance(value, dict):
        fail_validation("body must be an object")
    if allowed is not None and set(value) - set(allowed):
        fail_validation("unknown field")
    missing = [key for key in required if key not in value]
    if missing:
        fail_validation("missing field")
    return value


def string(value, label, nonempty=True):
    if not isinstance(value, str) or (nonempty and not value):
        fail_validation(f"invalid {label}")
    return value


def integer(value, label, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        fail_validation(f"invalid {label}")
    if minimum is not None and value < minimum:
        fail_validation(f"invalid {label}")
    if maximum is not None and value > maximum:
        fail_validation(f"invalid {label}")
    return value


def ident(value, label="id"):
    string(value, label)
    if not ID_RE.fullmatch(value):
        fail_validation(f"invalid {label}")
    return value


def package_name(value):
    string(value, "package")
    if not NAME_RE.fullmatch(value):
        fail_validation("invalid package")
    return value


def token(value):
    return string(value, "token")


def day(value):
    return integer(value, "day", 0)


def version(value):
    string(value, "version")
    match = VERSION_RE.fullmatch(value)
    if not match:
        fail_validation("invalid version")
    return value


def version_tuple(value):
    return tuple(int(part) for part in value.split("."))


def windows(value):
    if not isinstance(value, list) or not value:
        fail_validation("invalid windows")
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 6 for v in value):
        fail_validation("invalid windows")
    if len(set(value)) != len(value):
        fail_validation("invalid windows")
    return sorted(value)


def packages(value, allow_empty=True):
    if not isinstance(value, list) or (not allow_empty and not value):
        fail_validation("invalid packages")
    result = []
    seen = set()
    for item in value:
        require_obj(item, {"package", "version"}, ("package", "version"))
        package = package_name(item["package"])
        ver = version(item["version"])
        if package in seen:
            fail_validation("duplicate package")
        seen.add(package)
        result.append({"package": package, "version": ver})
    return sorted(result, key=lambda item: item["package"])


def ranges(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        fail_validation("invalid ranges")
    result = []
    for item in value:
        require_obj(item, {"introduced", "fixed"}, ("introduced", "fixed"))
        introduced = None if item["introduced"] is None else version(item["introduced"])
        fixed = None if item["fixed"] is None else version(item["fixed"])
        if introduced is not None and fixed is not None and version_tuple(introduced) >= version_tuple(fixed):
            fail_validation("invalid range")
        result.append({"introduced": introduced, "fixed": fixed})
    return result


def in_ranges(ver, advisory_ranges):
    current = version_tuple(ver)
    for item in advisory_ranges:
        introduced = item["introduced"]
        fixed = item["fixed"]
        if (introduced is None or current >= version_tuple(introduced)) and (fixed is None or current < version_tuple(fixed)):
            return True
    return False


def fix_offset(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()


def json_error(error):
    return {"error": {"code": error.code, "message": error.message}}


def empty_state():
    return {
        "schema": 1,
        "highest_day": 0,
        "teams": {},
        "deployments": {},
        "tokens": {},
        "taken_tokens": {},
        "token_history": {},
        "identities": {},
        "releases": {},
        "advisories": {},
        "exposures": [],
        "plans": {},
        "idempotency": {},
    }


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)")
        row = self.conn.execute("SELECT payload FROM state WHERE id=1").fetchone()
        if row is None:
            self.conn.execute("INSERT INTO state(id,payload) VALUES(1,?)", (json.dumps(empty_state()),))

    def load(self):
        row = self.conn.execute("SELECT payload FROM state WHERE id=1").fetchone()
        return json.loads(row[0])

    def save(self, state):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("UPDATE state SET payload=? WHERE id=1", (json.dumps(state, separators=(",", ":")),))
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def replace(self, state):
        self.save(state)


STORE = Store(DB_PATH)


def caller_key(identity):
    return identity


def active_caller(state, auth):
    if not auth or not auth.startswith("Bearer "):
        raise APIError(401, "unauthenticated")
    token_value = auth[7:]
    caller = state["tokens"].get(token_value)
    if caller is None:
        raise APIError(401, "unauthenticated")
    return caller


def allowed(caller, *kinds):
    if caller["kind"] not in kinds:
        raise APIError(403, "forbidden")


def caller_id(caller):
    return caller["kind"] if caller["kind"] != "team" else "team:" + caller["team_id"]


def identity_record(caller):
    record = {"kind": caller["kind"]}
    if caller["kind"] == "team":
        record["team_id"] = caller["team_id"]
    return record


def register_identity(state, caller):
    state["identities"][caller_id(caller)] = identity_record(caller)


def ensure_path_id(state, deployment_id=None, advisory_id=None):
    if deployment_id is not None:
        ident(deployment_id, "deployment_id")
        if deployment_id not in state["deployments"]:
            raise APIError(404, "not_found")
    if advisory_id is not None:
        ident(advisory_id, "advisory_id")
        if advisory_id not in state["advisories"]:
            raise APIError(404, "not_found")


def deployment_effective(dep, at_day):
    criticality = dep["criticality"]
    win = dep["windows"]
    for change in sorted(dep.get("changes", []), key=lambda item: item["day"]):
        if change["day"] <= at_day:
            criticality = change.get("criticality", criticality)
            win = change.get("windows", win)
    return criticality, win


def refresh_exposures(state, at_day):
    """Reconcile current package/advisory truth, preserving episode history."""
    for dep_id, dep in state["deployments"].items():
        running = {item["package"]: item["version"] for item in dep.get("packages", [])}
        for advisory_id, advisory in state["advisories"].items():
            active = None
            for exposure in reversed(state["exposures"]):
                if exposure["deployment_id"] == dep_id and exposure["advisory_id"] == advisory_id and exposure.get("closed_day") is None:
                    active = exposure
                    break
            current_version = running.get(advisory["package"])
            vulnerable = current_version is not None and in_ranges(current_version, advisory["ranges"])
            if vulnerable and active is None:
                exposure = {
                    "deployment_id": dep_id,
                    "advisory_id": advisory_id,
                    "package": advisory["package"],
                    "version": current_version,
                    "opened_day": at_day,
                    "fix_by": at_day + fix_offset(advisory["severity"]),
                    "closed_day": None,
                }
                state["exposures"].append(exposure)
            elif vulnerable and active is not None:
                # The episode remains open while the advisory condition holds;
                # expose the deployment's latest vulnerable version without
                # changing its original opened/fix-by dates.
                active["version"] = current_version
            elif not vulnerable and active is not None:
                active["closed_day"] = at_day


def open_exposure(exposure):
    return exposure.get("closed_day") is None


def exposure_view(state, exposure, at_day):
    advisory = state["advisories"][exposure["advisory_id"]]
    dep = state["deployments"][exposure["deployment_id"]]
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= at_day
    overdue = at_day > exposure["fix_by"]
    return {
        "deployment_id": exposure["deployment_id"],
        "advisory_id": exposure["advisory_id"],
        "package": exposure["package"],
        "version": exposure["version"],
        "opened_day": exposure["opened_day"],
        "fix_by": exposure["fix_by"],
        "exploited": exploited,
        "overdue": overdue,
    }


def current_exposures(state, at_day):
    values = [exposure_view(state, item, at_day) for item in state["exposures"] if open_exposure(item)]
    values.sort(key=lambda item: (item["deployment_id"], item["advisory_id"]))
    return values


def deployment_view(dep):
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": dep["windows"],
        "packages": dep.get("packages", []),
        "last_scan_day": dep.get("last_scan_day"),
    }


class ExposureHandler(BaseHTTPRequestHandler):
    server_version = "ExposureStage1/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def send_json(self, status, value=None, headers=None):
        data = b"" if value is None else canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            fail_validation("invalid body")
        if length < 0 or length > 10_000_000:
            fail_validation("invalid body")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")), raw
        except (UnicodeDecodeError, json.JSONDecodeError):
            fail_validation("invalid body")

    def auth(self, state):
        return active_caller(state, self.headers.get("Authorization"))

    def do_GET(self):
        try:
            path = urlsplit(self.path)
            if path.path == "/health":
                self.send_json(200, {"status": "ok"})
                return
            with STORE.lock:
                state = STORE.load()
                self.route_get(state, path)
        except APIError as error:
            self.send_json(error.status, json_error(error))
        except Exception:
            self.send_json(500, json_error(APIError(500, "internal_error")))

    def do_POST(self):
        try:
            path = urlsplit(self.path)
            if path.path == "/_test/reset":
                body, _ = self.read_body()
                with STORE.lock:
                    state = validate_reset(body)
                    STORE.replace(state)
                self.send_json(204)
                return
            if path.path == "/_test/import":
                body, _ = self.read_body()
                with STORE.lock:
                    state = verify_import(body)
                    STORE.replace(state)
                self.send_json(204)
                return
            with STORE.lock:
                state = STORE.load()
                self.route_post(state, path)
        except APIError as error:
            self.send_json(error.status, json_error(error))
        except Exception:
            self.send_json(500, json_error(APIError(500, "internal_error")))

    def route_get(self, state, path):
        if path.path == "/_test/export":
            self.send_json(200, export_document(state))
            return
        caller = self.auth(state)
        if path.path == "/summary":
            allowed(caller, "ops")
            values = current_exposures(state, state["highest_day"])
            risk = 0
            for item in values:
                dep = state["deployments"][item["deployment_id"]]
                advisory = state["advisories"][item["advisory_id"]]
                criticality, _ = deployment_effective(dep, state["highest_day"])
                risk += criticality * advisory["severity"] * (10 if item["exploited"] else 1) * (5 if item["overdue"] else 1)
            self.send_json(200, {"day": state["highest_day"], "open_exposures": len(values), "overdue": sum(1 for i in values if i["overdue"]), "exploited_open": sum(1 for i in values if i["exploited"]), "risk": risk})
            return
        match = re.fullmatch(r"/advisories/([^/]+)", path.path)
        if match:
            advisory_id = match.group(1)
            allowed(caller, "ops")
            ensure_path_id(state, advisory_id=advisory_id)
            self.send_json(200, {"advisory": state["advisories"][advisory_id]})
            return
        match = re.fullmatch(r"/deployments/([^/]+)", path.path)
        if match:
            deployment_id = match.group(1)
            allowed(caller, "ops", "team")
            ensure_path_id(state, deployment_id=deployment_id)
            dep = state["deployments"][deployment_id]
            if caller["kind"] == "team" and caller["team_id"] != dep["team_id"]:
                raise APIError(404, "not_found")
            self.send_json(200, {"deployment": deployment_view(dep)})
            return
        if path.path == "/exposures":
            allowed(caller, "ops", "team")
            params = parse_qs(path.query, keep_blank_values=True)
            deployment_filter = params.get("deployment_id", [None])[0]
            if deployment_filter is not None:
                ensure_path_id(state, deployment_id=deployment_filter)
                if caller["kind"] == "team" and state["deployments"][deployment_filter]["team_id"] != caller["team_id"]:
                    raise APIError(404, "not_found")
            try:
                limit = int(params.get("limit", ["100"])[0])
            except ValueError:
                fail_validation("invalid limit")
            if not 1 <= limit <= 500:
                fail_validation("invalid limit")
            after = params.get("after", [None])[0]
            if after is not None:
                parts = after.split("/")
                if len(parts) != 2 or not all(ID_RE.fullmatch(part or "") for part in parts):
                    fail_validation("invalid after")
            values = current_exposures(state, state["highest_day"])
            if caller["kind"] == "team":
                values = [i for i in values if state["deployments"][i["deployment_id"]]["team_id"] == caller["team_id"]]
            if deployment_filter is not None:
                values = [i for i in values if i["deployment_id"] == deployment_filter]
            if after is not None:
                values = [i for i in values if (i["deployment_id"], i["advisory_id"]) > tuple(after.split("/"))]
            page = values[:limit]
            self.send_json(200, {"exposures": page, "has_more": len(values) > limit})
            return
        raise APIError(404, "not_found")

    def route_post(self, state, path):
        caller = self.auth(state)
        path_text = path.path
        deployment_id = None
        advisory_id = None
        if path_text.startswith("/deployments/"):
            match = re.fullmatch(r"/deployments/([^/]+)/(scans|changes)", path_text)
            if not match:
                raise APIError(404, "not_found")
            deployment_id = match.group(1)
            allowed(caller, "scanner" if match.group(2) == "scans" else "ops")
            ensure_path_id(state, deployment_id=deployment_id)
        elif path_text.startswith("/advisories/"):
            match = re.fullmatch(r"/advisories/([^/]+)/(exploited)", path_text)
            if not match:
                raise APIError(404, "not_found")
            advisory_id = match.group(1)
            allowed(caller, "feed")
            ensure_path_id(state, advisory_id=advisory_id)
        body, _raw = self.read_body()

        if path_text == "/tokens":
            allowed(caller, "ops")
            parsed = parse_token_request(body)
            return self.mutate(state, caller, path_text, body, parsed["day"], lambda: rotate_token(state, parsed))
        if path_text == "/releases":
            allowed(caller, "feed")
            parsed = parse_release(body)
            return self.mutate(state, caller, path_text, body, parsed["day"], lambda: publish_release(state, parsed))
        if path_text == "/advisories":
            allowed(caller, "feed")
            parsed = parse_advisory(body)
            return self.mutate(state, caller, path_text, body, parsed["day"], lambda: publish_advisory(state, parsed))
        if path_text == "/plans":
            allowed(caller, "ops")
            parsed = parse_plan(body)
            return self.mutate(state, caller, path_text, body, parsed["day"], lambda: create_plan(state, parsed))
        if path_text.endswith("/exploited"):
            parsed = parse_day_body(body)
            return self.mutate(state, caller, path_text, body, parsed, lambda: flag_exploited(state, advisory_id, parsed))
        if path_text.endswith("/scans"):
            parsed = parse_scan(body)
            return self.mutate(state, caller, path_text, body, parsed["day"], lambda: record_scan(state, deployment_id, parsed))
        if path_text.endswith("/changes"):
            parsed = parse_change(body)
            return self.mutate(state, caller, path_text, body, parsed["day"], lambda: change_deployment(state, deployment_id, parsed))
        raise APIError(404, "not_found")

    def mutate(self, state, caller, path_text, body, request_day, operation):
        key_value = self.headers.get("Idempotency-Key")
        if key_value is None or not KEY_RE.fullmatch(key_value):
            fail_validation("invalid idempotency key")
        identity = caller_id(caller)
        records = state["idempotency"].setdefault(identity, {})
        fingerprint = canonical({"path": path_text, "body": body}).decode("utf-8")
        previous = records.get(key_value)
        if previous is not None:
            if previous["fingerprint"] != fingerprint:
                raise APIError(409, "idempotency_key_reuse")
            self.send_json(previous["status"], previous["body"])
            return
        try:
            if state["highest_day"] > request_day:
                raise APIError(409, "stale_time")
            status, response = operation()
            if status in (200, 201):
                state["highest_day"] = max(state["highest_day"], request_day)
            records[key_value] = {"fingerprint": fingerprint, "status": status, "body": response}
            STORE.save(state)
            self.send_json(status, response)
        except APIError as error:
            response = json_error(error)
            records[key_value] = {"fingerprint": fingerprint, "status": error.status, "body": response}
            STORE.save(state)
            self.send_json(error.status, response)


def validate_reset(body):
    require_obj(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    state = empty_state()
    feed_token = token(body["feed_token"])
    scanner_token = token(body["scanner_token"])
    ops_token = token(body["ops_token"])
    if len({feed_token, scanner_token, ops_token}) != 3:
        fail_validation("tokens must be unique")
    if not isinstance(body["teams"], list):
        fail_validation("invalid teams")
    team_tokens = set()
    for item in body["teams"]:
        require_obj(item, {"team_id", "token"}, ("team_id", "token"))
        team_id = ident(item["team_id"], "team_id")
        team_token = token(item["token"])
        if team_token in team_tokens or team_token in {feed_token, scanner_token, ops_token}:
            fail_validation("tokens must be unique")
        team_tokens.add(team_token)
        if team_id in state["teams"]:
            fail_validation("duplicate team")
        state["teams"][team_id] = {"team_id": team_id}
        caller = {"kind": "team", "team_id": team_id}
        state["tokens"][team_token] = caller
        state["taken_tokens"][team_token] = True
        state["token_history"][team_token] = caller_id(caller)
        register_identity(state, caller)
    if not isinstance(body["deployments"], list):
        fail_validation("invalid deployments")
    for item in body["deployments"]:
        require_obj(item, {"deployment_id", "team_id", "criticality", "windows"}, ("deployment_id", "team_id", "criticality", "windows"))
        dep_id = ident(item["deployment_id"], "deployment_id")
        team_id = ident(item["team_id"], "team_id")
        if dep_id in state["deployments"] or team_id not in state["teams"]:
            fail_validation("invalid deployment")
        state["deployments"][dep_id] = {"deployment_id": dep_id, "team_id": team_id, "criticality": integer(item["criticality"], "criticality", 1, 5), "windows": windows(item["windows"]), "packages": [], "last_scan_day": None, "changes": []}
    for value, caller in ((feed_token, {"kind": "feed"}), (scanner_token, {"kind": "scanner"}), (ops_token, {"kind": "ops"})):
        state["tokens"][value] = caller
        state["taken_tokens"][value] = True
        state["token_history"][value] = caller_id(caller)
        register_identity(state, caller)
    return state


def parse_day_body(body):
    require_obj(body, {"day"}, ("day",))
    return day(body["day"])


def parse_release(body):
    require_obj(body, {"package", "version", "day"}, ("package", "version", "day"))
    return {"package": package_name(body["package"]), "version": version(body["version"]), "day": day(body["day"])}


def parse_advisory(body):
    require_obj(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    return {"advisory_id": ident(body["advisory_id"], "advisory_id"), "package": package_name(body["package"]), "ranges": ranges(body["ranges"]), "severity": integer(body["severity"], "severity", 0, 100), "likelihood": integer(body["likelihood"], "likelihood", 0, 1000), "day": day(body["day"])}


def parse_scan(body):
    require_obj(body, {"day", "packages"}, ("day", "packages"))
    return {"day": day(body["day"]), "packages": packages(body["packages"])}


def parse_change(body):
    require_obj(body, {"day", "criticality", "windows"}, ("day",))
    if "criticality" not in body and "windows" not in body:
        fail_validation("change needs a field")
    result = {"day": day(body["day"])}
    if "criticality" in body:
        result["criticality"] = integer(body["criticality"], "criticality", 1, 5)
    if "windows" in body:
        result["windows"] = windows(body["windows"])
    return result


def parse_plan(body):
    require_obj(body, {"day", "slots"}, ("day", "slots"))
    return {"day": day(body["day"]), "slots": integer(body["slots"], "slots", 0, 1000)}


def parse_token_request(body):
    # The canonical form is role/token/day/team_id for a team.  The feed and
    # scanner aliases are accepted because the brief names those caller forms.
    require_obj(body, {"role", "token", "day", "team_id", "feed", "scanner"}, ("day",))
    present = [key for key in ("role", "feed", "scanner") if key in body]
    if len(present) != 1:
        fail_validation("exactly one token role is required")
    role_key = present[0]
    if role_key == "role":
        role = string(body["role"], "role")
        if role not in ("feed", "scanner", "team"):
            fail_validation("invalid role")
        new_token = token(body.get("token"))
    else:
        role = role_key
        new_token = token(body[role_key])
        if "token" in body:
            fail_validation("unknown token field")
    team_id = body.get("team_id")
    if role == "team":
        if team_id is None:
            fail_validation("missing team_id")
        team_id = ident(team_id, "team_id")
    elif team_id is not None:
        team_id = ident(team_id, "team_id")
    return {"role": role, "token": new_token, "team_id": team_id, "day": day(body["day"])}


def _token_response(parsed):
    return {"token": {"team_id": parsed["team_id"], "day": parsed["day"]}}


def _caller_for_role(parsed):
    if parsed["role"] == "team":
        return {"kind": "team", "team_id": parsed["team_id"]}
    return {"kind": parsed["role"]}


def _record_for_exposure(state, dep_id, advisory_id):
    for item in reversed(state["exposures"]):
        if item["deployment_id"] == dep_id and item["advisory_id"] == advisory_id and item.get("closed_day") is None:
            return item
    return None


def _release_versions(state, package):
    return sorted(state["releases"].get(package, {}), key=version_tuple)


def _weight(state, exposure, at_day):
    advisory = state["advisories"][exposure["advisory_id"]]
    dep = state["deployments"][exposure["deployment_id"]]
    criticality, _ = deployment_effective(dep, at_day)
    exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= at_day
    overdue = at_day > exposure["fix_by"]
    return criticality * advisory["severity"] * (10 if exploited else 1) * (5 if overdue else 1)


def _outside_all_ranges(ver, advisory_ranges):
    return not in_ranges(ver, advisory_ranges)


def _plan_payload(state, parsed):
    at_day = parsed["day"]
    if parsed["slots"] == 0:
        return {"day": at_day, "slots": 0, "upgrades": []}
    candidates = []
    for exposure in state["exposures"]:
        if not open_exposure(exposure):
            continue
        dep = state["deployments"][exposure["deployment_id"]]
        _, dep_windows = deployment_effective(dep, at_day)
        if at_day % 7 not in dep_windows:
            continue
        advisory = state["advisories"][exposure["advisory_id"]]
        versions = [v for v in _release_versions(state, exposure["package"]) if version_tuple(v) > version_tuple(exposure["version"]) and _outside_all_ranges(v, advisory["ranges"])]
        if not versions:
            continue
        candidates.append((-_weight(state, exposure, at_day), exposure["deployment_id"], exposure["advisory_id"], versions[0]))
    candidates.sort()
    upgrades = []
    used = set()
    for _weight_value, dep_id, advisory_id, selected in candidates:
        package = state["advisories"][advisory_id]["package"]
        if (dep_id, package) in used:
            continue
        used.add((dep_id, package))
        upgrades.append({"deployment_id": dep_id, "package": package, "version": selected})
        if len(upgrades) >= parsed["slots"]:
            break
    return {"day": at_day, "slots": parsed["slots"], "upgrades": upgrades}


def _mutating_result(status, value):
    return status, value


def _publish_release(state, parsed):
    versions = state["releases"].setdefault(parsed["package"], {})
    if parsed["version"] in versions:
        raise APIError(409, "already_released")
    versions[parsed["version"]] = parsed["day"]
    value = {"release": {"package": parsed["package"], "version": parsed["version"], "day": parsed["day"]}}
    return _mutating_result(201, value)


def _publish_advisory(state, parsed):
    advisory_id = parsed["advisory_id"]
    if advisory_id in state["advisories"]:
        raise APIError(409, "already_exists")
    value = {"advisory_id": advisory_id, "package": parsed["package"], "ranges": parsed["ranges"], "severity": parsed["severity"], "likelihood": parsed["likelihood"], "published_day": parsed["day"], "exploited_day": None}
    state["advisories"][advisory_id] = value
    refresh_exposures(state, parsed["day"])
    return _mutating_result(201, {"advisory": value})


def _flag_exploited(state, advisory_id, at_day):
    advisory = state["advisories"][advisory_id]
    if advisory["exploited_day"] is not None:
        raise APIError(409, "already_exploited")
    advisory["exploited_day"] = at_day
    return _mutating_result(200, {"advisory": advisory})


def _record_scan(state, deployment_id, parsed):
    for item in parsed["packages"]:
        if item["package"] not in state["releases"] or item["version"] not in state["releases"][item["package"]]:
            raise APIError(409, "unknown_release")
    dep = state["deployments"][deployment_id]
    dep["packages"] = parsed["packages"]
    dep["last_scan_day"] = parsed["day"]
    refresh_exposures(state, parsed["day"])
    return _mutating_result(200, {"deployment": deployment_view(dep)})


def _change_deployment(state, deployment_id, parsed):
    dep = state["deployments"][deployment_id]
    change = {"day": parsed["day"]}
    if "criticality" in parsed:
        change["criticality"] = parsed["criticality"]
        dep["criticality"] = parsed["criticality"]
    if "windows" in parsed:
        change["windows"] = parsed["windows"]
        dep["windows"] = parsed["windows"]
    dep.setdefault("changes", []).append(change)
    return _mutating_result(200, {"deployment": deployment_view(dep)})


def _create_plan(state, parsed):
    key = str(parsed["day"])
    if key in state["plans"]:
        raise APIError(409, "already_planned")
    plan = _plan_payload(state, parsed)
    state["plans"][key] = plan
    return _mutating_result(201, {"plan": plan})


def _rotate_token(state, parsed):
    team_id = parsed["team_id"]
    if team_id is not None and team_id not in state["teams"]:
        raise APIError(404, "not_found")
    if parsed["token"] in state["taken_tokens"]:
        raise APIError(409, "token_taken")
    role_caller = _caller_for_role(parsed)
    identity = caller_id(role_caller)
    register_identity(state, role_caller)
    old_tokens = [value for value, caller in state["tokens"].items() if caller_id(caller) == identity]
    for old in old_tokens:
        del state["tokens"][old]
        state["taken_tokens"][old] = True
    state["tokens"][parsed["token"]] = role_caller
    state["taken_tokens"][parsed["token"]] = True
    state["token_history"][parsed["token"]] = identity
    return _mutating_result(200, _token_response(parsed))


# Keep endpoint callbacks as short, independently testable functions.
publish_release = _publish_release
publish_advisory = _publish_advisory
flag_exploited = _flag_exploited
record_scan = _record_scan
change_deployment = _change_deployment
create_plan = _create_plan
rotate_token = _rotate_token


def verify_import(body):
    require_obj(body, {"format", "version", "payload", "signature"}, ("format", "version", "payload", "signature"))
    if body["format"] != "exposure-stage-1" or body["version"] != 1 or not isinstance(body["signature"], str):
        fail_validation("invalid import")
    expected = hmac.new(SIGNING_KEY, canonical(body["payload"]), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, body["signature"]):
        fail_validation("invalid import")
    state = body["payload"]
    if not isinstance(state, dict) or state.get("schema") != 1:
        fail_validation("invalid import")
    # Validate the envelope's state by requiring all durable top-level collections.
    required = set(empty_state())
    if set(state) != required or not isinstance(state.get("highest_day"), int) or state["highest_day"] < 0:
        fail_validation("invalid import")
    validate_state(state)
    return state


def validate_state(state):
    """Validate persisted state before an import can replace live state."""
    if not all(isinstance(state[key], (dict, list)) for key in ("teams", "deployments", "tokens", "taken_tokens", "token_history", "identities", "releases", "advisories", "exposures", "plans", "idempotency")):
        fail_validation("invalid import")
    for team_id, team in state["teams"].items():
        if not isinstance(team_id, str) or not isinstance(team, dict) or team.get("team_id") != team_id:
            fail_validation("invalid import")
    for dep_id, dep in state["deployments"].items():
        if not isinstance(dep, dict) or dep.get("deployment_id") != dep_id:
            fail_validation("invalid import")
        ident(dep_id, "deployment_id")
        if dep.get("team_id") not in state["teams"]:
            fail_validation("invalid import")
        integer(dep.get("criticality"), "criticality", 1, 5)
        windows(dep.get("windows"))
        packages(dep.get("packages", []))
        if dep.get("last_scan_day") is not None:
            day(dep["last_scan_day"])
        if not isinstance(dep.get("changes", []), list):
            fail_validation("invalid import")
        for change in dep.get("changes", []):
            require_obj(change, {"day", "criticality", "windows"}, ("day",))
            day(change["day"])
            if "criticality" in change:
                integer(change["criticality"], "criticality", 1, 5)
            if "windows" in change:
                windows(change["windows"])
    expected_identities = {"feed": {"kind": "feed"}, "scanner": {"kind": "scanner"}, "ops": {"kind": "ops"}}
    for team_id in state["teams"]:
        expected_identities["team:" + team_id] = {"kind": "team", "team_id": team_id}
    if set(state["identities"]) != set(expected_identities):
        fail_validation("invalid import")
    for identity, record in state["identities"].items():
        if record != expected_identities[identity]:
            fail_validation("invalid import")
    if not all(isinstance(value, bool) and value for value in state["taken_tokens"].values()):
        fail_validation("invalid import")
    if set(state["token_history"]) != set(state["taken_tokens"]):
        fail_validation("invalid import")
    for token_value, identity in state["token_history"].items():
        token(token_value)
        if identity not in state["identities"]:
            fail_validation("invalid import")
    active_identities = {}
    for token_value, caller in state["tokens"].items():
        token(token_value)
        if token_value not in state["taken_tokens"] or token_value not in state["token_history"]:
            fail_validation("invalid import")
        if not isinstance(caller, dict) or caller.get("kind") not in ("feed", "scanner", "ops", "team"):
            fail_validation("invalid import")
        if caller["kind"] == "team" and caller.get("team_id") not in state["teams"]:
            fail_validation("invalid import")
        identity = caller_id(caller)
        if identity not in state["identities"] or state["token_history"][token_value] != identity:
            fail_validation("invalid import")
        if identity in active_identities:
            fail_validation("invalid import")
        active_identities[identity] = token_value
    for package, versions in state["releases"].items():
        package_name(package)
        if not isinstance(versions, dict):
            fail_validation("invalid import")
        for release_version, release_day in versions.items():
            version(release_version)
            day(release_day)
    for advisory_id, advisory in state["advisories"].items():
        if not isinstance(advisory, dict) or advisory.get("advisory_id") != advisory_id:
            fail_validation("invalid import")
        ident(advisory_id, "advisory_id")
        package_name(advisory.get("package"))
        ranges(advisory.get("ranges"))
        integer(advisory.get("severity"), "severity", 0, 100)
        integer(advisory.get("likelihood"), "likelihood", 0, 1000)
        day(advisory.get("published_day"))
        if advisory.get("exploited_day") is not None:
            day(advisory["exploited_day"])
    open_pairs = set()
    previous_by_pair = {}
    for exposure in state["exposures"]:
        require_obj(exposure, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "closed_day"}, ("deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "closed_day"))
        if exposure["deployment_id"] not in state["deployments"] or exposure["advisory_id"] not in state["advisories"]:
            fail_validation("invalid import")
        advisory = state["advisories"][exposure["advisory_id"]]
        if exposure["package"] != advisory["package"]:
            fail_validation("invalid import")
        package_name(exposure["package"]); version(exposure["version"]); day(exposure["opened_day"]); day(exposure["fix_by"])
        if exposure["package"] not in state["releases"] or exposure["version"] not in state["releases"][exposure["package"]]:
            fail_validation("invalid import")
        if exposure["fix_by"] != exposure["opened_day"] + fix_offset(advisory["severity"]):
            fail_validation("invalid import")
        if exposure["closed_day"] is not None:
            day(exposure["closed_day"])
            if exposure["closed_day"] < exposure["opened_day"]:
                fail_validation("invalid import")
        pair = (exposure["deployment_id"], exposure["advisory_id"])
        if exposure["closed_day"] is None:
            if pair in open_pairs:
                fail_validation("invalid import")
            open_pairs.add(pair)
        if pair in previous_by_pair and previous_by_pair[pair] > exposure["opened_day"]:
            fail_validation("invalid import")
        previous_by_pair[pair] = exposure["closed_day"] if exposure["closed_day"] is not None else exposure["opened_day"]
    for plan_day, plan in state["plans"].items():
        if not str(plan_day).isdigit() or not isinstance(plan, dict) or str(plan.get("day")) != str(plan_day):
            fail_validation("invalid import")
        day(plan.get("day")); integer(plan.get("slots"), "slots", 0, 1000)
        if not isinstance(plan.get("upgrades"), list):
            fail_validation("invalid import")
        if len(plan["upgrades"]) > plan["slots"]:
            fail_validation("invalid import")
        upgrade_keys = set()
        for upgrade in plan["upgrades"]:
            require_obj(upgrade, {"deployment_id", "package", "version"}, ("deployment_id", "package", "version"))
            if upgrade["deployment_id"] not in state["deployments"]:
                fail_validation("invalid import")
            package_name(upgrade["package"]); version(upgrade["version"])
            if upgrade["package"] not in state["releases"] or upgrade["version"] not in state["releases"][upgrade["package"]]:
                fail_validation("invalid import")
            key = (upgrade["deployment_id"], upgrade["package"])
            if key in upgrade_keys:
                fail_validation("invalid import")
            upgrade_keys.add(key)
    for identity, records in state["idempotency"].items():
        if not isinstance(identity, str) or identity not in state["identities"] or not isinstance(records, dict):
            fail_validation("invalid import")
        for key_value, record in records.items():
            if not KEY_RE.fullmatch(key_value) or not isinstance(record, dict) or not isinstance(record.get("fingerprint"), str) or not isinstance(record.get("status"), int) or not 100 <= record["status"] <= 599 or "body" not in record:
                fail_validation("invalid import")
            try:
                fingerprint = json.loads(record["fingerprint"])
            except (TypeError, json.JSONDecodeError):
                fail_validation("invalid import")
            if not isinstance(fingerprint, dict) or set(fingerprint) != {"body", "path"} or not isinstance(fingerprint["path"], str) or not isinstance(fingerprint["body"], dict):
                fail_validation("invalid import")


def export_document(state):
    payload = json.loads(json.dumps(state))
    return {"format": "exposure-stage-1", "version": 1, "payload": payload, "signature": hmac.new(SIGNING_KEY, canonical(payload), hashlib.sha256).hexdigest()}


def run():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ExposureHandler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    run()
