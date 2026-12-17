#!/usr/bin/env python3
"""Exposure Stage 1: a small, durable, synthetic-data HTTP service."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


PORT = int(os.environ.get("PORT", "8000"))
DB_PATH = os.environ.get("EXPOSURE_DB", os.environ.get("DB_PATH", "exposure.sqlite3"))
SIGNING_KEY = b"exposure-stage-1-verification-key-v1"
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
            elif not vulnerable and active is not None:
                active["closed_day"] = at_day


def open_exposure(state, exposure):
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
            ensure_path_id(state, deployment_id=deployment_id)
            dep = state["deployments"][deployment_id]
            if caller["kind"] == "team" and caller["team_id"] != dep["team_id"]:
                raise APIError(404, "not_found")
            allowed(caller, "ops", "team")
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
        # Implemented by subsequent units.
        raise APIError(404, "not_found")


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
    for item in body["teams"]:
        require_obj(item, {"team_id", "token"}, ("team_id", "token"))
        team_id = ident(item["team_id"], "team_id")
        team_token = token(item["token"])
        if team_id in state["teams"]:
            fail_validation("duplicate team")
        state["teams"][team_id] = {"team_id": team_id}
        state["tokens"][team_token] = {"kind": "team", "team_id": team_id}
        state["taken_tokens"][team_token] = True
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
    return state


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
    return state


def export_document(state):
    payload = json.loads(json.dumps(state))
    return {"format": "exposure-stage-1", "version": 1, "payload": payload, "signature": hmac.new(SIGNING_KEY, canonical(payload), hashlib.sha256).hexdigest()}


def run():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ExposureHandler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    run()
