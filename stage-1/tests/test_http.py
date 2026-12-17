import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ExposureHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory(prefix="exposure-stage-1-")
        cls.port = free_port()
        cls.process = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "server.py")],
            cwd=ROOT,
            env={**os.environ, "PORT": str(cls.port), "EXPOSURE_DB": os.path.join(cls.tempdir.name, "state.sqlite3")},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        for _ in range(100):
            try:
                status, _, _ = cls.request("GET", "/health")
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        stderr = cls.process.stderr.read().decode()
        raise RuntimeError("service did not start: " + stderr)

    @classmethod
    def tearDownClass(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait()
        cls.tempdir.cleanup()

    @classmethod
    def request(cls, method, path, body=None, token=None, key=None):
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        if key:
            headers["Idempotency-Key"] = key
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=2)
        conn.request(method, path, payload, headers)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        return response.status, json.loads(raw) if raw else None, response.getheaders()

    @classmethod
    def reset(cls):
        status, body, _ = cls.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        })
        assert status == 204 and body is None

    def setUp(self):
        self.reset()

    def test_feed_scan_exposure_plan_and_summary(self):
        status, _, _ = self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed-token", "r1")
        self.assertEqual(status, 201)
        status, _, _ = self.request("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 1}, "feed-token", "r2")
        self.assertEqual(status, 201)
        advisory = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 120, "day": 2}
        status, _, _ = self.request("POST", "/advisories", advisory, "feed-token", "a1")
        self.assertEqual(status, 201)
        status, body, _ = self.request("POST", "/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scanner-token", "s1")
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"]["packages"][0]["version"], "1.0.0")
        status, body, _ = self.request("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(body["exposures"][0]["fix_by"], 33)
        status, body, _ = self.request("POST", "/plans", {"day": 7, "slots": 1}, "ops-token", "p1")
        self.assertEqual(status, 201)
        self.assertEqual(body["plan"]["upgrades"][0]["version"], "1.2.0")
        status, body, _ = self.request("GET", "/summary", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(body["open_exposures"], 1)

    def test_idempotency_replays_and_rejects_reuse(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.request("POST", "/releases", body, "feed-token", "same")
        replay = self.request("POST", "/releases", body, "feed-token", "same")
        self.assertEqual(first[:2], replay[:2])
        conflict = self.request("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "feed-token", "same")
        self.assertEqual(conflict[0], 409)

    def test_numeric_versions_and_auth_order(self):
        invalid = self.request("POST", "/releases", {"package": "libz", "version": "01.0.0", "day": 0}, "feed-token", "bad")
        self.assertEqual(invalid[0], 422)
        forbidden = self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "scanner-token", "bad2")
        self.assertEqual(forbidden[0], 403)

    def test_export_import_round_trip(self):
        self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed-token", "r1")
        status, exported, _ = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.request("POST", "/_test/reset", {"teams": [], "deployments": [], "feed_token": "f2", "scanner_token": "s2", "ops_token": "o2"})
        status, _, _ = self.request("POST", "/_test/import", exported)
        self.assertEqual(status, 204)
        status, _, _ = self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed-token", "r1")
        self.assertEqual(status, 201)


if __name__ == "__main__":
    unittest.main()
