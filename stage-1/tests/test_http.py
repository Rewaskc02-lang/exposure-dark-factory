import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class ExposureHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory(prefix="exposure-stage-1-")
        cls.port = free_port()
        cls.db_path = os.path.join(cls.tempdir.name, "state.sqlite3")
        cls.start_process()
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
    def start_process(cls):
        cls.process = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "server.py")],
            cwd=ROOT,
            env={**os.environ, "PORT": str(cls.port), "EXPOSURE_DB": cls.db_path},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    @classmethod
    def tearDownClass(cls):
        cls.stop_process()
        cls.tempdir.cleanup()

    @classmethod
    def stop_process(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait()

    @classmethod
    def kill_process(cls):
        cls.process.kill()
        cls.process.wait()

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

    def test_refusal_replay_and_invalid_import_is_atomic(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(self.request("POST", "/releases", body, "feed-token", "first")[0], 201)
        duplicate = self.request("POST", "/releases", body, "feed-token", "duplicate")
        replay = self.request("POST", "/releases", body, "feed-token", "duplicate")
        self.assertEqual(duplicate[:2], replay[:2])
        status, exported, _ = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        exported["payload"]["highest_day"] = 999
        self.assertEqual(self.request("POST", "/_test/import", exported)[0], 422)
        status, state, _ = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertIn("libz", state["payload"]["releases"])

    def test_exposure_closes_and_reopens_with_new_fix_by(self):
        self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed-token", "r0")
        self.request("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": None}], "severity": 75, "likelihood": 100, "day": 1}, "feed-token", "a1")
        self.assertEqual(self.request("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scanner-token", "s2")[0], 200)
        status, body, _ = self.request("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(body["exposures"][0]["opened_day"], 2)
        self.request("POST", "/deployments/d1/scans", {"day": 3, "packages": []}, "scanner-token", "s3")
        self.assertEqual(self.request("GET", "/exposures", token="team-token")[1]["exposures"], [])
        self.request("POST", "/deployments/d1/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scanner-token", "s4")
        status, body, _ = self.request("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(body["exposures"][0]["opened_day"], 4)
        self.assertEqual(body["exposures"][0]["fix_by"], 34)

    def test_token_rotation_preserves_identity_history(self):
        status, body, _ = self.request("POST", "/tokens", {"role": "feed", "team_id": "t1", "token": "feed-2", "day": 1}, "ops-token", "rotate")
        self.assertEqual(status, 200)
        self.assertEqual(body["token"]["team_id"], "t1")
        self.assertEqual(self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, "feed-token", "old")[0], 401)
        self.assertEqual(self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, "feed-2", "new")[0], 201)
        status, exported, _ = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(exported["payload"]["token_history"]["feed-token"], "feed")
        self.assertEqual(exported["payload"]["token_history"]["feed-2"], "feed")

    def test_concurrent_duplicate_releases_are_serialized(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        def publish(index):
            return self.request("POST", "/releases", body, "feed-token", "concurrent-" + str(index))[0]
        with ThreadPoolExecutor(max_workers=20) as executor:
            statuses = list(executor.map(publish, range(20)))
        self.assertEqual(statuses.count(201), 1)
        self.assertEqual(statuses.count(409), 19)

    def test_restart_replays_durable_idempotency_record(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(self.request("POST", "/releases", body, "feed-token", "restart-key")[0], 201)
        self.kill_process()
        self.start_process()
        for _ in range(100):
            try:
                if self.request("GET", "/health")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)
        status, _, _ = self.request("POST", "/releases", body, "feed-token", "restart-key")
        self.assertEqual(status, 201)

    @unittest.skipUnless(os.environ.get("EXPOSURE_MAX_VOLUME") == "1", "opt-in maximum-volume probe")
    def test_maximum_volume_export_import_round_trip(self):
        """Load the documented 300x600 exposure volume and round-trip its export."""
        teams = [{"team_id": "t%02d" % index, "token": "team-token-%02d" % index} for index in range(20)]
        deployments = [{"deployment_id": "d%03d" % index, "team_id": "t%02d" % (index % 20), "criticality": 3, "windows": [0]} for index in range(300)]
        status, _, _ = self.request("POST", "/_test/reset", {"teams": teams, "deployments": deployments, "feed_token": "feed-max", "scanner_token": "scanner-max", "ops_token": "ops-max"})
        self.assertEqual(status, 204)
        self.assertEqual(self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed-max", "max-release")[0], 201)
        for index in range(600):
            advisory = {"advisory_id": "A%03d" % index, "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": None}], "severity": 75, "likelihood": 100, "day": 0}
            self.assertEqual(self.request("POST", "/advisories", advisory, "feed-max", "max-advisory-%03d" % index)[0], 201)
        for index in range(300):
            scan = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
            self.assertEqual(self.request("POST", "/deployments/d%03d/scans" % index, scan, "scanner-max", "max-scan-%03d" % index)[0], 200)
        status, exported, _ = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertGreater(len(json.dumps(exported, separators=(",", ":"))), 10_000_000)
        status, _, _ = self.request("POST", "/_test/reset", {"teams": [], "deployments": [], "feed_token": "f2", "scanner_token": "s2", "ops_token": "o2"})
        self.assertEqual(status, 204)
        self.assertEqual(self.request("POST", "/_test/import", exported)[0], 204)

    def test_numeric_versions_and_auth_order(self):
        invalid = self.request("POST", "/releases", {"package": "libz", "version": "01.0.0", "day": 0}, "feed-token", "bad")
        self.assertEqual(invalid[0], 422)
        forbidden = self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "scanner-token", "bad2")
        self.assertEqual(forbidden[0], 403)

    def test_error_matrix_and_ordered_checks(self):
        self.assertEqual(self.request("GET", "/summary")[0], 401)
        self.assertEqual(self.request("GET", "/summary", token="scanner-token")[0], 403)
        self.assertEqual(self.request("GET", "/deployments/missing", token="ops-token")[0], 404)
        self.assertEqual(self.request("POST", "/releases", {"package": "libz", "version": "01.0.0", "day": 0}, "feed-token", "invalid-version")[0], 422)
        self.assertEqual(self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed-token")[0], 422)
        self.assertEqual(self.request("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scanner-token", "unknown-release")[0], 409)
        self.assertEqual(self.request("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, "feed-token", "new-release")[0], 201)
        stale = self.request("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "feed-token", "stale")
        self.assertEqual(stale[0], 409)
        self.assertEqual(stale[:2], self.request("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "feed-token", "stale")[:2])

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
