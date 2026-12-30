import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from backend.app import create_app

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = TestClient(create_app(Path(self.tmp.name) / "test.sqlite3"))
    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()
    def sample(self):
        return self.client.post("/api/demo").json()
    def dashboard(self):
        return self.client.get("/api/dashboard").json()
    def test_empty(self):
        self.assertEqual(self.dashboard()["total"], 0)
    def test_demo(self):
        self.assertEqual(self.sample()["inserted"], 103)
        d = self.dashboard()
        self.assertEqual((d["total"], d["denied"], d["login_failures"], d["open_alerts"]), (103,12,7,2))
    def test_dedup(self):
        self.sample()
        self.assertEqual(self.sample()["inserted"], 0)
    def test_review_and_reopen(self):
        self.sample()
        alert = self.dashboard()["alerts"][0]
        path = "/api/alerts/" + alert["id"]
        self.assertEqual(self.client.patch(path, json={"reviewed": True}).status_code, 200)
        self.assertEqual(self.dashboard()["open_alerts"], 1)
        self.client.patch(path, json={"reviewed":False})
        self.assertEqual(self.dashboard()["open_alerts"], 2)
    def test_unknown(self):
        self.assertEqual(self.client.patch("/api/alerts/unknown",json={"reviewed":True}).status_code,404)
    def test_invalid_ip(self):
        payload = {"events":[dict(timestamp="2026-12-30T12:00:00Z",src_ip="bad-ip",dst_ip="192.0.2.2",dst_port=443,protocol="TCP",action="ALLOW")]}
        self.assertEqual(self.client.post("/api/events",json=payload).status_code,422)
        self.assertEqual(self.dashboard()["total"],0)
    def test_timezone(self):
        payload = {"events":[dict(timestamp="2026-12-30T12:00:00",src_ip="192.0.2.1",dst_ip="192.0.2.2",dst_port=443,protocol="TCP",action="ALLOW")]}
        self.assertEqual(self.client.post("/api/events",json=payload).status_code,422)
    def test_ipv6(self):
        self.sample()
        self.assertTrue(any(a["source"]=="2001:db8::42" for a in self.dashboard()["alerts"]))
    def test_timeline(self):
        self.sample()
        self.assertEqual(sum(t["allow"]+t["deny"]+t["login_failure"] for t in self.dashboard()["timeline"]),103)
    def test_empty_batch(self):
        self.assertEqual(self.client.post("/api/events",json={"events":[]}).status_code,422)

if __name__ == "__main__":
    unittest.main()
