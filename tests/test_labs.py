"""Test otomatis access-control-lab-v2 (stdlib unittest, tanpa dependensi).

Untuk setiap lab: eksploit berhasil di mode rentan, ditolak di mode fixed,
dan akses sah tetap berhasil. Ditambah pengecekan loopback & tanpa URL eksternal.
"""

import http.client
import json
import os
import re
import sys
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["LAB_QUIET"] = "1"

import server  # noqa: E402


class LabServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server("127.0.0.1", 0)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.req("POST", "/api/reset", body={})

    def req(self, method, path, user=None, mode=None, body=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if user:
            headers["X-Lab-User"] = user
        if mode:
            headers["X-Lab-Mode"] = mode
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        raw = r.read().decode()
        event = r.getheader("X-Lab-Event")
        ctype = r.getheader("Content-Type") or ""
        conn.close()
        parsed = json.loads(raw) if ctype.startswith("application/json") else raw
        return r.status, parsed, event

    # ---------------- Lab 1 ----------------
    def test_lab1_vulnerable_exploit(self):
        st, body, ev = self.req("GET", "/api/lab1/documents/101", "bob", "vulnerable")
        self.assertEqual(st, 200)
        self.assertIn("FLAG{idor-profil-alice}", body["body"])
        self.assertEqual(ev, "exploit")

    def test_lab1_fixed_denied(self):
        st, body, ev = self.req("GET", "/api/lab1/documents/101", "bob", "fixed")
        self.assertEqual(st, 404)
        self.assertNotIn("FLAG", json.dumps(body))
        self.assertEqual(ev, "blocked")

    def test_lab1_legit_owner(self):
        for mode in server.MODES:
            st, body, ev = self.req("GET", "/api/lab1/documents/101", "alice", mode)
            self.assertEqual((st, ev), (200, "legit"))

    # ---------------- Lab 2 ----------------
    def test_lab2_vulnerable_exploit(self):
        st, body, ev = self.req("GET", "/api/lab2/invoices/5001", "bob", "vulnerable")
        self.assertEqual(st, 200)
        self.assertEqual(body["owner"], "alice")
        self.assertEqual(ev, "exploit")

    def test_lab2_fixed_denied(self):
        st, body, ev = self.req("GET", "/api/lab2/invoices/5001", "bob", "fixed")
        self.assertEqual((st, ev), (403, "blocked"))

    def test_lab2_legit_owner(self):
        for mode in server.MODES:
            st, _, ev = self.req("GET", "/api/lab2/invoices/5001", "alice", mode)
            self.assertEqual((st, ev), (200, "legit"))
            st, _, _ = self.req("GET", "/api/lab2/invoices/5002", "bob", mode)
            self.assertEqual(st, 200)

    # ---------------- Lab 3 ----------------
    def _downgrade_bob(self):
        st, body, _ = self.req("POST", "/api/lab3/docs/301/share", "alice", "fixed",
                               {"user": "bob", "role": "viewer"})
        self.assertEqual(st, 200)
        self.assertEqual(body["shares"]["bob"], "viewer")

    def test_lab3_vulnerable_exploit(self):
        self._downgrade_bob()
        st, body, ev = self.req("PUT", "/api/lab3/docs/301", "bob", "vulnerable", {"content": "hack"})
        self.assertEqual((st, ev), (200, "exploit"))
        _, doc, _ = self.req("GET", "/api/lab3/docs/301", "alice", "fixed")
        self.assertEqual(doc["content"], "hack")

    def test_lab3_fixed_denied(self):
        self._downgrade_bob()
        st, _, ev = self.req("PUT", "/api/lab3/docs/301", "bob", "fixed", {"content": "hack"})
        self.assertEqual((st, ev), (403, "blocked"))
        _, doc, _ = self.req("GET", "/api/lab3/docs/301", "alice", "fixed")
        self.assertNotEqual(doc["content"], "hack")

    def test_lab3_legit(self):
        # Editor sebelum downgrade boleh edit; viewer tetap boleh baca; owner boleh edit.
        st, _, ev = self.req("PUT", "/api/lab3/docs/301", "bob", "fixed", {"content": "sebagai editor"})
        self.assertEqual((st, ev), (200, "legit"))
        self._downgrade_bob()
        st, doc, _ = self.req("GET", "/api/lab3/docs/301", "bob", "fixed")
        self.assertEqual((st, doc["your_role"]), (200, "viewer"))
        st, _, ev = self.req("PUT", "/api/lab3/docs/301", "alice", "fixed", {"content": "revisi alice"})
        self.assertEqual((st, ev), (200, "legit"))
        st, _, _ = self.req("POST", "/api/lab3/docs/301/share", "bob", "vulnerable",
                            {"user": "bob", "role": "editor"})
        self.assertEqual(st, 403)

    # ---------------- Lab 4 ----------------
    def _remove_bob(self, mode):
        st, body, _ = self.req("DELETE", "/api/lab4/workspaces/401/members/bob", "alice", mode)
        self.assertEqual(st, 200)
        self.assertNotIn("bob", body["members"])

    def test_lab4_vulnerable_exploit(self):
        self._remove_bob("vulnerable")
        st, body, ev = self.req("GET", "/api/lab4/workspaces/401/files", "bob", "vulnerable")
        self.assertEqual((st, ev), (200, "exploit"))
        self.assertIn("FLAG{revocation-bob-masih-masuk}", json.dumps(body))

    def test_lab4_fixed_denied(self):
        for removal_mode in server.MODES:
            self.req("POST", "/api/reset", body={"lab": 4})
            self._remove_bob(removal_mode)
            st, _, ev = self.req("GET", "/api/lab4/workspaces/401/files", "bob", "fixed")
            self.assertEqual((st, ev), (403, "blocked"))

    def test_lab4_legit(self):
        st, _, ev = self.req("GET", "/api/lab4/workspaces/401/files", "bob", "fixed")
        self.assertEqual((st, ev), (200, "legit"))  # sebelum dihapus
        self._remove_bob("fixed")
        for mode in server.MODES:
            st, _, ev = self.req("GET", "/api/lab4/workspaces/401/files", "alice", mode)
            self.assertEqual((st, ev), (200, "legit"))
        st, _, _ = self.req("DELETE", "/api/lab4/workspaces/401/members/alice", "bob", "vulnerable")
        self.assertEqual(st, 403)

    # ---------------- Lab 5 ----------------
    def test_lab5_vulnerable_exploit(self):
        st, _, _ = self.req("GET", "/api/lab5/projects/501/settings", "guest", "vulnerable")
        self.assertEqual(st, 403)
        st, body, ev = self.req("PATCH", "/api/lab5/projects/501/members/guest", "guest", "vulnerable",
                                {"role": "admin"})
        self.assertEqual((st, ev), (200, "exploit"))
        self.assertEqual(body["roles"]["guest"], "admin")
        st, body, _ = self.req("GET", "/api/lab5/projects/501/settings", "guest", "vulnerable")
        self.assertEqual(st, 200)
        self.assertIn("FLAG{guest-jadi-admin}", json.dumps(body))

    def test_lab5_fixed_denied(self):
        st, _, ev = self.req("PATCH", "/api/lab5/projects/501/members/guest", "guest", "fixed",
                             {"role": "admin"})
        self.assertEqual((st, ev), (403, "blocked"))
        _, info, _ = self.req("GET", "/api/lab5/projects/501", "guest", "fixed")
        self.assertEqual(info["roles"]["guest"], "guest")
        # Walau guest sudah terlanjur admin (dari mode rentan), self-change tetap ditolak.
        self.req("PATCH", "/api/lab5/projects/501/members/guest", "guest", "vulnerable", {"role": "admin"})
        st, _, ev = self.req("PATCH", "/api/lab5/projects/501/members/guest", "guest", "fixed",
                             {"role": "member"})
        self.assertEqual((st, ev), (403, "blocked"))

    def test_lab5_legit_owner(self):
        st, body, ev = self.req("PATCH", "/api/lab5/projects/501/members/bob", "alice", "fixed",
                                {"role": "admin"})
        self.assertEqual((st, ev), (200, "legit"))
        self.assertEqual(body["roles"]["bob"], "admin")
        st, _, _ = self.req("GET", "/api/lab5/projects/501/settings", "alice", "fixed")
        self.assertEqual(st, 200)

    # ---------------- Lab 6 ----------------
    def test_lab6_vulnerable_exploit(self):
        for token in ("INV-EXPIRED-61", "INV-USED-62"):
            self.req("POST", "/api/reset", body={"lab": 6})
            st, body, ev = self.req("POST", "/api/lab6/invites/accept", "bob", "vulnerable", {"token": token})
            self.assertEqual((st, ev), (200, "exploit"), token)
            self.assertIn("bob", body["members"])

    def test_lab6_fixed_denied(self):
        for token in ("INV-EXPIRED-61", "INV-USED-62"):
            st, _, ev = self.req("POST", "/api/lab6/invites/accept", "bob", "fixed", {"token": token})
            self.assertEqual((st, ev), (403, "blocked"), token)
        _, info, _ = self.req("GET", "/api/lab6/invites", "bob", "fixed")
        self.assertNotIn("bob", info["team"]["members"])

    def test_lab6_legit_and_no_reuse(self):
        st, body, ev = self.req("POST", "/api/lab6/invites/accept", "bob", "fixed", {"token": "INV-VALID-63"})
        self.assertEqual((st, ev), (200, "legit"))
        self.assertIn("bob", body["members"])
        st, _, ev = self.req("POST", "/api/lab6/invites/accept", "alice", "fixed", {"token": "INV-VALID-63"})
        self.assertEqual((st, ev), (403, "blocked"))

    # ---------------- Lab 7 ----------------
    def test_lab7_vulnerable_exploit(self):
        st, _, _ = self.req("POST", "/api/lab7/reports/701/export", "bob", "vulnerable")
        self.assertEqual(st, 403)  # endpoint export aman di kedua mode
        st, body, ev = self.req("GET", "/api/lab7/exports/exp-701.csv", "bob", "vulnerable")
        self.assertEqual((st, ev), (200, "exploit"))
        self.assertIn("FLAG{export-tanpa-authz}", body)

    def test_lab7_fixed_denied(self):
        st, body, ev = self.req("GET", "/api/lab7/exports/exp-701.csv", "bob", "fixed")
        self.assertEqual((st, ev), (404, "blocked"))
        self.assertNotIn("FLAG", json.dumps(body))

    def test_lab7_legit_owner(self):
        st, body, _ = self.req("POST", "/api/lab7/reports/701/export", "alice", "fixed")
        self.assertEqual(st, 200)
        st, csv, ev = self.req("GET", body["download_url"], "alice", "fixed")
        self.assertEqual((st, ev), (200, "legit"))
        self.assertTrue(csv.startswith("nama,gaji"))

    # ---------------- Lab 8 ----------------
    def test_lab8_vulnerable_exploit(self):
        st, body, ev = self.req("GET", "/api/lab8/search?q=gaji", "bob", "vulnerable")
        self.assertEqual((st, ev), (200, "exploit"))
        self.assertIn("801", [r["id"] for r in body["results"]])

    def test_lab8_fixed_denied(self):
        st, body, ev = self.req("GET", "/api/lab8/search?q=gaji", "bob", "fixed")
        self.assertEqual((st, ev), (200, "blocked"))
        ids = [r["id"] for r in body["results"]]
        self.assertNotIn("801", ids)
        self.assertEqual(ids, ["803"])

    def test_lab8_legit(self):
        st, body, ev = self.req("GET", "/api/lab8/search?q=bonus", "alice", "fixed")
        self.assertEqual((st, ev), (200, "legit"))
        self.assertEqual([r["id"] for r in body["results"]], ["801"])
        # "gaji" juga cocok dengan catatan pribadi Bob (803): Alice melihat 801 saja.
        st, body, _ = self.req("GET", "/api/lab8/search?q=gaji", "alice", "fixed")
        self.assertEqual((st, [r["id"] for r in body["results"]]), (200, ["801"]))
        _, body, _ = self.req("GET", "/api/lab8/search?q=", "guest", "fixed")
        self.assertTrue(all(not r["private"] for r in body["results"]))

    # ---------------- Umum ----------------
    def test_missing_user_header_rejected(self):
        st, _, _ = self.req("GET", "/api/lab1/documents/101")
        self.assertEqual(st, 401)

    def test_default_mode_is_fixed(self):
        st, _, _ = self.req("GET", "/api/lab1/documents/101", "bob")
        self.assertEqual(st, 404)

    def test_reset_restores_seed(self):
        self.req("DELETE", "/api/lab4/workspaces/401/members/bob", "alice", "fixed")
        self.req("POST", "/api/reset", body={"lab": 4})
        _, info, _ = self.req("GET", "/api/lab4/workspaces/401", "alice", "fixed")
        self.assertIn("bob", info["members"])

    def test_static_ui_served_with_csp(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{self.port}"})
        r = conn.getresponse()
        html = r.read().decode()
        self.assertEqual(r.status, 200)
        self.assertIn("default-src 'self'", r.getheader("Content-Security-Policy"))
        self.assertIn("access-control-lab-v2", html)
        conn.close()

    def test_path_traversal_blocked(self):
        st, _, _ = self.req("GET", "/../server.py")
        self.assertEqual(st, 404)

    def test_foreign_host_header_rejected(self):
        st, _, _ = self.req("GET", "/api/health", host="evil.example")
        self.assertEqual(st, 421)

    def test_catalog_has_8_labs(self):
        st, cat, _ = self.req("GET", "/api/catalog")
        self.assertEqual(st, 200)
        self.assertEqual(sorted(cat.keys()), [str(i) for i in range(1, 9)])
        self.assertNotIn("FLAG", json.dumps(cat))


class SafetyChecks(unittest.TestCase):
    def test_server_bound_to_loopback(self):
        self.assertEqual(server.HOST, "127.0.0.1")
        srv = server.make_server("127.0.0.1", 0)
        try:
            self.assertEqual(srv.server_address[0], "127.0.0.1")
        finally:
            srv.server_close()

    def test_non_loopback_bind_refused(self):
        for host in ("0.0.0.0", "192.168.1.10", "example.com"):
            with self.assertRaises(ValueError):
                server.make_server(host, 0)

    def test_no_external_urls_in_app_code(self):
        files = [os.path.join(ROOT, "server.py")]
        static = os.path.join(ROOT, "static")
        files += [os.path.join(static, f) for f in os.listdir(static)]
        url_rx = re.compile(r"(?:https?|wss?|ftp)://(?!127\.0\.0\.1|localhost)", re.I)
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIsNone(url_rx.search(text), f"URL eksternal ditemukan di {path}")
            self.assertNotRegex(text, r"//(cdn|fonts|www)\.", path)
            self.assertNotRegex(text, r"(?i)google-analytics|gtag\(|sendBeacon", path)

    def test_no_outbound_network_modules_used(self):
        with open(os.path.join(ROOT, "server.py"), encoding="utf-8") as fh:
            src = fh.read()
        for mod in ("urllib.request", "http.client", "requests", "smtplib", "socket.create_connection"):
            self.assertNotIn(mod, src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
