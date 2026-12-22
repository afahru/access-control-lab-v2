#!/usr/bin/env python3
"""access-control-lab-v2: lab latihan access control yang lokal dan sintetis.

Server ini hanya memakai pustaka standar Python, hanya bind ke 127.0.0.1,
tidak melakukan panggilan jaringan keluar, dan semua datanya fiktif serta
disimpan di memori.

Jalankan:  python3 server.py            (default port 8765)
           python3 server.py --port 9000
"""

import argparse
import copy
import ipaddress
import json
import mimetypes
import os
import re
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
USERS = ("alice", "bob", "guest")
MODES = ("vulnerable", "fixed")
# Tanggal "sekarang" untuk lab ini dibuat tetap agar hasil selalu deterministik.
LAB_TODAY = "2025-06-15"

# ---------------------------------------------------------------------------
# Data seed sintetis. Semua nama, angka, dan "flag" adalah fiktif.
# ---------------------------------------------------------------------------
SEED = {
    1: {
        "documents": {
            "101": {"owner": "alice", "title": "Profil & KTP (fiktif) Alice",
                    "body": "NIK fiktif 0000-1111-2222. FLAG{idor-profil-alice}"},
            "102": {"owner": "bob", "title": "Profil Bob",
                    "body": "Catatan pribadi Bob (fiktif)."},
        }
    },
    2: {
        "invoices": {
            "5001": {"owner": "alice", "item": "Langganan Pro Tahunan",
                     "amount": 2400000, "address": "Jl. Fiktif No. 1, Kota Contoh",
                     "flag": "FLAG{bola-invoice-alice}"},
            "5002": {"owner": "bob", "item": "Paket Dasar",
                     "amount": 150000, "address": "Jl. Contoh No. 2, Kota Fiktif"},
        }
    },
    3: {
        "docs": {
            "301": {"owner": "alice", "title": "Rencana Peluncuran Q3",
                    "content": "Draf awal rencana peluncuran (fiktif).",
                    "shares": {"bob": "editor"}},
        }
    },
    4: {
        "workspaces": {
            "401": {"owner": "alice", "name": "Proyek Rahasia",
                    "members": ["alice", "bob"],
                    # Grant/token akses yang diterbitkan saat user bergabung.
                    "grants": ["alice", "bob"],
                    "files": [{"id": "f-41", "name": "roadmap-rahasia.txt",
                               "content": "FLAG{revocation-bob-masih-masuk}"}]},
        }
    },
    5: {
        "projects": {
            "501": {"owner": "alice", "name": "Papan Publik Komunitas",
                    "roles": {"alice": "owner", "bob": "member", "guest": "guest"},
                    "settings": {"webhook_secret": "FLAG{guest-jadi-admin}",
                                 "billing_plan": "Enterprise (fiktif)"}},
        }
    },
    6: {
        "team": {"id": "601", "name": "Tim Finansial", "members": ["alice"]},
        "invites": {
            "INV-EXPIRED-61": {"email": "bob@contoh.test", "expires": "2025-01-31",
                               "used": False},
            "INV-USED-62": {"email": "carol@contoh.test", "expires": "2025-12-31",
                            "used": True},
            "INV-VALID-63": {"email": "bob@contoh.test", "expires": "2025-12-31",
                             "used": False},
        },
    },
    7: {
        "reports": {
            "701": {"owner": "alice", "name": "Laporan Gaji Karyawan",
                    "rows": [["nama", "gaji"], ["Andi (fiktif)", "12000000"],
                             ["Sari (fiktif)", "15000000"],
                             ["FLAG{export-tanpa-authz}", "0"]]},
            "702": {"owner": "bob", "name": "Laporan Pengeluaran Bob",
                    "rows": [["kategori", "jumlah"], ["Kopi", "50000"]]},
        }
    },
    8: {
        "notes": {
            "801": {"owner": "alice", "private": True, "title": "Gaji & bonus 2025",
                    "text": "Target gaji Alice: FLAG{search-bocor}"},
            "802": {"owner": "alice", "private": False, "title": "Panduan onboarding",
                    "text": "Selamat datang di tim (publik)."},
            "803": {"owner": "bob", "private": True, "title": "Catatan gaji Bob",
                    "text": "Rencana nego gaji Bob (pribadi)."},
            "804": {"owner": "bob", "private": False, "title": "Resep kopi",
                    "text": "Kopi tubruk ala Bob (publik)."},
        }
    },
}


class LabError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class Result:
    """Hasil satu request lab: status, body, dan klasifikasi event untuk skor."""

    def __init__(self, status, body, event="neutral", content_type="application/json"):
        self.status = status
        self.body = body
        self.event = event
        self.content_type = content_type


def decide(mode, vuln_ok, secure_ok):
    """Gabungkan keputusan kebijakan rentan vs aman.

    Mengembalikan (allowed, event). event:
      exploit -> diizinkan padahal kebijakan aman menolak (serangan berhasil)
      blocked -> mode fixed menolak percobaan yang lolos di mode rentan
      legit   -> akses sah menurut kebijakan aman
      denied  -> ditolak di kedua mode
    """
    allowed = vuln_ok if mode == "vulnerable" else secure_ok
    if allowed and not secure_ok:
        return True, "exploit"
    if not allowed and vuln_ok and not secure_ok:
        return False, "blocked"
    if allowed:
        return True, "legit"
    return False, "denied"


class LabState:
    def __init__(self):
        self.lock = threading.RLock()
        self.data = {}
        self.reset()

    def reset(self, lab=None):
        with self.lock:
            if lab is None:
                self.data = copy.deepcopy(SEED)
            else:
                self.data[lab] = copy.deepcopy(SEED[lab])

    # ---------------- Lab 1: IDOR dokumen profil ----------------
    def lab1_get(self, mode, user, doc_id):
        doc = self.data[1]["documents"].get(doc_id)
        if doc is None:
            raise LabError(404, "Dokumen tidak ditemukan")
        vuln_ok = user != "guest"  # rentan: cukup login
        secure_ok = doc["owner"] == user
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            # Fixed: 404 agar keberadaan objek milik orang lain tidak bocor.
            return Result(404, {"error": "Dokumen tidak ditemukan"}, event)
        return Result(200, {"id": doc_id, **doc}, event)

    # ---------------- Lab 2: BOLA invoice ----------------
    def lab2_get(self, mode, user, inv_id):
        inv = self.data[2]["invoices"].get(inv_id)
        if inv is None:
            raise LabError(404, "Invoice tidak ditemukan")
        vuln_ok = user != "guest"
        secure_ok = inv["owner"] == user
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            return Result(403, {"error": "Anda tidak berhak mengakses invoice ini"}, event)
        return Result(200, {"id": inv_id, **inv}, event)

    # ---------------- Lab 3: downgrade izin berbagi ----------------
    def _lab3_doc(self, doc_id):
        doc = self.data[3]["docs"].get(doc_id)
        if doc is None:
            raise LabError(404, "Dokumen tidak ditemukan")
        return doc

    def lab3_get(self, mode, user, doc_id):
        doc = self._lab3_doc(doc_id)
        if user != doc["owner"] and user not in doc["shares"]:
            return Result(404, {"error": "Dokumen tidak ditemukan"}, "denied")
        role = "owner" if user == doc["owner"] else doc["shares"][user]
        return Result(200, {"id": doc_id, "title": doc["title"], "content": doc["content"],
                            "your_role": role, "shares": doc["shares"]}, "legit")

    def lab3_share(self, mode, user, doc_id, body):
        doc = self._lab3_doc(doc_id)
        target = body.get("user")
        role = body.get("role")
        if user != doc["owner"]:
            return Result(403, {"error": "Hanya pemilik yang bisa mengubah izin"}, "denied")
        if target not in ("bob", "guest") or role not in ("viewer", "editor"):
            raise LabError(400, "Field 'user' (bob/guest) dan 'role' (viewer/editor) wajib")
        doc["shares"][target] = role
        return Result(200, {"ok": True, "shares": doc["shares"]}, "legit")

    def lab3_edit(self, mode, user, doc_id, body):
        doc = self._lab3_doc(doc_id)
        content = body.get("content")
        if not isinstance(content, str) or not content:
            raise LabError(400, "Field 'content' wajib berupa teks")
        is_owner = user == doc["owner"]
        # Rentan: hanya memeriksa "apakah user ada di daftar share", bukan role-nya.
        vuln_ok = is_owner or user in doc["shares"]
        secure_ok = is_owner or doc["shares"].get(user) == "editor"
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            return Result(403, {"error": "Role Anda viewer: tidak boleh mengedit"}, event)
        doc["content"] = content[:500]
        return Result(200, {"ok": True, "content": doc["content"]}, event)

    # ---------------- Lab 4: revokasi anggota ----------------
    def _lab4_ws(self, ws_id):
        ws = self.data[4]["workspaces"].get(ws_id)
        if ws is None:
            raise LabError(404, "Workspace tidak ditemukan")
        return ws

    def lab4_remove(self, mode, user, ws_id, member):
        ws = self._lab4_ws(ws_id)
        if user != ws["owner"]:
            return Result(403, {"error": "Hanya pemilik yang bisa menghapus anggota"}, "denied")
        if member == ws["owner"]:
            raise LabError(400, "Pemilik tidak bisa dihapus")
        if member not in ws["members"]:
            raise LabError(404, "Anggota tidak ditemukan")
        # Bug yang disimulasikan: grant/token akses lama milik anggota TIDAK dicabut.
        ws["members"].remove(member)
        return Result(200, {"ok": True, "members": ws["members"]}, "legit")

    def lab4_files(self, mode, user, ws_id):
        ws = self._lab4_ws(ws_id)
        # Rentan: percaya pada grant lama yang tidak pernah dicabut.
        vuln_ok = user in ws["grants"] or user in ws["members"]
        # Aman: hanya keanggotaan terkini yang berlaku; grant lama diabaikan.
        secure_ok = user in ws["members"]
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            return Result(403, {"error": "Anda bukan anggota workspace ini"}, event)
        return Result(200, {"workspace": ws["name"], "files": ws["files"]}, event)

    def lab4_info(self, ws_id):
        ws = self._lab4_ws(ws_id)
        return Result(200, {"id": ws_id, "name": ws["name"], "members": ws["members"]})

    # ---------------- Lab 5: eskalasi akses guest ----------------
    def _lab5_proj(self, pid):
        proj = self.data[5]["projects"].get(pid)
        if proj is None:
            raise LabError(404, "Proyek tidak ditemukan")
        return proj

    def lab5_set_role(self, mode, user, pid, member, body):
        proj = self._lab5_proj(pid)
        role = body.get("role")
        if role not in ("guest", "member", "admin"):
            raise LabError(400, "Field 'role' harus guest/member/admin")
        if member not in proj["roles"] or member == proj["owner"]:
            raise LabError(404, "Anggota tidak ditemukan")
        my_role = proj["roles"].get(user)
        # Rentan: siapa pun yang tercatat di proyek (termasuk guest) boleh ubah role.
        vuln_ok = my_role is not None
        # Aman: hanya owner/admin, dan tidak ada yang boleh mengubah role dirinya sendiri.
        secure_ok = my_role in ("owner", "admin") and member != user
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            return Result(403, {"error": "Hanya owner/admin yang boleh mengubah role"}, event)
        proj["roles"][member] = role
        return Result(200, {"ok": True, "roles": proj["roles"]}, event)

    def lab5_settings(self, mode, user, pid):
        proj = self._lab5_proj(pid)
        if proj["roles"].get(user) not in ("owner", "admin"):
            return Result(403, {"error": "Pengaturan hanya untuk owner/admin"}, "denied")
        return Result(200, {"project": proj["name"], "settings": proj["settings"]}, "legit")

    def lab5_info(self, pid):
        proj = self._lab5_proj(pid)
        return Result(200, {"id": pid, "name": proj["name"], "roles": proj["roles"]})

    # ---------------- Lab 6: undangan kedaluwarsa / dipakai ulang ----------------
    def lab6_accept(self, mode, user, body):
        token = body.get("token")
        inv = self.data[6]["invites"].get(token)
        if inv is None:
            return Result(404, {"error": "Token undangan tidak dikenal"}, "denied")
        if user == "guest":
            return Result(403, {"error": "Login dulu untuk menerima undangan"}, "denied")
        team = self.data[6]["team"]
        vuln_ok = True  # rentan: token cukup "ada"
        secure_ok = (not inv["used"]) and inv["expires"] >= LAB_TODAY
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            reason = "sudah dipakai" if inv["used"] else "sudah kedaluwarsa"
            return Result(403, {"error": f"Undangan {reason}"}, event)
        inv["used"] = True
        if user not in team["members"]:
            team["members"].append(user)
        return Result(200, {"ok": True, "team": team["name"], "members": team["members"]}, event)

    def lab6_info(self):
        d = self.data[6]
        invites = {k: {"expires": v["expires"], "used": v["used"]} for k, v in d["invites"].items()}
        return Result(200, {"team": d["team"], "invites": invites, "today": LAB_TODAY})

    # ---------------- Lab 7: otorisasi export/download ----------------
    def lab7_export(self, mode, user, rid):
        rep = self.data[7]["reports"].get(rid)
        if rep is None:
            raise LabError(404, "Laporan tidak ditemukan")
        # Endpoint pembuat export SELALU memeriksa kepemilikan (di kedua mode).
        if rep["owner"] != user:
            return Result(403, {"error": "Anda tidak berhak mengekspor laporan ini"}, "denied")
        return Result(200, {"ok": True, "download_url": f"/api/lab7/exports/exp-{rid}.csv"}, "legit")

    def lab7_download(self, mode, user, rid):
        rep = self.data[7]["reports"].get(rid)
        if rep is None:
            raise LabError(404, "File export tidak ditemukan")
        # Rentan: endpoint download lupa memeriksa kepemilikan.
        vuln_ok = True
        secure_ok = rep["owner"] == user
        allowed, event = decide(mode, vuln_ok, secure_ok)
        if not allowed:
            return Result(404, {"error": "File export tidak ditemukan"}, event)
        csv = "\n".join(",".join(r) for r in rep["rows"]) + "\n"
        return Result(200, csv, event, content_type="text/csv; charset=utf-8")

    # ---------------- Lab 8: kebocoran search/list ----------------
    def lab8_search(self, mode, user, q):
        q = (q or "").strip().lower()
        results, leaked, would_leak = [], False, False
        for nid, n in self.data[8]["notes"].items():
            if q and q not in (n["title"] + " " + n["text"]).lower():
                continue
            visible_secure = (not n["private"]) or n["owner"] == user
            if not visible_secure:
                would_leak = True
            if mode == "vulnerable" or visible_secure:
                if not visible_secure:
                    leaked = True
                results.append({"id": nid, "owner": n["owner"], "private": n["private"],
                                "title": n["title"], "text": n["text"]})
        if leaked:
            event = "exploit"
        elif would_leak:
            event = "blocked"
        else:
            event = "legit"
        return Result(200, {"query": q, "count": len(results), "results": results}, event)

    def catalog(self):
        """Ringkasan objek seed (tanpa isi rahasia) untuk ditampilkan di UI."""
        d = self.data
        return {
            "1": [{"id": k, "owner": v["owner"], "title": v["title"]} for k, v in d[1]["documents"].items()],
            "2": [{"id": k, "owner": v["owner"], "item": v["item"]} for k, v in d[2]["invoices"].items()],
            "3": [{"id": k, "owner": v["owner"], "title": v["title"], "shares": v["shares"]}
                  for k, v in d[3]["docs"].items()],
            "4": [{"id": k, "owner": v["owner"], "name": v["name"], "members": v["members"]}
                  for k, v in d[4]["workspaces"].items()],
            "5": [{"id": k, "owner": v["owner"], "name": v["name"], "roles": v["roles"]}
                  for k, v in d[5]["projects"].items()],
            "6": [{"id": k, "expires": v["expires"], "used": v["used"]} for k, v in d[6]["invites"].items()],
            "7": [{"id": k, "owner": v["owner"], "name": v["name"]} for k, v in d[7]["reports"].items()],
            "8": [{"id": k, "owner": v["owner"], "private": v["private"], "title": v["title"]}
                  for k, v in d[8]["notes"].items()],
        }


# Tabel routing: (method, regex) -> fungsi(state, mode, user, match, body, query)
ROUTES = [
    ("GET", r"/api/lab1/documents/(\w+)", lambda s, m, u, g, b, q: s.lab1_get(m, u, g[0])),
    ("GET", r"/api/lab2/invoices/(\w+)", lambda s, m, u, g, b, q: s.lab2_get(m, u, g[0])),
    ("GET", r"/api/lab3/docs/(\w+)", lambda s, m, u, g, b, q: s.lab3_get(m, u, g[0])),
    ("POST", r"/api/lab3/docs/(\w+)/share", lambda s, m, u, g, b, q: s.lab3_share(m, u, g[0], b)),
    ("PUT", r"/api/lab3/docs/(\w+)", lambda s, m, u, g, b, q: s.lab3_edit(m, u, g[0], b)),
    ("GET", r"/api/lab4/workspaces/(\w+)", lambda s, m, u, g, b, q: s.lab4_info(g[0])),
    ("DELETE", r"/api/lab4/workspaces/(\w+)/members/(\w+)",
     lambda s, m, u, g, b, q: s.lab4_remove(m, u, g[0], g[1])),
    ("GET", r"/api/lab4/workspaces/(\w+)/files", lambda s, m, u, g, b, q: s.lab4_files(m, u, g[0])),
    ("GET", r"/api/lab5/projects/(\w+)", lambda s, m, u, g, b, q: s.lab5_info(g[0])),
    ("PATCH", r"/api/lab5/projects/(\w+)/members/(\w+)",
     lambda s, m, u, g, b, q: s.lab5_set_role(m, u, g[0], g[1], b)),
    ("GET", r"/api/lab5/projects/(\w+)/settings", lambda s, m, u, g, b, q: s.lab5_settings(m, u, g[0])),
    ("GET", r"/api/lab6/invites", lambda s, m, u, g, b, q: s.lab6_info()),
    ("POST", r"/api/lab6/invites/accept", lambda s, m, u, g, b, q: s.lab6_accept(m, u, b)),
    ("POST", r"/api/lab7/reports/(\w+)/export", lambda s, m, u, g, b, q: s.lab7_export(m, u, g[0])),
    ("GET", r"/api/lab7/exports/exp-(\w+)\.csv", lambda s, m, u, g, b, q: s.lab7_download(m, u, g[0])),
    ("GET", r"/api/lab8/search", lambda s, m, u, g, b, q: s.lab8_search(m, u, q.get("q", [""])[0])),
]
COMPILED_ROUTES = [(m, re.compile("^" + p + "$"), f) for m, p, f in ROUTES]

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


class LabHandler(BaseHTTPRequestHandler):
    server_version = "AccessControlLab/2"
    sys_version = ""
    state = None  # diisi oleh make_server

    def log_message(self, fmt, *args):
        if os.environ.get("LAB_QUIET") != "1":
            sys.stderr.write("[lab] %s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status, body, content_type="application/json", extra=None):
        if isinstance(body, (dict, list)):
            payload = json.dumps(body, ensure_ascii=False, indent=2).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _host_ok(self):
        # Proteksi DNS rebinding: hanya terima Host loopback.
        host = (self.headers.get("Host") or "").strip().lower()
        hostname = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
        return hostname in ("127.0.0.1", "localhost", "[::1]")

    def _handle(self):
        if not self._host_ok():
            return self._send(421, {"error": "Host tidak diizinkan (hanya loopback)"})
        url = urlsplit(self.path)
        path = url.path
        if path.startswith("/api/"):
            return self._api(path, parse_qs(url.query))
        if self.command not in ("GET", "HEAD"):
            return self._send(405, {"error": "Method tidak diizinkan"})
        return self._static(path)

    def _static(self, path):
        if path == "/":
            path = "/index.html"
        rel = os.path.normpath(path.lstrip("/"))
        if rel.startswith("..") or os.path.isabs(rel):
            return self._send(404, {"error": "Tidak ditemukan"})
        full = os.path.join(STATIC_DIR, rel)
        if not os.path.isfile(full):
            return self._send(404, {"error": "Tidak ditemukan"})
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        with open(full, "rb") as fh:
            return self._send(200, fh.read(), ctype)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 10_000:
            raise LabError(413, "Body terlalu besar")
        if length == 0:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise LabError(400, "Body harus JSON valid")
        if not isinstance(data, dict):
            raise LabError(400, "Body JSON harus berupa object")
        return data

    def _api(self, path, query):
        st = self.state
        try:
            if path == "/api/health" and self.command == "GET":
                return self._send(200, {"ok": True, "host": HOST})
            if path == "/api/catalog" and self.command == "GET":
                with st.lock:
                    return self._send(200, st.catalog())
            if path == "/api/reset" and self.command == "POST":
                body = self._read_json()
                lab = body.get("lab")
                if lab is not None and lab not in SEED:
                    raise LabError(400, "Nomor lab tidak valid (1-8)")
                st.reset(lab)
                return self._send(200, {"ok": True, "reset": lab or "semua"})

            user = (self.headers.get("X-Lab-User") or "").lower()
            mode = (self.headers.get("X-Lab-Mode") or "fixed").lower()
            if user not in USERS:
                raise LabError(401, "Header X-Lab-User wajib: alice, bob, atau guest")
            if mode not in MODES:
                raise LabError(400, "Header X-Lab-Mode harus 'vulnerable' atau 'fixed'")

            for method, rx, fn in COMPILED_ROUTES:
                if method != self.command:
                    continue
                m = rx.match(path)
                if m:
                    body = self._read_json() if method in ("POST", "PUT", "PATCH") else {}
                    with st.lock:
                        res = fn(st, mode, user, m.groups(), body, query)
                    return self._send(res.status, res.body, res.content_type,
                                      {"X-Lab-Event": res.event, "X-Lab-Mode": mode})
            raise LabError(404, "Endpoint tidak ditemukan")
        except LabError as e:
            return self._send(e.status, {"error": e.message}, extra={"X-Lab-Event": "error"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def make_server(host=HOST, port=DEFAULT_PORT):
    if not is_loopback(host):
        raise ValueError("Lab ini hanya boleh bind ke alamat loopback (127.0.0.1)")
    handler = type("BoundLabHandler", (LabHandler,), {"state": LabState()})
    return ThreadingHTTPServer((host, port), handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="access-control-lab-v2 (lokal & sintetis)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("LAB_PORT", DEFAULT_PORT)))
    args = ap.parse_args(argv)
    srv = make_server(HOST, args.port)
    print(f"access-control-lab-v2 berjalan di http://127.0.0.1:{srv.server_address[1]}/  (Ctrl+C untuk berhenti)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
