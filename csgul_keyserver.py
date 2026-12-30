#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CSGUL Key Server (single file, Python 3.8+, stdlib only)

Chay server:
    python3 csgul_keyserver.py
    python3 csgul_keyserver.py --port 8080 --admin-pass matkhau

Quan ly key bang lenh:
    python3 csgul_keyserver.py create --days 7
    python3 csgul_keyserver.py create --days 30 --version 1.1.9 --note "khach A"
    python3 csgul_keyserver.py create --lifetime --version 1.1.9
    python3 csgul_keyserver.py list
    python3 csgul_keyserver.py setver CSG-XXXX-... 1.1.9
    python3 csgul_keyserver.py extend CSG-XXXX-... 7
    python3 csgul_keyserver.py revoke CSG-XXXX-...
    python3 csgul_keyserver.py unrevoke CSG-XXXX-...
    python3 csgul_keyserver.py delete CSG-XXXX-...
    python3 csgul_keyserver.py bundle-add 1.1.9 bundle_1.1.9.tgz
    python3 csgul_keyserver.py bundles
    python3 csgul_keyserver.py default-version 1.1.9

Web admin:  http://<ip>:<port>/admin
API:
    POST /api/v1/auth      (key, device, ver)
    POST /api/v1/heartbeat (key, device)
    GET  /api/v1/bundle/<version>
    GET  /api/v1/ping
"""
import argparse
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import sys
import time
import urllib.parse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("CSGUL_DATA_DIR") or os.path.join(BASE_DIR, "ks_data")
BUNDLE_DIR = os.path.join(DATA_DIR, "bundles")
DB_PATH = os.path.join(DATA_DIR, "csgul.db")
DEFAULT_VERSION = "1.0.0"

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
KEY_PREFIX = "CSG"

PLAN_DAYS = {"7d": 7, "30d": 30, "lifetime": 0}


# --------------------------------------------------------------------------
# DB
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS keys (
    key          TEXT PRIMARY KEY,
    key_norm     TEXT UNIQUE NOT NULL,
    plan         TEXT NOT NULL DEFAULT '30d',
    days         INTEGER NOT NULL DEFAULT 30,
    note         TEXT NOT NULL DEFAULT '',
    version      TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL DEFAULT 0,
    activated_at INTEGER NOT NULL DEFAULT 0,
    expires_at   INTEGER NOT NULL DEFAULT 0,
    device       TEXT NOT NULL DEFAULT '',
    device_lock  INTEGER NOT NULL DEFAULT 1,
    first_use    INTEGER NOT NULL DEFAULT 1,
    revoked      INTEGER NOT NULL DEFAULT 0,
    last_seen    INTEGER NOT NULL DEFAULT 0,
    last_ip      TEXT NOT NULL DEFAULT '',
    use_count    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS bundles (
    version    TEXT PRIMARY KEY,
    filename   TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    size       INTEGER NOT NULL DEFAULT 0,
    note       TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS settings (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"""


def db():
    os.makedirs(DATA_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    return con


def init_db():
    con = db()
    con.executescript(SCHEMA)
    con.commit()
    if not get_setting("secret"):
        set_setting("secret", secrets.token_hex(24))
    if not get_setting("admin_pass_hash"):
        pw = secrets.token_urlsafe(9)
        set_admin_pass(pw)
        print("=" * 62)
        print("[!] MAT KHAU ADMIN LAN DAU (luu lai!):  %s" % pw)
        print("=" * 62)
    if not get_setting("default_version"):
        set_setting("default_version", DEFAULT_VERSION)
    con.close()


def get_setting(k, default=""):
    con = db()
    r = con.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    con.close()
    return r["v"] if r else default


def set_setting(k, v):
    con = db()
    con.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (k, str(v)))
    con.commit()
    con.close()


def _hash_pw(pw, salt):
    return hashlib.sha256((salt + ":" + pw).encode()).hexdigest()


def set_admin_pass(pw):
    salt = secrets.token_hex(8)
    set_setting("salt", salt)
    set_setting("admin_pass_hash", _hash_pw(pw, salt))


def check_admin_pass(pw):
    return hmac.compare_digest(_hash_pw(pw, get_setting("salt")), get_setting("admin_pass_hash"))


def admin_token():
    sec = get_setting("secret")
    h = get_setting("admin_pass_hash")
    return hmac.new(sec.encode(), h.encode(), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# Key helpers
# --------------------------------------------------------------------------
def norm_key(k):
    return "".join(c for c in (k or "").strip().upper() if c.isalnum())


def gen_key(groups=4):
    parts = ["".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(groups)]
    return KEY_PREFIX + "-" + "-".join(parts)


def fmt_time(ts):
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def parse_time(s):
    s = (s or "").strip()
    if not s:
        return 0
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y-%m-%dT%H:%M"):
        try:
            return int(datetime.strptime(s, f).timestamp())
        except ValueError:
            pass
    return -1


def plan_of(days):
    if days == 7:
        return "7d"
    if days == 30:
        return "30d"
    if days == 0:
        return "lifetime"
    return "custom"


def key_state(row, now):
    """Tra ve (status, expires_at, remaining)."""
    if row["revoked"]:
        return "revoked", int(row["expires_at"] or 0), 0
    days = int(row["days"] or 0)
    if days == 0:
        return "ok", 0, -1  # vinh vien
    exp = int(row["expires_at"] or 0)
    if exp and now >= exp:
        return "expired", exp, 0
    if exp:
        return "ok", exp, exp - now
    return "ok", 0, days * 86400


def create_key(days=30, version="", note="", device_lock=1, first_use=1, expires_at=0, plan=None):
    con = db()
    while True:
        k = gen_key()
        if not con.execute("SELECT 1 FROM keys WHERE key_norm=?", (norm_key(k),)).fetchone():
            break
    now = int(time.time())
    plan = plan or plan_of(days)
    con.execute(
        "INSERT INTO keys(key,key_norm,plan,days,note,version,created_at,activated_at,expires_at,"
        "device,device_lock,first_use,revoked) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (k, norm_key(k), plan, days, note, version, now, 0, expires_at, "", device_lock, first_use, 0))
    con.commit()
    con.close()
    return k


def find_key(k):
    con = db()
    row = con.execute("SELECT * FROM keys WHERE key_norm=?", (norm_key(k),)).fetchone()
    con.close()
    return row


def get_bundle(version):
    con = db()
    r = con.execute("SELECT * FROM bundles WHERE version=?", (version,)).fetchone()
    con.close()
    return r


def effective_version(row):
    v = (row["version"] or "").strip()
    if v:
        return v
    return get_setting("default_version", DEFAULT_VERSION)


# --------------------------------------------------------------------------
# Auth core
# --------------------------------------------------------------------------
def auth_key(key, device="", client_ver="", ip=""):
    now = int(time.time())
    row = find_key(key)
    if not row:
        return {"ok": False, "status": "invalid", "msg": "Key khong ton tai", "server_time": now}
    if row["revoked"]:
        return {"ok": False, "status": "revoked", "msg": "Key da bi khoa", "server_time": now}

    # gan thiet bi
    con = db()
    dev = (device or "").strip()[:96]
    if row["device_lock"] and dev:
        if not row["device"]:
            con.execute("UPDATE keys SET device=? WHERE key=?", (dev, row["key"]))
            con.commit()
            row = con.execute("SELECT * FROM keys WHERE key=?", (row["key"],)).fetchone()
        elif row["device"] != dev:
            con.close()
            return {"ok": False, "status": "device_locked",
                    "msg": "Key da khoa vao thiet bi khac", "server_time": now}

    # kich hoat / tinh han
    days = int(row["days"] or 0)
    exp = int(row["expires_at"] or 0)
    act = int(row["activated_at"] or 0)
    if days > 0 and exp == 0 and act == 0 and row["first_use"]:
        con.execute("UPDATE keys SET activated_at=?, expires_at=? WHERE key=?",
                    (now, now + days * 86400, row["key"]))
        con.commit()
        row = con.execute("SELECT * FROM keys WHERE key=?", (row["key"],)).fetchone()
    status, exp, remaining = key_state(row, now)
    if status != "ok":
        con.close()
        msg = "Key da het han" if status == "expired" else "Key khong hop le"
        return {"ok": False, "status": status, "msg": msg, "server_time": now,
                "expires_at": exp, "expires_str": fmt_time(exp) if exp else ""}

    con.execute("UPDATE keys SET last_seen=?, last_ip=?, use_count=use_count+1 WHERE key=?",
                (now, (ip or "")[:64], row["key"]))
    con.commit()
    con.close()

    version = effective_version(row)
    b = get_bundle(version)
    out = {
        "ok": True,
        "status": "ok",
        "key": row["key"],
        "plan": row["plan"],
        "days": days,
        "expires_at": exp,
        "expires_str": fmt_time(exp) if exp else "VINH VIEN",
        "remaining_seconds": remaining,
        "days_left": None if remaining < 0 else max(0, (remaining + 86399) // 86400),
        "lifetime": days == 0,
        "version": version,
        "bundle": ("/api/v1/bundle/%s" % urllib.parse.quote(version)) if b else "",
        "bundle_sha256": b["sha256"] if b else "",
        "bundle_size": b["size"] if b else 0,
        "server_time": now,
        "msg": "OK",
    }
    return out


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------
CSS = """
body{background:#111;color:#e6e6e6;font-family:-apple-system,Segoe UI,Roboto,Arial;margin:0;padding:18px}
a{color:#6cf}h1,h2{font-weight:600;margin:.3em 0}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #2a2a2a;padding:6px 8px;text-align:left;vertical-align:top}
th{color:#999;font-weight:500}
input,select,textarea,button{background:#1d1d1d;color:#eee;border:1px solid #333;border-radius:6px;padding:6px 8px;font-size:13px}
button{background:#2456d8;border-color:#2456d8;cursor:pointer}
button.gray{background:#333;border-color:#333}
button.red{background:#a33;border-color:#a33}
.card{background:#181818;border:1px solid #2a2a2a;border-radius:10px;padding:14px;margin:10px 0}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.ok{color:#5d5}.err{color:#e66}.muted{color:#888;font-size:12px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
"""


def page(title, body, user=None):
    head = ("<html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,"
            "initial-scale=1'><title>%s</title><style>%s</style></head><body>" % (title, CSS))
    nav = ""
    if user:
        nav = ("<div class='row' style='margin-bottom:10px'>"
               "<b>CSGUL KEY SERVER</b> &nbsp; <a href='/admin'>Keys</a> &nbsp; "
               "<a href='/admin/bundles'>Bundles</a> &nbsp; <a href='/admin/logout'>Thoat</a></div>")
    return (head + nav + body + "</body></html>").encode("utf-8")


def esc(s):
    return html.escape(str(s if s is not None else ""))


class Handler(BaseHTTPRequestHandler):
    server_version = "CSGULKS/1.0"

    # ---------------- helpers ----------------
    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(b)

    def send_html(self, b, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def redirect(self, to):
        self.send_response(302)
        self.send_header("Location", to)
        self.end_headers()

    def read_body(self, maxlen=64 * 1024 * 1024):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        n = min(n, maxlen)
        return self.rfile.read(n) if n > 0 else b""

    def params(self):
        """Doc tham so: query string + form + json."""
        u = urllib.parse.urlsplit(self.path)
        p = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        ctype = (self.headers.get("Content-Type") or "").lower()
        body = self.read_body(1024 * 1024)
        if "application/json" in ctype:
            try:
                d = json.loads(body.decode("utf-8", "replace"))
                if isinstance(d, dict):
                    p.update({k: ("" if v is None else v) for k, v in d.items()})
            except Exception:
                pass
        elif "application/x-www-form-urlencoded" in ctype or (body and "=" in body[:200].decode("latin1", "ignore")):
            try:
                p.update(dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)))
            except Exception:
                pass
        return p

    def is_admin(self):
        c = self.headers.get("Cookie") or ""
        m = re.search(r"csgul_admin=([0-9a-f]+)", c)
        return bool(m and hmac.compare_digest(m.group(1), admin_token()))

    def need_login(self):
        self.send_html(page("Dang nhap", """
        <div class='card' style='max-width:360px;margin:60px auto'>
          <h2>CSGUL KEY SERVER</h2>
          <form method='post' action='/admin/login'>
            <input type='password' name='pw' placeholder='Mat khau admin' style='width:100%%'><br><br>
            <button>Dang nhap</button>
          </form>
        </div>"""))
        return

    # ---------------- routing ----------------
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path
        try:
            if p == "/" or p == "/admin":
                if not self.is_admin():
                    return self.send_html(page("", """<div class='card' style='max-width:360px;margin:60px auto'>
                      <h2>CSGUL KEY SERVER</h2>
                      <form method='post' action='/admin/login'>
                        <input type='password' name='pw' placeholder='Mat khau admin' style='width:100%'><br><br>
                        <button>Dang nhap</button>
                      </form></div>"""))
                return self.got_admin_list()
            if p == "/admin/login":
                return self.send_html(page("login", "<div class='card'>Dang nhap tai /admin</div>"))
            if p == "/admin/logout":
                self.send_response(302)
                self.send_header("Set-Cookie", "csgul_admin=; Max-Age=0; Path=/")
                self.send_header("Location", "/admin")
                self.end_headers()
                return
            if p == "/admin/bundles":
                if not self.is_admin():
                    return self.send_html(page("", "Dang nhap lai /admin"), 403)
                return self.got_bundles()
            if p == "/admin/key":
                if not self.is_admin():
                    return self.send_html(page("", "Dang nhap lai /admin"), 403)
                return self.got_key(u.query)
            if p == "/api/v1/ping":
                return self.send_json({"ok": True, "server_time": int(time.time()), "name": "csgul-keyserver"})
            if p.startswith("/api/v1/bundle/"):
                return self.send_bundle(urllib.parse.unquote(p[len("/api/v1/bundle/"):]))
            if p == "/api/v1/auth":
                ps = self.params()
                r = auth_key(ps.get("key", ""), ps.get("device", ""), ps.get("ver", ""), self.client_address[0])
                return self.send_json(r)
            if p == "/api/v1/heartbeat":
                ps = self.params()
                r = auth_key(ps.get("key", ""), ps.get("device", ""), ps.get("ver", ""), self.client_address[0])
                return self.send_json(r)
            if p == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return
            self.send_html(page("404", "<div class='card'>404</div>"), 404)
        except Exception as e:  # noqa
            import traceback
            traceback.print_exc()
            try:
                self.send_json({"ok": False, "status": "server_error", "msg": str(e)}, 500)
            except Exception:
                pass

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path
        try:
            if p == "/admin/login":
                ps = self.params()
                if check_admin_pass(ps.get("pw", "")):
                    self.send_response(302)
                    self.send_header("Set-Cookie", "csgul_admin=%s; Path=/; HttpOnly" % admin_token())
                    self.send_header("Location", "/admin")
                    self.end_headers()
                    return
                time.sleep(0.6)
                return self.send_html(page("login", """<div class='card' style='max-width:360px;margin:60px auto'>
                  <h2>CSGUL KEY SERVER</h2>
                  <form method='post' action='/admin/login'>
                    <input type='password' name='pw' placeholder='Mat khau admin' style='width:100%'><br><br>
                    <button>Dang nhap</button>
                  </form>
                  <div class='err'>Mat khau sai</div></div>"""))
            if p in ("/api/v1/auth", "/api/v1/heartbeat"):
                ps = self.params()
                r = auth_key(ps.get("key", ""), ps.get("device", ""), ps.get("ver", ""), self.client_address[0])
                return self.send_json(r)

            if not self.is_admin():
                return self.send_json({"ok": False, "error": "unauthorized"}, 401)

            if p == "/admin/create":
                return self.post_create()
            if p == "/admin/key/update":
                return self.post_update()
            if p == "/admin/key/action":
                return self.post_action()
            if p == "/admin/bundles/upload":
                return self.post_bundle_upload()
            if p == "/admin/bundles/delete":
                return self.post_bundle_delete()
            if p == "/admin/version_default":
                ps = self.params()
                v = ps.get("version", "").strip()
                if v:
                    set_setting("default_version", v)
                return self.redirect("/admin/bundles")
            if p == "/api/v1/auth":
                ps = self.params()
                r = auth_key(ps.get("key", ""), ps.get("device", ""), ps.get("ver", ""), self.client_address[0])
                return self.send_json(r)
            if p == "/api/v1/heartbeat":
                ps = self.params()
                r = auth_key(ps.get("key", ""), ps.get("device", ""), ps.get("ver", ""), self.client_address[0])
                return self.send_json(r)
            self.send_json({"ok": False, "error": "not_found"}, 404)
        except Exception as e:  # noqa
            import traceback
            traceback.print_exc()
            try:
                self.send_json({"ok": False, "status": "server_error", "msg": str(e)}, 500)
            except Exception:
                pass

    # ---------------- admin pages ----------------
    def got_admin_list(self):
        u = urllib.parse.urlsplit(self.path)
        q = (dict(urllib.parse.parse_qsl(u.query)).get("q") or "").strip()
        con = db()
        if q:
            rows = con.execute("SELECT * FROM keys WHERE key LIKE ? OR note LIKE ? ORDER BY created_at DESC",
                               ("%" + q.upper() + "%", "%" + q + "%")).fetchall()
        else:
            rows = con.execute("SELECT * FROM keys ORDER BY created_at DESC LIMIT 500").fetchall()
        con.close()
        now = int(time.time())
        dv = get_setting("default_version", DEFAULT_VERSION)

        trs = []
        for r in rows:
            st, exp, rem = key_state(r, now)
            if st == "ok":
                badge = "<span class='ok'>hoat dong</span>"
            elif st == "expired":
                badge = "<span class='err'>het han</span>"
            else:
                badge = "<span class='err'>bi khoa</span>"
            if int(r["days"] or 0) == 0:
                left = "vinh vien"
            else:
                left = "%dd" % max(0, (rem + 86399) // 86400) if rem >= 0 else "-"
            trs.append(
                "<tr><td class='mono'><a href='/admin/key?k=%s'>%s</a></td><td>%s</td><td>%s</td>"
                "<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td class='muted'>%s</td></tr>" % (
                    urllib.parse.quote(r["key"]), esc(r["key"]), esc(r["plan"]), esc(left),
                    badge, esc(r["version"] or ("(default %s)" % dv)), esc(r["note"] or ""),
                    esc(fmt_time(r["expires_at"] or 0)),
                    esc((r["device"] or "")[:14])))
        if not trs:
            trs.append("<tr><td colspan='8' class='muted'>Chua co key nao</td></tr>")

        con = db()
        total = con.execute("SELECT COUNT(*) c FROM keys").fetchone()["c"]
        act = con.execute("SELECT COUNT(*) c FROM keys WHERE revoked=0").fetchone()["c"]
        con.close()

        body = """
        <h1>Quan ly key</h1>
        <div class='muted'>Tong: %d key — con hieu luc (chua khoa): %d — Version mac dinh: <b>%s</b></div>
        <div class='card'>
          <form method='post' action='/admin/create' class='row'>
            <select name='plan'>
              <option value='7d'>7 ngay</option>
              <option value='30d' selected>30 ngay</option>
              <option value='lifetime'>Vinh vien</option>
              <option value='custom'>Custom (so ngay)</option>
            </select>
            <input name='days' placeholder='so ngay (custom)' size='10'>
            <input name='version' placeholder='version (bo trong = mac dinh %s)' size='26'>
            <input name='note' placeholder='ghi chu' size='22'>
            <label><input type='checkbox' name='device_lock' value='1' checked> khoa thiet bi</label>
            <label><input type='checkbox' name='first_use' value='1' checked> tinh ngay tu lan dung dau</label>
            <button>Tao key</button>
          </form>
        </div>
        <form method='get' action='/admin' class='row' style='margin-bottom:8px'>
          <input name='q' value='%s' placeholder='tim key / ghi chu'>
          <button class='gray'>Tim</button>
        </form>
        <table><tr><th>KEY</th><th>GOI</th><th>CON LAI</th><th>TRANG THAI</th><th>VERSION</th>
        <th>GHI CHU</th><th>HET HAN</th><th>THIET BI</th></tr>%s</table>
        """ % (total, act, esc(dv), esc(dv), esc(q), "".join(trs))
        self.send_html(page("Keys", body, True))

    def got_key(self, query):
        k = dict(urllib.parse.parse_qsl(query)).get("k", "")
        row = find_key(k)
        if not row:
            return self.send_html(page("404", "<div class='card'>Khong tim thay key</div>", True), 404)
        now = int(time.time())
        st, exp, rem = key_state(row, now)
        days_left = "vinh vien" if int(row["days"] or 0) == 0 else str(max(0, (rem + 86399) // 86400))
        body = """
        <h1 class='mono'>%s</h1>
        <div class='muted'>Trang thai: %s — con lai: %s — tao luc: %s — kich hoat: %s</div>
        <div class='card'>
          <form method='post' action='/admin/key/update' class='row'>
            <input type='hidden' name='key' value='%s'>
            <label>Goi <select name='plan'>%s</select></label>
            <label>So ngay (custom) <input name='days' size='6' value='%s'></label>
            <label>Version <input name='version' value='%s' size='18'></label>
            <label>Het han (YYYY-MM-DD HH:MM:SS) <input name='expires' value='%s' size='20'></label>
            <label>Thiet bi <input name='device' value='%s' size='22'></label>
            <label><input type='checkbox' name='device_lock' value='1' %s> khoa thiet bi</label>
            <label><input type='checkbox' name='first_use' value='1' %s> tinh ngay tu lan dung dau</label>
            <button>Luu</button>
          </form>
        </div>
        <div class='card'>
          <form method='post' action='/admin/key/action' class='row'>
            <input type='hidden' name='key' value='%s'>
            <input name='days' size='5' placeholder='+ ngay'>
            <button name='act' value='extend' class='gray'>Cong them ngay</button>
            <button name='act' value='reset_device' class='gray'>Bo khoa thiet bi</button>
            <button name='act' value='toggle_revoke' class='gray'>%s</button>
            <button name='act' value='delete' class='red'>Xoa key</button>
          </form>
          <div class='muted'>Ghi chu hien tai: %s</div>
        </div>
        """ % (esc(row["key"]), esc(st), esc(days_left), esc(fmt_time(row["created_at"])),
               esc(fmt_time(row["activated_at"])), esc(row["key"]),
               "".join("<option value='%s'%s>%s</option>" % (p, " selected" if p == row["plan"] else "", p)
                       for p in ("7d", "30d", "lifetime", "custom")),
               esc(row["days"]), esc(row["version"]), esc(fmt_time(row["expires_at"] or 0)),
               esc(row["device"]),
               "checked" if row["device_lock"] else "",
               "checked" if row["first_use"] else "",
               esc(row["key"]), "Mo khoa" if row["revoked"] else "Khoa key", esc(row["note"]))
        self.send_html(page("Key", body, True))

    def got_bundles(self):
        con = db()
        rows = con.execute("SELECT * FROM bundles ORDER BY created_at DESC").fetchall()
        con.close()
        dv = get_setting("default_version", DEFAULT_VERSION)
        trs = []
        for r in rows:
            trs.append("<tr><td class='mono'>%s</td><td>%s</td><td>%.1f MB</td><td class='mono'>%s</td>"
                       "<td>%s</td><td>%s</td><td><form method='post' action='/admin/bundles/delete'>"
                       "<input type='hidden' name='version' value='%s'><button class='red'>Xoa</button></form></td></tr>"
                       % (esc(r["version"]), esc(r["filename"]), (r["size"] or 0) / 1048576.0,
                          esc(r["sha256"][:16] + "..."), esc(fmt_time(r["created_at"])), esc(r["note"]),
                          esc(r["version"])))
        if not trs:
            trs.append("<tr><td colspan='7' class='muted'>Chua co bundle nao</td></tr>")
        body = """
        <h1>Bundle (payload theo version)</h1>
        <div class='card'>
          <form method='post' action='/admin/version_default' class='row'>
            Version mac dinh: <input name='version' value='%s' size='14'>
            <button>Dat</button>
          </form>
          <div class='muted'>Client se tai bundle cua version ma key duoc gan (neu key khong gan version thi lay mac dinh).</div>
        </div>
        <div class='card'>
          <form method='post' action='/admin/bundles/upload' enctype='multipart/form-data' class='row'>
            Version <input name='version' placeholder='1.1.9' size='12'>
            <input type='file' name='file'>
            <input name='note' placeholder='ghi chu' size='16'>
            <button>Upload</button>
          </form>
        </div>
        <table><tr><th>VERSION</th><th>FILE</th><th>SIZE</th><th>SHA256</th><th>NGAY</th><th>NOTE</th><th></th></tr>%s</table>
        """ % (esc(dv), "".join(trs))
        self.send_html(page("Bundles", body, True))

    def post_create(self):
        ps = self.params()
        plan = ps.get("plan", "30d")
        if plan == "lifetime":
            days = 0
        elif plan in PLAN_DAYS:
            days = PLAN_DAYS[plan]
        else:
            try:
                days = max(1, int(ps.get("days") or 30))
            except ValueError:
                days = 30
        k = create_key(days=days, version=ps.get("version", "").strip(), note=ps.get("note", "").strip(),
                       device_lock=1 if ps.get("device_lock") else 0,
                       first_use=1 if ps.get("first_use") else 0)
        self.redirect("/admin/key?k=" + urllib.parse.quote(k))

    def post_update(self):
        ps = self.params()
        key = ps.get("key", "")
        row = find_key(key)
        if not row:
            return self.send_html(page("404", "Khong tim thay key", True), 404)
        plan = ps.get("plan", row["plan"])
        days = int(row["days"] or 0)
        if ps.get("plan") == "lifetime":
            days = 0
        elif ps.get("plan") == "7d":
            days = 7
        elif ps.get("plan") == "30d":
            days = 30
        elif ps.get("plan") == "custom":
            try:
                days = max(1, int(ps.get("days") or 1))
            except ValueError:
                days = days
        exp = row["expires_at"]
        if "expires" in ps and ps.get("expires", "").strip():
            ts = parse_time(ps.get("expires"))
            if ts >= 0:
                exp = ts
        con = db()
        con.execute("UPDATE keys SET plan=?, days=?, version=?, note=?, expires_at=?, device=?, "
                    "device_lock=?, first_use=? WHERE key=?",
                    (plan, days, ps.get("version", "").strip(), ps.get("note", row["note"]).strip(),
                     exp, ps.get("device", "").strip(),
                     1 if ps.get("device_lock") else 0,
                     1 if ps.get("first_use") else 0, row["key"]))
        con.commit()
        con.close()
        self.redirect("/admin/key?k=" + urllib.parse.quote(row["key"]))

    def post_action(self):
        ps = self.params()
        row = find_key(ps.get("key", ""))
        if not row:
            return self.send_html(page("404", "Khong tim thay key", True), 404)
        act = ps.get("act")
        con = db()
        if act == "delete":
            con.execute("DELETE FROM keys WHERE key=?", (row["key"],))
        elif act == "toggle_revoke":
            con.execute("UPDATE keys SET revoked=? WHERE key=?", (0 if row["revoked"] else 1, row["key"]))
        elif act == "reset_device":
            con.execute("UPDATE keys SET device='' WHERE key=?", (row["key"],))
        elif act == "extend":
            try:
                n = max(1, int(ps.get("days") or 0))
            except ValueError:
                n = 0
            if n:
                now = int(time.time())
                base = max(now, int(row["expires_at"] or 0))
                if int(row["days"] or 0) == 0:
                    con.execute("UPDATE keys SET expires_at=?, days=?, plan=? WHERE key=?",
                                (now + n * 86400, n, plan_of(n), row["key"]))
                else:
                    con.execute("UPDATE keys SET expires_at=? WHERE key=?", (base + n * 86400, row["key"]))
        con.commit()
        con.close()
        if act == "delete":
            return self.redirect("/admin")
        self.redirect("/admin/key?k=" + urllib.parse.quote(row["key"]))

    def post_bundle_upload(self):
        ctype = self.headers.get("Content-Type", "")
        raw = self.read_body(200 * 1024 * 1024)
        m = re.search(r'boundary=("?)([^";]+)\1', ctype)
        if not m:
            return self.send_html(page("loi", "<div class='card err'>Thieu boundary</div>", True), 400)
        boundary = m.group(2).encode()
        version = ""
        filename = "bundle.tgz"
        note = ""
        filedata = b""
        for part in raw.split(b"--" + boundary):
            if b"\r\n\r\n" not in part:
                continue
            head, data = part.split(b"\r\n\r\n", 1)
            if data.endswith(b"\r\n"):
                data = data[:-2]
            hs = head.decode("utf-8", "replace")
            if 'name="version"' in hs:
                version = data.decode("utf-8", "replace").strip()
            elif 'name="note"' in hs:
                note = data.decode("utf-8", "replace").strip()
            elif 'name="file"' in hs:
                fm = re.search(r'filename="([^"]*)"', hs)
                if fm and fm.group(1):
                    filename = os.path.basename(fm.group(1))
                    filedata = data
        if not version or not filedata:
            return self.send_html(page("loi", "<div class='card err'>Thieu version hoac file</div>", True), 400)
        if not re.match(r"^[A-Za-z0-9._-]{1,32}$", version):
            return self.send_html(page("loi", "<div class='card err'>version khong hop le</div>", True), 400)
        save_bundle(version, filename, filedata, note)
        self.redirect("/admin/bundles")

    def post_bundle_delete(self):
        ps = self.params()
        v = ps.get("version", "")
        con = db()
        con.execute("DELETE FROM bundles WHERE version=?", (v,))
        con.commit()
        con.close()
        self.redirect("/admin/bundles")

    def send_bundle(self, version):
        row = get_bundle(version)
        if not row:
            return self.send_json({"ok": False, "error": "bundle_not_found"}, 404)
        path = os.path.join(BUNDLE_DIR, os.path.basename(row["filename"]))
        if not os.path.isfile(path):
            return self.send_json({"ok": False, "error": "bundle_file_missing"}, 404)
        size = os.path.getsize(path)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("X-Bundle-Sha256", row["sha256"])
        self.end_headers()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(256 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)


# --------------------------------------------------------------------------
# Bundle helpers
# --------------------------------------------------------------------------
def save_bundle(version, filename, data, note=""):
    os.makedirs(BUNDLE_DIR, exist_ok=True)
    safe_name = "%s.tgz" % version
    path = os.path.join(BUNDLE_DIR, safe_name)
    with open(path, "wb") as f:
        f.write(data)
    sha = hashlib.sha256(data).hexdigest()
    con = db()
    con.execute("INSERT INTO bundles(version,filename,sha256,size,note,created_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(version) DO UPDATE SET filename=excluded.filename, sha256=excluded.sha256, "
                "size=excluded.size, note=excluded.note, created_at=excluded.created_at",
                (version, safe_name, sha, len(data), note, int(time.time())))
    con.commit()
    con.close()
    return sha


def add_bundle_from_file(version, path, note=""):
    with open(path, "rb") as f:
        data = f.read()
    return save_bundle(version, os.path.basename(path), data, note)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def cli():
    ap = argparse.ArgumentParser(description="CSGUL key server")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("serve", help="chay HTTP server")
    p.add_argument("--host", default="0.0.0.0")
    # [SUA CHO RENDER] doc PORT tu bien moi truong, fallback 8080
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8080)))
    p.add_argument("--admin-pass", default="")

    p = sub.add_parser("create")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--lifetime", action="store_true")
    p.add_argument("--version", default="")
    p.add_argument("--note", default="")
    p.add_argument("--no-lock", action="store_true")
    p.add_argument("--now", action="store_true", help="tinh han tu bay gio (khong cho lan dung dau)")

    p = sub.add_parser("list")
    p = sub.add_parser("show"); p.add_argument("key")
    p = sub.add_parser("setver"); p.add_argument("key"); p.add_argument("version")
    p = sub.add_parser("extend"); p.add_argument("key"); p.add_argument("days", type=int)
    p = sub.add_parser("revoke"); p.add_argument("key")
    p = sub.add_parser("unrevoke"); p.add_argument("key")
    p = sub.add_parser("delete"); p.add_argument("key")
    p = sub.add_parser("bundle-add"); p.add_argument("version"); p.add_argument("file"); p.add_argument("--note", default="")
    p = sub.add_parser("bundle-list")
    p = sub.add_parser("bundle-del"); p.add_argument("version")
    p = sub.add_parser("default-version"); p.add_argument("version")
    p = sub.add_parser("set-pass"); p.add_argument("password")

    args = ap.parse_args()
    init_db()
    cmd = args.cmd or "serve"

    if cmd == "serve":
        if getattr(args, "admin_pass", ""):
            set_admin_pass(args.admin_pass)
            print("[+] Da dat mat khau admin")
        # [SUA CHO RENDER] uu tien PORT tu env neu co
        port = int(os.environ.get("PORT", args.port))
        srv = ThreadingHTTPServer((args.host, port), Handler)
        print("[+] CSGUL key server chay tai http://%s:%d" % (args.host, port))
        print("[+] Admin: http://%s:%d/admin" % (args.host, port))
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\n[!] Dung server")
        return

    if cmd == "set-pass":
        set_admin_pass(args.password)
        print("[+] Da doi mat khau admin")
        return

    if cmd == "create":
        days = 0 if args.lifetime else args.days
        k = create_key(days=days, version=args.version, note=args.note,
                       device_lock=0 if args.no_lock else 1,
                       first_use=0 if args.now else 1)
        if args.now and days > 0:
            con = db()
            con.execute("UPDATE keys SET activated_at=?, expires_at=? WHERE key=?",
                        (int(time.time()), int(time.time()) + days * 86400, k))
            con.commit()
            con.close()
        print(k)
        return

    if cmd == "list":
        con = db()
        rows = con.execute("SELECT * FROM keys ORDER BY created_at DESC").fetchall()
        con.close()
        now = int(time.time())
        for r in rows:
            st, exp, rem = key_state(r, now)
            left = "vinh vien" if int(r["days"] or 0) == 0 else ("%dd" % max(0, (rem + 86399) // 86400))
            print("%-24s %-8s %-10s %-9s ver=%-8s dev=%-12s note=%s" % (
                r["key"], r["plan"], left, st, r["version"] or "(default)", (r["device"] or "")[:12], r["note"]))
        return

    if cmd == "show":
        r = find_key(args.key)
        if not r:
            print("not found"); sys.exit(1)
        print(json.dumps(dict(r), indent=2, ensure_ascii=False))
        return

    if cmd == "setver":
        con = db(); con.execute("UPDATE keys SET version=? WHERE key_norm=?", (args.version, norm_key(args.key)))
        con.commit(); con.close(); print("ok")
        return

    if cmd == "extend":
        r = find_key(args.key)
        if not r:
            print("not found"); sys.exit(1)
        now = int(time.time())
        base = max(now, int(r["expires_at"] or 0))
        con = db()
        con.execute("UPDATE keys SET expires_at=? WHERE key=?", (base + args.days * 86400, r["key"]))
        con.commit(); con.close(); print("ok")
        return

    if cmd in ("revoke", "unrevoke"):
        con = db(); con.execute("UPDATE keys SET revoked=? WHERE key_norm=?",
                                (1 if cmd == "revoke" else 0, norm_key(args.key)))
        con.commit(); con.close(); print("ok")
        return

    if cmd == "delete":
        con = db(); con.execute("DELETE FROM keys WHERE key_norm=?", (norm_key(args.key),))
        con.commit(); con.close(); print("ok")
        return

    if cmd == "bundle-add":
        sha = add_bundle_from_file(args.version, args.file, args.note)
        print("ok sha256=%s" % sha)
        return

    if cmd == "bundle-list":
        con = db()
        for r in con.execute("SELECT * FROM bundles ORDER BY created_at DESC"):
            print("%-12s %-24s %8.1fMB %s" % (r["version"], r["filename"], r["size"] / 1048576.0, r["sha256"][:16]))
        con.close()
        return

    if cmd == "bundle-del":
        con = db(); con.execute("DELETE FROM bundles WHERE version=?", (args.version,))
        con.commit(); con.close(); print("ok")
        return

    if cmd == "default-version":
        set_setting("default_version", args.version)
        print("ok")
        return


if __name__ == "__main__":
    cli()