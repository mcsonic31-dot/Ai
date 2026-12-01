"""
WebAnswer license server — tiny block/unblock server.

Run:   python license_server.py
Then:  open http://localhost:5050/admin

Admin password: set the WA_ADMIN_PASSWORD env var, or change ADMIN_PASSWORD below.
Do NOT keep the default in production.
"""

from flask import Flask, request, jsonify, render_template_string, send_from_directory
import json
import os
import time
import threading
from datetime import datetime

ADMIN_PASSWORD = os.environ.get("WA_ADMIN_PASSWORD", "admin123")   # ← change this
PORT = 5050
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.json")

app = Flask(__name__)
_DB_LOCK = threading.Lock()          # guards all load/modify/save cycles

def _load():
    try:
        with open(DB) as f:
            return json.load(f)
    except Exception:
        return {"devices": {}}

def _save(data):
    tmp = DB + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, DB)              # atomic — a crash can't leave a half-written file

# ── Serve the Icon ───────────────────────────────────────────────────────────
@app.route("/icon.png")
def app_icon():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "icon.png", mimetype="image/png")

# ── API used by app.py ───────────────────────────────────────────────────────
@app.route("/checkin", methods=["GET", "POST"])
def checkin():
    # If UptimeRobot pings it via a web browser (GET), just say "I'm awake!"
    if request.method == "GET":
        return jsonify({"status": "awake", "allowed": True})

    """Client calls this on launch and every LICENSE_RECHECK_SECONDS.
    Body: {device_id, hostname, version}. Returns {allowed: true/false}."""
    body = request.get_json(silent=True) or {}
    did = str(body.get("device_id", "")).strip()
    if not did or len(did) > 64:
        return jsonify({"allowed": False, "error": "bad device_id"}), 400

    now = time.time()
    ip = (request.headers.get("X-Forwarded-For", request.remote_addr) or "").split(",")[0].strip()
    hostname = str(body.get("hostname", ""))[:64]
    version = str(body.get("version", ""))[:32]

    with _DB_LOCK:                   # one check-in at a time → no lost updates
        data = _load()
        dev = data["devices"].get(did)
        if not dev:
            data["devices"][did] = {
                "device_id": did,
                "hostname": hostname,
                "version": version,
                "ip": ip,
                "first_seen": now,
                "last_seen": now,
                "blocked": False,
            }
        else:
            dev["last_seen"] = now
            if hostname:
                dev["hostname"] = hostname
            if version:
                dev["version"] = version
            dev["ip"] = ip
        _save(data)
        allowed = not data["devices"][did].get("blocked", False)
    return jsonify({"allowed": allowed})

def _last_seen_str(ts):
    try:
        delta = max(0, int(time.time() - ts))
        if delta < 60:
            return f"{delta}s ago"
        if delta < 3600:
            return f"{delta // 60}m ago"
        if delta < 86400:
            return f"{delta // 3600}h ago"
        return f"{delta // 86400}d ago"
    except Exception:
        return "—"

# ── Admin UI (simple HTML, no login page — just a password field) ────────────
ADMIN_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>WebAnswer admin</title>
<link rel="icon" type="image/png" href="/icon.png">
<style>
 body{font-family:system-ui,Segoe UI,sans-serif;background:#0d0f18;color:#dde1f5;margin:0;padding:30px}
 h1{font-size:1.3rem;margin:0 0 16px}
 table{width:100%;border-collapse:collapse;font-size:.85rem;margin-top:16px}
 th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #1e2130}
 th{color:#7a7f9a;font-size:.72rem;text-transform:uppercase;letter-spacing:.06em}
 td.mono{font-family:Consolas,monospace;color:#8a90ad}
 .b{display:inline-block;padding:4px 12px;border-radius:6px;border:none;cursor:pointer;font-weight:600;font-size:.78rem}
 .block{background:#ef4444;color:#fff}.unblock{background:#10b981;color:#fff}
 .blocked{color:#ef4444;font-weight:600}.active{color:#10b981;font-weight:600}
 input[type=password]{background:#12141f;border:1.5px solid #1e2130;color:#dde1f5;
   border-radius:8px;padding:9px 12px;font-size:.9rem;margin-right:8px}
 .login{max-width:340px;margin:80px auto;text-align:center}
 .err{color:#f87171;font-size:.8rem;margin-top:8px}
 .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}
 .dim{color:#7a7f9a;font-size:.85rem}
</style></head><body>
{% if not authed %}
  <div class="login">
    <h1>WebAnswer admin</h1>
    <form method="post">
      <input type="password" name="p" placeholder="Password" autofocus>
      <button class="b unblock" type="submit">Enter</button>
    </form>
    {% if wrong %}<div class="err">Wrong password.</div>{% endif %}
  </div>
{% else %}
  <div class="topbar">
    <h1 style="margin:0">WebAnswer devices</h1>
    <a href="/admin" class="dim">Log out</a>
  </div>
  <div class="dim">Total: {{ devices|length }} · Blocked: {{ blocked }} ·
    <a href="/admin?p={{ password }}" style="color:#8a90ad">Refresh</a></div>
  <table>
    <thead><tr><th>Hostname</th><th>Device ID</th><th>Version</th><th>IP</th><th>Last seen</th><th>Status</th><th></th></tr></thead>
    <tbody>
    {% for d in devices %}
      <tr>
        <td>{{ d.hostname or "—" }}</td>
        <td class="mono">{{ d.device_id[:8] }}…</td>
        <td>{{ d.version }}</td>
        <td class="mono">{{ d.ip }}</td>
        <td>{{ d.last_seen_str }} <span class="dim">({{ d.last_seen_exact }})</span></td>
        <td>{% if d.blocked %}<span class="blocked">Blocked</span>{% else %}<span class="active">Active</span>{% endif %}</td>
        <td>
          <form method="post" style="margin:0">
            <input type="hidden" name="did" value="{{ d.device_id }}">
            <input type="hidden" name="p" value="{{ password }}">
            {% if d.blocked %}
              <button class="b unblock" name="action" value="unblock">Unblock</button>
            {% else %}
              <button class="b block" name="action" value="block">Block</button>
            {% endif %}
          </form>
        </td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
{% endif %}
</body></html>"""

@app.route("/admin", methods=["GET", "POST"])
def admin():
    pw = (request.form.get("p") or request.args.get("p", "")).strip()
    authed = (pw == ADMIN_PASSWORD)
    wrong = bool(pw) and not authed

    if request.method == "POST" and authed:
        did = request.form.get("did", "")
        action = request.form.get("action", "")
        with _DB_LOCK:
            data = _load()
            if did in data["devices"]:
                data["devices"][did]["blocked"] = (action == "block")
                _save(data)

    data = _load()
    devices = list(data["devices"].values())
    for d in devices:
        d["last_seen_str"] = _last_seen_str(d.get("last_seen", 0))
        try:
            d["last_seen_exact"] = datetime.fromtimestamp(d["last_seen"]).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            d["last_seen_exact"] = "—"
    devices.sort(key=lambda d: -d.get("last_seen", 0))
    return render_template_string(ADMIN_HTML, authed=authed, wrong=wrong,
                                  devices=devices, blocked=sum(1 for d in devices if d.get("blocked")),
                                  password=pw if authed else "")

if __name__ == "__main__":
    print(f"🛡  License server on http://localhost:{PORT}")
    print(f"    Admin page:  http://localhost:{PORT}/admin")
    # Render assigns its own PORT environment variable. This handles both.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", PORT)), debug=False)
