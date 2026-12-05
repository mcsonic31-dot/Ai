"""
WebAnswer license server — tiny block/unblock server with Role Management.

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
    Body: {device_id, hostname, version}. Returns {allowed: true/false, role: string}."""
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
            # New user defaults to "user" role
            data["devices"][did] = {
                "device_id": did,
                "hostname": hostname,
                "version": version,
                "ip": ip,
                "first_seen": now,
                "last_seen": now,
                "blocked": False,
                "role": "user"
            }
        else:
            dev["last_seen"] = now
            if hostname:
                dev["hostname"] = hostname
            if version:
                dev["version"] = version
            dev["ip"] = ip
            # Ensure older records get a default role
            if "role" not in dev:
                dev["role"] = "user"
        _save(data)
        allowed = not data["devices"][did].get("blocked", False)
        user_role = data["devices"][did].get("role", "user")
        
    return jsonify({"allowed": allowed, "role": user_role})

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

# ── Admin UI (Advanced Dashboard) ────────────────────────────────────────────
ADMIN_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>WebAnswer Admin</title>
<link rel="icon" type="image/png" href="/icon.png">
<style>
 @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
 body{font-family:'Inter',sans-serif;background:#07080d;color:#dde1f5;margin:0;padding:40px;display:flex;flex-direction:column;align-items:center}
 .container{width:100%;max-width:1100px}
 h1{font-size:1.5rem;color:#fff;margin:0 0 10px}
 .stats{display:flex;gap:20px;margin-bottom:30px}
 .stat-card{background:#12141f;border:1px solid #1e2130;padding:15px 25px;border-radius:12px}
 .stat-card h2{font-size:1.8rem;margin:0;color:#5b5ef4}
 .stat-card p{font-size:.8rem;color:#7a7f9a;margin:5px 0 0;text-transform:uppercase;letter-spacing:.05em}
 .stat-card.blocked h2{color:#ef4444}
 table{width:100%;border-collapse:collapse;font-size:.9rem;background:#12141f;border-radius:12px;overflow:hidden}
 th,td{text-align:left;padding:14px 18px;border-bottom:1px solid #1e2130}
 th{color:#7a7f9a;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;background:#0d0f18}
 td.mono{font-family:Consolas,monospace;color:#a0a5c0}
 .b{display:inline-block;padding:6px 14px;border-radius:6px;border:none;cursor:pointer;font-weight:600;font-size:.8rem;transition:opacity .2s}
 .b:hover{opacity:0.8}
 .block{background:rgba(239,68,68,0.15);color:#f87171;border:1px solid rgba(239,68,68,0.3)}
 .unblock{background:rgba(16,185,129,0.15);color:#10b981;border:1px solid rgba(16,185,129,0.3)}
 .blocked{color:#ef4444;font-weight:600;display:flex;align-items:center;gap:6px}
 .active{color:#10b981;font-weight:600;display:flex;align-items:center;gap:6px}
 .dot{width:8px;height:8px;border-radius:50%}
 .dot.red{background:#ef4444}
 .dot.green{background:#10b981}
 input[type=password]{background:#12141f;border:1.5px solid #1e2130;color:#dde1f5;
   border-radius:8px;padding:12px 16px;font-size:1rem;width:100%;margin-bottom:15px;box-sizing:border-box}
 input[type=password]:focus{outline:none;border-color:#5b5ef4}
 .login{background:#12141f;border:1px solid #1e2130;padding:40px;border-radius:16px;width:100%;max-width:360px;margin-top:10vh;text-align:center}
 .login h1{color:#5b5ef4;margin-bottom:20px}
 .err{color:#f87171;font-size:.85rem;margin-top:10px}
 .btn-login{background:#5b5ef4;color:#fff;border:none;padding:12px;border-radius:8px;width:100%;font-size:1rem;cursor:pointer;font-weight:600}
 .btn-login:hover{background:#7b7ef8}
 .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
 .topbar a{color:#7a7f9a;text-decoration:none;font-size:.9rem}
 .topbar a:hover{color:#ef4444}
 
 /* Role Badges */
 .role{display:inline-block;padding:4px 10px;border-radius:20px;font-size:.75rem;font-weight:600;text-transform:uppercase}
 .role-owner{background:rgba(168,85,247,0.15);color:#c084fc;border:1px solid rgba(168,85,247,0.3)}
 .role-codev{background:rgba(244,63,94,0.15);color:#fb7185;border:1px solid rgba(244,63,94,0.3)}
 .role-admin{background:rgba(245,158,11,0.15);color:#fbbf24;border:1px solid rgba(245,158,11,0.3)}
 .role-user{background:rgba(56,189,248,0.15);color:#38bdf8;border:1px solid rgba(56,189,248,0.3)}
 
 select.role-select{background:#0d0f18;color:#fff;border:1px solid #1e2130;padding:6px 10px;border-radius:6px;font-size:.8rem;cursor:pointer;margin-right:8px}
</style></head><body>
{% if not authed %}
  <div class="login">
    <h1>Admin Login</h1>
    <form method="post">
      <input type="password" name="p" placeholder="Enter password..." autofocus>
      <button class="btn-login" type="submit">Enter Dashboard</button>
    </form>
    {% if wrong %}<div class="err">Incorrect password.</div>{% endif %}
  </div>
{% else %}
  <div class="container">
    <div class="topbar">
      <h1>WebAnswer Dashboard</h1>
      <a href="/admin">Log out</a>
    </div>
    
    <div class="stats">
      <div class="stat-card">
        <h2>{{ devices|length }}</h2>
        <p>Total Devices</p>
      </div>
      <div class="stat-card blocked">
        <h2>{{ blocked }}</h2>
        <p>Blocked Users</p>
      </div>
      <div class="stat-card" style="margin-left:auto; display:flex; align-items:center;">
        <a href="/admin?p={{ password }}" style="color:#5b5ef4; text-decoration:none; font-weight:600;">↻ Refresh Data</a>
      </div>
    </div>

    <table>
      <thead><tr><th>Hostname</th><th>Device ID</th><th>Version</th><th>Role</th><th>Last seen</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>
      {% for d in devices %}
        <tr>
          <td><strong>{{ d.hostname or "Unknown" }}</strong></td>
          <td class="mono">{{ d.device_id[:8] }}…</td>
          <td>{{ d.version }}</td>
          <td>
            <span class="role role-{{ d.role }}">{{ d.role }}</span>
          </td>
          <td>{{ d.last_seen_str }} <br><span style="font-size:0.75rem;color:#7a7f9a">{{ d.last_seen_exact }}</span></td>
          <td>
            {% if d.blocked %}
              <span class="blocked"><div class="dot red"></div>Blocked</span>
            {% else %}
              <span class="active"><div class="dot green"></div>Active</span>
            {% endif %}
          </td>
          <td style="display:flex; gap:10px; align-items:center;">
            <!-- Form to change Role -->
            <form method="post" style="margin:0; display:flex; gap:8px;">
              <input type="hidden" name="did" value="{{ d.device_id }}">
              <input type="hidden" name="p" value="{{ password }}">
              <select name="new_role" class="role-select">
                <option value="user" {% if d.role == 'user' %}selected{% endif %}>User</option>
                <option value="admin" {% if d.role == 'admin' %}selected{% endif %}>Admin</option>
                <option value="codev" {% if d.role == 'codev' %}selected{% endif %}>Co-dev</option>
                <option value="owner" {% if d.role == 'owner' %}selected{% endif %}>Owner</option>
              </select>
              <button class="b unblock" name="action" value="set_role" style="background:#12141f;border:1px solid #1e2130;color:#fff;">Update</button>
            </form>

            <!-- Form to Block/Unblock -->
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
  </div>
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
        new_role = request.form.get("new_role", "")
        
        with _DB_LOCK:
            data = _load()
            if did in data["devices"]:
                if action == "block":
                    data["devices"][did]["blocked"] = True
                elif action == "unblock":
                    data["devices"][did]["blocked"] = False
                elif action == "set_role" and new_role:
                    data["devices"][did]["role"] = new_role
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
