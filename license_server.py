"""
Surface license server — block/unblock, roles, and live online/offline status.
"""

from flask import Flask, request, jsonify, render_template_string, send_from_directory
import hmac
import json
import os
import time
import threading
import secrets
from datetime import datetime, timezone

ADMIN_PASSWORD = os.environ.get("WA_ADMIN_PASSWORD", "admin123")   # ← change this!
PORT = 5050
# Check-ins run every 60 seconds in Surface; allow for normal scheduling/network jitter.
ONLINE_WINDOW_SECONDS = 150
VALID_ROLES = {"user", "admin", "codev", "owner"}
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.json")

app = Flask(__name__)
_DB_LOCK = threading.Lock()

def _load():
    try:
        with open(DB, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}
    # Keep old license databases compatible while storing the shared room in
    # the same durable JSON database used by the existing deployment.
    data.setdefault("devices", {})
    data.setdefault("messages", [])
    data.setdefault("message_seq", 0)

    # Migrate older device records in memory while preserving all existing data.
    devices = data.get("devices")
    if not isinstance(devices, dict):
        devices = {}
        data["devices"] = devices
    for device_id, device in devices.items():
        if not isinstance(device, dict):
            devices[device_id] = device = {"device_id": str(device_id)}
        role = str(device.get("role") or device.get("rank") or "user").strip().lower()
        if role not in VALID_ROLES:
            role = "user"
        device["role"] = role
        device["rank"] = role
        device.setdefault("device_id", str(device_id))
        device.setdefault("display_name", device.get("username") or device.get("hostname") or "Unknown")
        device.setdefault("username", device.get("display_name") or device.get("hostname") or "Unknown")
        device.setdefault("platform", "")
        device.setdefault("version", "")
        device.setdefault("ip", "")
        device.setdefault("first_seen", device.get("registered_at", 0))
        device.setdefault("registered_at", device.get("first_seen", 0))
        device.setdefault("last_seen", 0)
        device.setdefault("blocked", False)
    return data


def _timestamp(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _is_online(device, now=None):
    now = time.time() if now is None else now
    last_seen = _timestamp(device.get("last_seen", 0)) if isinstance(device, dict) else 0.0
    return last_seen > 0 and max(0.0, now - last_seen) <= ONLINE_WINDOW_SECONDS

def _save(data):
    tmp = DB + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, DB)

@app.route("/icon.png")
def app_icon():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "icon.png", mimetype="image/png")

@app.route("/checkin", methods=["GET", "POST"])
def checkin():
    if request.method == "GET":
        return jsonify({"status": "awake", "allowed": True})

    body = request.get_json(silent=True) or {}
    did = str(body.get("device_id", "")).strip()
    if not did or len(did) > 64:
        return jsonify({"allowed": False, "error": "bad device_id"}), 400

    now = time.time()
    ip = (request.headers.get("X-Forwarded-For", request.remote_addr) or "").split(",")[0].strip()
    hostname = str(body.get("hostname", ""))[:64]
    display_name = str(body.get("display_name") or body.get("username") or hostname or "Unknown")[:64]
    version = str(body.get("version", ""))[:32]
    platform_name = str(body.get("platform", ""))[:80]

    with _DB_LOCK:
        data = _load()
        dev = data["devices"].get(did)
        if not dev:
            dev = {
                "device_id": did, "hostname": hostname, "display_name": display_name,
                "username": display_name, "version": version, "platform": platform_name,
                "ip": ip, "first_seen": now, "registered_at": now, "last_seen": now,
                "blocked": False, "role": "user", "rank": "user"
            }
            data["devices"][did] = dev
        else:
            dev["last_seen"] = now
            if hostname: dev["hostname"] = hostname
            if display_name and display_name != "Unknown":
                dev["display_name"] = display_name
                dev["username"] = display_name
            if version: dev["version"] = version
            if platform_name: dev["platform"] = platform_name
            dev["ip"] = ip
            dev.setdefault("first_seen", now)
            dev.setdefault("registered_at", dev.get("first_seen", now))
            role = str(dev.get("role") or dev.get("rank") or "user").strip().lower()
            if role not in VALID_ROLES: role = "user"
            dev["role"] = role
            dev["rank"] = role
        # A stable per-device token prevents users from impersonating each other
        # by simply supplying another device ID to the chat API.
        if not isinstance(dev.get("chat_token"), str) or len(dev.get("chat_token", "")) < 24:
            dev["chat_token"] = secrets.token_urlsafe(32)
        _save(data)
        allowed = not data["devices"][did].get("blocked", False)
        user_role = data["devices"][did].get("role", "user")
        chat_token = data["devices"][did]["chat_token"]
        
    return jsonify({"allowed": allowed, "role": user_role, "rank": user_role, "chat_token": chat_token})

# ── Shared community chat ────────────────────────────────────────────────────
_CHAT_RATE = {}
_CHAT_RATE_LOCK = threading.Lock()
_CHAT_MAX_LENGTH = 2000
_CHAT_MAX_HISTORY = 2000


def _chat_authenticated_device():
    did = str(request.headers.get("X-Device-ID", "")).strip()
    token = str(request.headers.get("X-Chat-Token", "")).strip()
    if not did or len(did) > 64 or not token:
        return None, (jsonify({"error": "A valid Surface chat session is required. Restart Surface to refresh its session."}), 401)
    with _DB_LOCK:
        data = _load()
        dev = data.get("devices", {}).get(did)
        if not isinstance(dev, dict):
            return None, (jsonify({"error": "This device has not registered with the Surface license server."}), 401)
        saved = str(dev.get("chat_token", ""))
        if not saved or not hmac.compare_digest(token.encode("utf-8"), saved.encode("utf-8")):
            return None, (jsonify({"error": "Invalid chat session. Restart Surface to refresh your session."}), 401)
        if dev.get("blocked", False):
            return None, (jsonify({"error": "This device is blocked from using Surface chat."}), 403)
        return (did, str(dev.get("hostname") or "Surface user")[:64]), None


def _chat_public(message, did):
    return {
        "id": int(message.get("id", 0)),
        "name": str(message.get("name") or "Surface user")[:64],
        "text": str(message.get("text") or "")[:_CHAT_MAX_LENGTH],
        "created_at": str(message.get("created_at") or ""),
        "is_mine": str(message.get("sender_id") or "") == did,
    }


@app.route("/chat/messages", methods=["GET", "POST"])
def chat_messages():
    device, auth_error = _chat_authenticated_device()
    if auth_error:
        return auth_error
    did, display_name = device

    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        raw_text = body.get("text", "")
        if not isinstance(raw_text, str):
            return jsonify({"error": "Message text must be plain text."}), 400
        message_text = "".join(ch for ch in raw_text.strip() if ch in "\n\t" or ord(ch) >= 32)
        if not message_text:
            return jsonify({"error": "Write a message before sending."}), 400
        if len(message_text) > _CHAT_MAX_LENGTH:
            return jsonify({"error": "Messages can contain up to 2,000 characters."}), 400

        now = time.time()
        with _CHAT_RATE_LOCK:
            recent = [t for t in _CHAT_RATE.get(did, []) if now - t < 10]
            if len(recent) >= 5:
                _CHAT_RATE[did] = recent
                return jsonify({"error": "You're sending messages too quickly. Wait a few seconds."}), 429
            recent.append(now)
            _CHAT_RATE[did] = recent

        with _DB_LOCK:
            data = _load()
            # Recheck block status at write-time in case an administrator blocked
            # the device after the request's initial authentication.
            current = data.get("devices", {}).get(did, {})
            if not isinstance(current, dict) or current.get("blocked", False):
                return jsonify({"error": "This device is blocked from using Surface chat."}), 403
            data["message_seq"] = int(data.get("message_seq", 0) or 0) + 1
            item = {
                "id": data["message_seq"], "sender_id": did,
                "name": str(current.get("hostname") or display_name)[:64],
                "text": message_text,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            messages = data.get("messages", [])
            if not isinstance(messages, list):
                messages = []
            messages.append(item)
            data["messages"] = messages[-_CHAT_MAX_HISTORY:]
            _save(data)
        return jsonify({"message": _chat_public(item, did)}), 201

    try:
        after = max(0, int(request.args.get("after", "0")))
    except (TypeError, ValueError):
        after = 0
    try:
        limit = min(100, max(1, int(request.args.get("limit", "100"))))
    except (TypeError, ValueError):
        limit = 100
    with _DB_LOCK:
        data = _load()
        messages = data.get("messages", [])
        if not isinstance(messages, list):
            messages = []
        if after > 0:
            selected = [m for m in messages if isinstance(m, dict) and int(m.get("id", 0) or 0) > after][:limit]
        else:
            selected = [m for m in messages if isinstance(m, dict)][-limit:]
        latest_id = max([int(m.get("id", 0) or 0) for m in messages if isinstance(m, dict)] or [0])
    return jsonify({"messages": [_chat_public(m, did) for m in selected], "latest_id": latest_id})


def _last_seen_str(ts):
    try:
        delta = max(0, int(time.time() - ts))
        if delta < 60: return f"{delta}s ago"
        if delta < 3600: return f"{delta // 60}m ago"
        if delta < 86400: return f"{delta // 3600}h ago"
        return f"{delta // 86400}d ago"
    except Exception:
        return "—"

# ── Admin UI ─────────────────────────────────────────────────────────────────
ADMIN_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Surface Admin</title>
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
 table{width:100%;border-collapse:collapse;font-size:.9rem;background:#12141f;border-radius:12px;overflow:hidden}
 th,td{text-align:left;padding:14px 18px;border-bottom:1px solid #1e2130}
 th{color:#7a7f9a;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;background:#0d0f18}
 td.mono{font-family:Consolas,monospace;color:#a0a5c0}
 .b{display:inline-block;padding:6px 14px;border-radius:6px;border:none;cursor:pointer;font-weight:600;font-size:.8rem;transition:opacity .2s}
 .b:hover{opacity:0.8}
 .block{background:rgba(239,68,68,0.15);color:#f87171;border:1px solid rgba(239,68,68,0.3)}
 .unblock{background:rgba(16,185,129,0.15);color:#10b981;border:1px solid rgba(16,185,129,0.3)}
 
 /* Clean Text Status (No Dots) */
 .status-online{color:#10b981;font-weight:600}
 .status-offline{color:#ef4444;font-weight:600}
 
 input[type=password]{background:#12141f;border:1.5px solid #1e2130;color:#dde1f5;border-radius:8px;padding:12px 16px;font-size:1rem;width:100%;margin-bottom:15px;box-sizing:border-box}
 .login{background:#12141f;border:1px solid #1e2130;padding:40px;border-radius:16px;width:100%;max-width:360px;margin-top:10vh;text-align:center}
 .login h1{color:#5b5ef4;margin-bottom:20px}
 .err{color:#f87171;font-size:.85rem;margin-top:10px}
 .btn-login{background:#5b5ef4;color:#fff;border:none;padding:12px;border-radius:8px;width:100%;font-size:1rem;cursor:pointer;font-weight:600}
 
 .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
 .topbar .actions a{color:#7a7f9a;text-decoration:none;font-size:.9rem;margin-left:20px;transition:color .15s}
 .topbar .actions a:hover{color:#fff}
 
 .role{display:inline-block;padding:4px 10px;border-radius:20px;font-size:.75rem;font-weight:600;text-transform:uppercase}
 .role-owner{background:rgba(168,85,247,0.15);color:#c084fc;border:1px solid rgba(168,85,247,0.3)}
 .role-codev{background:rgba(244,63,94,0.15);color:#fb7185;border:1px solid rgba(244,63,94,0.3)}
 .role-admin{background:rgba(245,158,11,0.15);color:#fbbf24;border:1px solid rgba(245,158,11,0.3)}
 .role-user{background:rgba(56,189,248,0.15);color:#38bdf8;border:1px solid rgba(56,189,248,0.3)}
 
 select.role-select{background:#0d0f18;color:#fff;border:1px solid #1e2130;padding:6px 10px;border-radius:6px;font-size:.8rem;cursor:pointer;margin-right:8px}
</style>
<script>
  // Smooth auto-refresh every 15 seconds
  setInterval(function() {
    // Append the password so the server doesn't return the login page!
    const currentPw = "{{ password }}";
    const url = "/admin?p=" + encodeURIComponent(currentPw);
    
    fetch(url)
      .then(r => r.text())
      .then(html => {
        const doc = new DOMParser().parseFromString(html, 'text/html');
        const newTbody = doc.querySelector('tbody');
        if (newTbody) document.querySelector('tbody').innerHTML = newTbody.innerHTML;
      })
      .catch(e => console.log("Auto-refresh error:", e));
  }, 15000);
</script>
</head><body>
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
      <h1>Surface Dashboard</h1>
      <div class="actions">
        <a href="/admin?p={{ password }}">↻ Refresh</a>
        <a href="/admin">Log out</a>
      </div>
    </div>
    
    <div class="stats">
      <div class="stat-card">
        <h2>{{ devices|length }}</h2>
        <p>Total Devices</p>
      </div>
      <div class="stat-card">
        <h2>{{ blocked }}</h2>
        <p>Blocked Users</p>
      </div>
      <div class="stat-card" style="margin-left:auto; display:flex; align-items:center;">
        <span style="color:#7a7f9a; font-size:0.9rem;">Auto-refreshing every 15s</span>
      </div>
    </div>

    <table>
      <thead><tr><th>Username / Device</th><th>Device ID</th><th>Platform</th><th>Version</th><th>Rank</th><th>Last seen</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>
      {% for d in devices %}
        <tr>
          <td><strong>{{ d.display_name or d.hostname or "Unknown" }}</strong></td>
          <td class="mono">{{ d.device_id[:8] }}…</td>
          <td>{{ d.platform or "—" }}</td>
          <td>{{ d.version }}</td>
          <td><span class="role role-{{ d.role }}">{{ d.rank or d.role }}</span></td>
          <td>{{ d.last_seen_str }}</td>
          <td>
            {% if d.blocked %}
              <span class="status-offline">Blocked</span>
            {% elif d.status == 'online' %}
              <span class="status-online">Online</span>
            {% else %}
              <span class="status-offline">Offline</span>
            {% endif %}
          </td>
          <td style="display:flex; gap:10px; align-items:center;">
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


@app.route("/admin/users.json", methods=["GET"])
def admin_users_json():
    """Return the read-only user list requested by the Surface desktop app.

    The admin password is accepted only in the X-Admin-Password header; it is
    never placed in the URL or returned in the response.
    """
    supplied = request.headers.get("X-Admin-Password", "")
    expected = str(ADMIN_PASSWORD or "")
    if not expected or not hmac.compare_digest(str(supplied).encode("utf-8"), expected.encode("utf-8")):
        return jsonify({"error": "Unauthorized. Check the license-server admin password."}), 401

    with _DB_LOCK:
        data = _load()
        devices = data.get("devices", {}) if isinstance(data, dict) else {}
        if not isinstance(devices, dict):
            devices = {}
        rows = list(devices.items())

    def _last_seen_value(item):
        device = item[1]
        try:
            return float(device.get("last_seen", 0) or 0) if isinstance(device, dict) else 0.0
        except (TypeError, ValueError):
            return 0.0

    rows.sort(key=_last_seen_value, reverse=True)
    users = []
    for device_id, device in rows[:500]:
        if not isinstance(device, dict):
            continue
        last_seen = _timestamp(device.get("last_seen", 0))
        online = _is_online(device)
        rank = str(device.get("rank") or device.get("role") or "user").strip().lower()
        if rank not in VALID_ROLES:
            rank = "user"
        users.append({
            "id": str(device.get("device_id") or device_id),
            "name": str(device.get("display_name") or device.get("hostname") or "Unknown")[:64],
            "display_name": str(device.get("display_name") or device.get("username") or device.get("hostname") or "Unknown")[:64],
            "username": str(device.get("username") or device.get("display_name") or device.get("hostname") or "Unknown")[:64],
            "hostname": str(device.get("hostname") or "")[:64],
            "platform": str(device.get("platform") or "")[:80],
            "version": str(device.get("version") or "")[:32],
            "ip": str(device.get("ip") or "")[:64],
            "first_seen": _timestamp(device.get("first_seen", 0)),
            "registered_at": _timestamp(device.get("registered_at", device.get("first_seen", 0))),
            "last_seen": last_seen,
            "blocked": bool(device.get("blocked", False)),
            "role": rank,
            "rank": rank,
            "online": online,
            "status": "online" if online else "offline",
        })

    return jsonify({"users": users, "admin_url": request.url_root.rstrip("/") + "/admin"})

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
                if action == "block": data["devices"][did]["blocked"] = True
                elif action == "unblock": data["devices"][did]["blocked"] = False
                elif action == "set_role" and new_role in VALID_ROLES:
                    data["devices"][did]["role"] = new_role
                    data["devices"][did]["rank"] = new_role
                _save(data)

    data = _load()
    devices = list(data["devices"].values())
    now = time.time()
    
    for d in devices:
        d["last_seen_str"] = _last_seen_str(d.get("last_seen", 0))
        d["role"] = str(d.get("role") or d.get("rank") or "user").lower()
        d["rank"] = d["role"]
        # Surface checks in about every 60 seconds. Use a 150-second grace window
        # so ordinary scheduling jitter does not make connected users flicker offline.
        d["status"] = "online" if _is_online(d, now) else "offline"
            
    devices.sort(key=lambda d: -d.get("last_seen", 0))
    
    return render_template_string(ADMIN_HTML, authed=authed, wrong=wrong,
                                  devices=devices, blocked=sum(1 for d in devices if d.get("blocked")),
                                  password=pw if authed else "")

if __name__ == "__main__":
    print(f"🛡  License server on http://localhost:{PORT}")"""
Surface license server — roles, subscription plans, access control, and live presence.
"""

from flask import Flask, request, jsonify, render_template_string, send_from_directory
import hmac
import json
import os
import time
import threading
import secrets
from datetime import datetime, timezone

ADMIN_PASSWORD = os.environ.get("WA_ADMIN_PASSWORD", "admin123")   # ← change this!
PORT = 5050
# Check-ins run every 60 seconds in Surface; allow for normal scheduling/network jitter.
ONLINE_WINDOW_SECONDS = 150
VALID_ROLES = {"user", "admin", "codev", "owner"}
VALID_SUBSCRIPTION_PLANS = {"pro", "max", "ultra"}
UNASSIGNED_SUBSCRIPTION_PLAN = "unassigned"
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.json")

app = Flask(__name__)
_DB_LOCK = threading.Lock()

def _load():
    try:
        with open(DB, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}
    # Keep old license databases compatible while storing the shared room in
    # the same durable JSON database used by the existing deployment.
    data.setdefault("devices", {})
    data.setdefault("messages", [])
    data.setdefault("message_seq", 0)

    # Migrate older device records in memory while preserving all existing data.
    devices = data.get("devices")
    if not isinstance(devices, dict):
        devices = {}
        data["devices"] = devices
    for device_id, device in devices.items():
        if not isinstance(device, dict):
            devices[device_id] = device = {"device_id": str(device_id)}
        role = str(device.get("role") or device.get("rank") or "user").strip().lower()
        if role not in VALID_ROLES:
            role = "user"
        device["role"] = role
        device["rank"] = role
        device.setdefault("device_id", str(device_id))
        device.setdefault("display_name", device.get("username") or device.get("hostname") or "Unknown")
        device.setdefault("username", device.get("display_name") or device.get("hostname") or "Unknown")
        device.setdefault("platform", "")
        device.setdefault("version", "")
        device.setdefault("ip", "")
        device.setdefault("first_seen", device.get("registered_at", 0))
        device.setdefault("registered_at", device.get("first_seen", 0))
        device.setdefault("last_seen", 0)
        device.setdefault("blocked", False)
        plan = str(device.get("subscription_plan") or device.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN).strip().lower()
        # The former Free tier has been retired. Existing Free/unknown records
        # become unassigned and must be activated by the owner after payment.
        if plan not in VALID_SUBSCRIPTION_PLANS:
            plan = UNASSIGNED_SUBSCRIPTION_PLAN
        device["subscription_plan"] = plan
        device["plan"] = plan
        device["subscription_status"] = "active" if plan in VALID_SUBSCRIPTION_PLANS or role in {"owner", "codev"} else "inactive"
    return data


def _timestamp(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _is_online(device, now=None):
    now = time.time() if now is None else now
    if isinstance(device, dict) and device.get("session_active") is False:
        return False
    last_seen = _timestamp(device.get("last_seen", 0)) if isinstance(device, dict) else 0.0
    return last_seen > 0 and max(0.0, now - last_seen) <= ONLINE_WINDOW_SECONDS

def _save(data):
    tmp = DB + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, DB)

@app.route("/icon.png")
def app_icon():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "icon.png", mimetype="image/png")

@app.route("/checkin", methods=["GET", "POST"])
def checkin():
    if request.method == "GET":
        return jsonify({"status": "awake", "allowed": True})

    body = request.get_json(silent=True) or {}
    did = str(body.get("device_id", "")).strip()
    if not did or len(did) > 64:
        return jsonify({"allowed": False, "error": "bad device_id"}), 400

    now = time.time()
    ip = (request.headers.get("X-Forwarded-For", request.remote_addr) or "").split(",")[0].strip()
    hostname = str(body.get("hostname", ""))[:64]
    display_name = str(body.get("display_name") or body.get("username") or hostname or "Unknown")[:64]
    version = str(body.get("version", ""))[:32]
    platform_name = str(body.get("platform", ""))[:80]
    supplied_token = str(request.headers.get("X-Chat-Token", "") or "")

    with _DB_LOCK:
        data = _load()
        dev = data["devices"].get(did)
        newly_registered = not isinstance(dev, dict)
        if newly_registered:
            dev = {
                "device_id": did, "hostname": hostname, "display_name": display_name,
                "username": display_name, "version": version, "platform": platform_name,
                "ip": ip, "first_seen": now, "registered_at": now, "last_seen": now,
                "session_active": True,
                "blocked": False, "role": "user", "rank": "user",
                "subscription_plan": UNASSIGNED_SUBSCRIPTION_PLAN, "plan": UNASSIGNED_SUBSCRIPTION_PLAN,
                "chat_token": secrets.token_urlsafe(32),
            }
            data["devices"][did] = dev
            saved_token = ""
        else:
            saved_token = str(dev.get("chat_token", "") or "")
            # A device ID is an identifier, not an authenticator. If a caller
            # supplies a token it must match; without proof we never disclose
            # an existing device's token in the response.
            if saved_token and supplied_token and not hmac.compare_digest(
                    supplied_token.encode("utf-8"), saved_token.encode("utf-8")):
                return jsonify({"allowed": False, "error": "Invalid device session token."}), 401
            dev["last_seen"] = now
            dev["session_active"] = True
            if hostname:
                dev["hostname"] = hostname
            if display_name and display_name != "Unknown":
                dev["display_name"] = display_name
                dev["username"] = display_name
            if version:
                dev["version"] = version
            if platform_name:
                dev["platform"] = platform_name
            dev["ip"] = ip
            dev.setdefault("first_seen", now)
            dev.setdefault("registered_at", dev.get("first_seen", now))
            role = str(dev.get("role") or dev.get("rank") or "user").strip().lower()
            if role not in VALID_ROLES:
                role = "user"
            dev["role"] = role
            dev["rank"] = role
            if not saved_token:
                # One-time token creation for legacy records predating chat sessions.
                dev["chat_token"] = secrets.token_urlsafe(32)

        _save(data)
        allowed = not dev.get("blocked", False)
        user_role = dev.get("role", "user")
        subscription_plan = dev.get("subscription_plan", UNASSIGNED_SUBSCRIPTION_PLAN)
        current_token = str(dev.get("chat_token", "") or "")
        token_proven = bool(supplied_token and current_token and hmac.compare_digest(
            supplied_token.encode("utf-8"), current_token.encode("utf-8")))
        # Return a token only on first registration, one-time legacy token
        # creation, or after the caller proves possession of the saved token.
        return_token = newly_registered or not saved_token or token_proven

    response = {"allowed": allowed, "role": user_role, "rank": user_role,
                "subscription_plan": subscription_plan, "plan": subscription_plan,
                "subscription_status": "active" if subscription_plan in VALID_SUBSCRIPTION_PLANS or user_role in {"owner", "codev"} else "inactive"}
    if return_token and current_token:
        response["chat_token"] = current_token
    return jsonify(response)


@app.route("/checkout", methods=["POST"])
def checkout():
    """Mark an authenticated Surface device offline when the desktop app exits."""
    body = request.get_json(silent=True) or {}
    did = str(request.headers.get("X-Device-ID", "")).strip()
    token = str(request.headers.get("X-Chat-Token", "")).strip()
    body_did = str(body.get("device_id", "")).strip()
    if not did or len(did) > 64 or not token or (body_did and body_did != did):
        return jsonify({"ok": False, "error": "A valid device session is required."}), 401

    with _DB_LOCK:
        data = _load()
        dev = data.get("devices", {}).get(did)
        if not isinstance(dev, dict):
            return jsonify({"ok": False, "error": "This device is not registered."}), 401
        saved = str(dev.get("chat_token", ""))
        if not saved or not hmac.compare_digest(token.encode("utf-8"), saved.encode("utf-8")):
            return jsonify({"ok": False, "error": "Invalid device session."}), 401
        dev["session_active"] = False
        dev["last_offline"] = time.time()
        _save(data)

    return jsonify({"ok": True, "online": False})


def _owner_authenticated_device():
    """Authenticate a device session and require its server-assigned owner role."""
    did = str(request.headers.get("X-Device-ID", "")).strip()
    token = str(request.headers.get("X-Chat-Token", "")).strip()
    if not did or len(did) > 64 or not token:
        return None, (jsonify({"error": "A valid Surface owner session is required."}), 401)
    with _DB_LOCK:
        data = _load()
        dev = data.get("devices", {}).get(did)
        if not isinstance(dev, dict):
            return None, (jsonify({"error": "This device is not registered."}), 401)
        saved = str(dev.get("chat_token", ""))
        if not saved or not hmac.compare_digest(token.encode("utf-8"), saved.encode("utf-8")):
            return None, (jsonify({"error": "Invalid Surface owner session."}), 401)
        role = str(dev.get("role") or dev.get("rank") or "user").strip().lower()
        if dev.get("blocked", False) or role != "owner":
            return None, (jsonify({"error": "Only an authenticated Owner device can manage subscriptions and user ranks."}), 403)
        if dev.get("session_active") is False or not _is_online(dev):
            return None, (jsonify({"error": "Open Surface on your Owner device and retry. The Owner device must be online to manage plans or ranks."}), 403)
    return did, None


@app.route("/admin/subscription.json", methods=["POST"])
def admin_set_subscription_plan():
    """Set a device's subscription plan; only an authenticated owner device may do so."""
    owner_id, auth_error = _owner_authenticated_device()
    if auth_error:
        return auth_error
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    target_id = str(body.get("device_id", "")).strip()
    plan = str(body.get("plan", "")).strip().lower()
    if not target_id or len(target_id) > 64:
        return jsonify({"error": "Choose a valid user device."}), 400
    if plan not in VALID_SUBSCRIPTION_PLANS and plan != UNASSIGNED_SUBSCRIPTION_PLAN:
        return jsonify({"error": "Choose Pro, Max, Ultra, or No active plan."}), 400
    with _DB_LOCK:
        data = _load()
        target = data.get("devices", {}).get(target_id)
        if not isinstance(target, dict):
            return jsonify({"error": "That device was not found."}), 404
        now = time.time()
        target["subscription_plan"] = plan
        target["plan"] = plan
        target["plan_updated_at"] = now
        target["plan_updated_by"] = owner_id
        target["subscription_status"] = "active" if plan in VALID_SUBSCRIPTION_PLANS or str(target.get("role") or target.get("rank") or "user").lower() in {"owner", "codev"} else "inactive"
        _save(data)
        subscription_status = target["subscription_status"]
    return jsonify({"ok": True, "device_id": target_id, "subscription_plan": plan,
                    "subscription_status": subscription_status,
                    "updated_at": now})


@app.route("/admin/role.json", methods=["POST"])
def admin_set_user_rank():
    """Assign a user rank; only an authenticated Owner device may do this."""
    owner_id, auth_error = _owner_authenticated_device()
    if auth_error:
        return auth_error
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    target_id = str(body.get("device_id", "")).strip()
    new_role = str(body.get("rank") or body.get("role") or "").strip().lower()
    if not target_id or len(target_id) > 64:
        return jsonify({"error": "Choose a valid user device."}), 400
    if new_role not in VALID_ROLES:
        return jsonify({"error": "Choose User, Admin, Co-dev, or Owner."}), 400
    if target_id == owner_id and new_role != "owner":
        return jsonify({"error": "You cannot remove your own Owner rank from this device."}), 400

    supplied_token = str(request.headers.get("X-Chat-Token", ""))
    with _DB_LOCK:
        data = _load()
        owner = data.get("devices", {}).get(owner_id)
        if not isinstance(owner, dict):
            return jsonify({"error": "The Owner device is no longer registered."}), 401
        owner_token = str(owner.get("chat_token", ""))
        owner_role = str(owner.get("role") or owner.get("rank") or "user").strip().lower()
        if (owner.get("blocked", False) or owner_role != "owner" or not owner_token
                or not hmac.compare_digest(supplied_token.encode("utf-8"), owner_token.encode("utf-8"))):
            return jsonify({"error": "Only a currently authenticated Owner device can assign ranks."}), 403
        target = data.get("devices", {}).get(target_id)
        if not isinstance(target, dict):
            return jsonify({"error": "That device was not found."}), 404
        now = time.time()
        target["role"] = new_role
        target["rank"] = new_role
        target["rank_updated_at"] = now
        target["rank_updated_by"] = owner_id
        plan = str(target.get("subscription_plan") or target.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN).strip().lower()
        target["subscription_status"] = "active" if plan in VALID_SUBSCRIPTION_PLANS or new_role in {"owner", "codev"} else "inactive"
        _save(data)
    return jsonify({"ok": True, "device_id": target_id, "rank": new_role,
                    "role": new_role, "subscription_status": target["subscription_status"],
                    "updated_at": now})


# ── Shared community chat ────────────────────────────────────────────────────
_CHAT_RATE = {}
_CHAT_RATE_LOCK = threading.Lock()
_CHAT_MAX_LENGTH = 2000
_CHAT_MAX_HISTORY = 2000


def _chat_authenticated_device():
    did = str(request.headers.get("X-Device-ID", "")).strip()
    token = str(request.headers.get("X-Chat-Token", "")).strip()
    if not did or len(did) > 64 or not token:
        return None, (jsonify({"error": "A valid Surface chat session is required. Restart Surface to refresh its session."}), 401)
    with _DB_LOCK:
        data = _load()
        dev = data.get("devices", {}).get(did)
        if not isinstance(dev, dict):
            return None, (jsonify({"error": "This device has not registered with the Surface license server."}), 401)
        saved = str(dev.get("chat_token", ""))
        if not saved or not hmac.compare_digest(token.encode("utf-8"), saved.encode("utf-8")):
            return None, (jsonify({"error": "Invalid chat session. Restart Surface to refresh your session."}), 401)
        if dev.get("blocked", False):
            return None, (jsonify({"error": "This device is blocked from using Surface chat."}), 403)
        role = str(dev.get("role") or dev.get("rank") or "user").strip().lower()
        plan = str(dev.get("subscription_plan") or dev.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN).strip().lower()
        if role not in {"owner", "codev"} and plan not in VALID_SUBSCRIPTION_PLANS:
            return None, (jsonify({"error": "Messages require an active paid subscription. Open the Subscription section to activate a plan."}), 403)
        return (did, str(dev.get("hostname") or "Surface user")[:64]), None


def _chat_public(message, did):
    return {
        "id": int(message.get("id", 0)),
        "name": str(message.get("name") or "Surface user")[:64],
        "text": str(message.get("text") or "")[:_CHAT_MAX_LENGTH],
        "created_at": str(message.get("created_at") or ""),
        "is_mine": str(message.get("sender_id") or "") == did,
    }


@app.route("/chat/messages", methods=["GET", "POST"])
def chat_messages():
    device, auth_error = _chat_authenticated_device()
    if auth_error:
        return auth_error
    did, display_name = device

    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        raw_text = body.get("text", "")
        if not isinstance(raw_text, str):
            return jsonify({"error": "Message text must be plain text."}), 400
        message_text = "".join(ch for ch in raw_text.strip() if ch in "\n\t" or ord(ch) >= 32)
        if not message_text:
            return jsonify({"error": "Write a message before sending."}), 400
        if len(message_text) > _CHAT_MAX_LENGTH:
            return jsonify({"error": "Messages can contain up to 2,000 characters."}), 400

        now = time.time()
        with _CHAT_RATE_LOCK:
            recent = [t for t in _CHAT_RATE.get(did, []) if now - t < 10]
            if len(recent) >= 5:
                _CHAT_RATE[did] = recent
                return jsonify({"error": "You're sending messages too quickly. Wait a few seconds."}), 429
            recent.append(now)
            _CHAT_RATE[did] = recent

        with _DB_LOCK:
            data = _load()
            # Recheck block status at write-time in case an administrator blocked
            # the device after the request's initial authentication.
            current = data.get("devices", {}).get(did, {})
            if not isinstance(current, dict) or current.get("blocked", False):
                return jsonify({"error": "This device is blocked from using Surface chat."}), 403
            data["message_seq"] = int(data.get("message_seq", 0) or 0) + 1
            item = {
                "id": data["message_seq"], "sender_id": did,
                "name": str(current.get("hostname") or display_name)[:64],
                "text": message_text,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            messages = data.get("messages", [])
            if not isinstance(messages, list):
                messages = []
            messages.append(item)
            data["messages"] = messages[-_CHAT_MAX_HISTORY:]
            _save(data)
        return jsonify({"message": _chat_public(item, did)}), 201

    try:
        after = max(0, int(request.args.get("after", "0")))
    except (TypeError, ValueError):
        after = 0
    try:
        limit = min(100, max(1, int(request.args.get("limit", "100"))))
    except (TypeError, ValueError):
        limit = 100
    with _DB_LOCK:
        data = _load()
        messages = data.get("messages", [])
        if not isinstance(messages, list):
            messages = []
        if after > 0:
            selected = [m for m in messages if isinstance(m, dict) and int(m.get("id", 0) or 0) > after][:limit]
        else:
            selected = [m for m in messages if isinstance(m, dict)][-limit:]
        latest_id = max([int(m.get("id", 0) or 0) for m in messages if isinstance(m, dict)] or [0])
    return jsonify({"messages": [_chat_public(m, did) for m in selected], "latest_id": latest_id})


def _last_seen_str(ts):
    try:
        delta = max(0, int(time.time() - ts))
        if delta < 60: return f"{delta}s ago"
        if delta < 3600: return f"{delta // 60}m ago"
        if delta < 86400: return f"{delta // 3600}h ago"
        return f"{delta // 86400}d ago"
    except Exception:
        return "—"

# ── Admin UI ─────────────────────────────────────────────────────────────────
ADMIN_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Surface Admin</title>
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
 table{width:100%;border-collapse:collapse;font-size:.9rem;background:#12141f;border-radius:12px;overflow:hidden}
 th,td{text-align:left;padding:14px 18px;border-bottom:1px solid #1e2130}
 th{color:#7a7f9a;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;background:#0d0f18}
 td.mono{font-family:Consolas,monospace;color:#a0a5c0}
 .b{display:inline-block;padding:6px 14px;border-radius:6px;border:none;cursor:pointer;font-weight:600;font-size:.8rem;transition:opacity .2s}
 .b:hover{opacity:0.8}
 .block{background:rgba(239,68,68,0.15);color:#f87171;border:1px solid rgba(239,68,68,0.3)}
 .unblock{background:rgba(16,185,129,0.15);color:#10b981;border:1px solid rgba(16,185,129,0.3)}
 
 /* Clean Text Status (No Dots) */
 .status-online{color:#10b981;font-weight:600}
 .status-offline{color:#ef4444;font-weight:600}
 
 input[type=password]{background:#12141f;border:1.5px solid #1e2130;color:#dde1f5;border-radius:8px;padding:12px 16px;font-size:1rem;width:100%;margin-bottom:15px;box-sizing:border-box}
 .login{background:#12141f;border:1px solid #1e2130;padding:40px;border-radius:16px;width:100%;max-width:360px;margin-top:10vh;text-align:center}
 .login h1{color:#5b5ef4;margin-bottom:20px}
 .err{color:#f87171;font-size:.85rem;margin-top:10px}
 .btn-login{background:#5b5ef4;color:#fff;border:none;padding:12px;border-radius:8px;width:100%;font-size:1rem;cursor:pointer;font-weight:600}
 
 .topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
 .topbar .actions a{color:#7a7f9a;text-decoration:none;font-size:.9rem;margin-left:20px;transition:color .15s}
 .topbar .actions a:hover{color:#fff}
 
 .role{display:inline-block;padding:4px 10px;border-radius:20px;font-size:.75rem;font-weight:600;text-transform:uppercase}
 .role-owner{background:rgba(168,85,247,0.15);color:#c084fc;border:1px solid rgba(168,85,247,0.3)}
 .role-codev{background:rgba(244,63,94,0.15);color:#fb7185;border:1px solid rgba(244,63,94,0.3)}
 .role-admin{background:rgba(245,158,11,0.15);color:#fbbf24;border:1px solid rgba(245,158,11,0.3)}
 .role-user{background:rgba(56,189,248,0.15);color:#38bdf8;border:1px solid rgba(56,189,248,0.3)}
 
 select.role-select{background:#0d0f18;color:#fff;border:1px solid #1e2130;padding:6px 10px;border-radius:6px;font-size:.8rem;cursor:pointer;margin-right:8px}
</style>
<script>
  // Smooth auto-refresh every 15 seconds
  setInterval(function() {
    // Append the password so the server doesn't return the login page!
    const currentPw = "{{ password }}";
    const url = "/admin?p=" + encodeURIComponent(currentPw);
    
    fetch(url)
      .then(r => r.text())
      .then(html => {
        const doc = new DOMParser().parseFromString(html, 'text/html');
        const newTbody = doc.querySelector('tbody');
        if (newTbody) document.querySelector('tbody').innerHTML = newTbody.innerHTML;
      })
      .catch(e => console.log("Auto-refresh error:", e));
  }, 15000);
</script>
</head><body>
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
      <h1>Surface Dashboard</h1>
      <div class="actions">
        <a href="/admin?p={{ password }}">↻ Refresh</a>
        <a href="/admin">Log out</a>
      </div>
    </div>
    
    <div class="stats">
      <div class="stat-card">
        <h2>{{ devices|length }}</h2>
        <p>Total Devices</p>
      </div>
      <div class="stat-card">
        <h2>{{ blocked }}</h2>
        <p>Blocked Users</p>
      </div>
      <div class="stat-card" style="margin-left:auto; display:flex; align-items:center;">
        <span style="color:#7a7f9a; font-size:0.9rem;">Auto-refreshing every 15s</span>
      </div>
    </div>

    <table>
      <thead><tr><th>Username / Device</th><th>Device ID</th><th>Platform</th><th>Version</th><th>Rank</th><th>Last seen</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>
      {% for d in devices %}
        <tr>
          <td><strong>{{ d.display_name or d.hostname or "Unknown" }}</strong></td>
          <td class="mono">{{ d.device_id[:8] }}…</td>
          <td>{{ d.platform or "—" }}</td>
          <td>{{ d.version }}</td>
          <td><span class="role role-{{ d.role }}">{{ d.rank or d.role }}</span></td>
          <td>{{ d.last_seen_str }}</td>
          <td>
            {% if d.blocked %}
              <span class="status-offline">Blocked</span>
            {% elif d.status == 'online' %}
              <span class="status-online">Online</span>
            {% else %}
              <span class="status-offline">Offline</span>
            {% endif %}
          </td>
          <td style="display:flex; gap:10px; align-items:center;">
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


@app.route("/admin/users.json", methods=["GET"])
def admin_users_json():
    """Return the read-only user list requested by the Surface desktop app.

    The admin password is accepted only in the X-Admin-Password header; it is
    never placed in the URL or returned in the response.
    """
    supplied = request.headers.get("X-Admin-Password", "")
    expected = str(ADMIN_PASSWORD or "")
    if not expected or not hmac.compare_digest(str(supplied).encode("utf-8"), expected.encode("utf-8")):
        return jsonify({"error": "Unauthorized. Check the license-server admin password."}), 401

    with _DB_LOCK:
        data = _load()
        devices = data.get("devices", {}) if isinstance(data, dict) else {}
        if not isinstance(devices, dict):
            devices = {}
        rows = list(devices.items())

    def _last_seen_value(item):
        device = item[1]
        try:
            return float(device.get("last_seen", 0) or 0) if isinstance(device, dict) else 0.0
        except (TypeError, ValueError):
            return 0.0

    rows.sort(key=_last_seen_value, reverse=True)
    users = []
    for device_id, device in rows[:500]:
        if not isinstance(device, dict):
            continue
        last_seen = _timestamp(device.get("last_seen", 0))
        online = _is_online(device)
        rank = str(device.get("rank") or device.get("role") or "user").strip().lower()
        if rank not in VALID_ROLES:
            rank = "user"
        users.append({
            "id": str(device.get("device_id") or device_id),
            "name": str(device.get("display_name") or device.get("hostname") or "Unknown")[:64],
            "display_name": str(device.get("display_name") or device.get("username") or device.get("hostname") or "Unknown")[:64],
            "username": str(device.get("username") or device.get("display_name") or device.get("hostname") or "Unknown")[:64],
            "hostname": str(device.get("hostname") or "")[:64],
            "platform": str(device.get("platform") or "")[:80],
            "version": str(device.get("version") or "")[:32],
            "ip": str(device.get("ip") or "")[:64],
            "first_seen": _timestamp(device.get("first_seen", 0)),
            "registered_at": _timestamp(device.get("registered_at", device.get("first_seen", 0))),
            "last_seen": last_seen,
            "blocked": bool(device.get("blocked", False)),
            "role": rank,
            "rank": rank,
            "subscription_plan": str(device.get("subscription_plan") or device.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN),
            "subscription_status": str(device.get("subscription_status") or ("active" if str(device.get("subscription_plan") or device.get("plan") or "unassigned") in VALID_SUBSCRIPTION_PLANS or rank in {"owner", "codev"} else "inactive")),
            "plan_updated_at": _timestamp(device.get("plan_updated_at", 0)),
            "online": online,
            "status": "online" if online else "offline",
        })

    return jsonify({"users": users, "admin_url": request.url_root.rstrip("/") + "/admin"})

@app.route("/admin", methods=["GET", "POST"])
def admin():
    pw = (request.form.get("p") or request.args.get("p", "")).strip()
    authed = (pw == ADMIN_PASSWORD)
    wrong = bool(pw) and not authed

    if request.method == "POST" and authed:
        did = request.form.get("did", "")
        action = request.form.get("action", "")
        if action == "set_role":
            return "Rank changes must be made from an authenticated Owner device in Surface.", 403
        with _DB_LOCK:
            data = _load()
            if did in data["devices"]:
                if action == "block": data["devices"][did]["blocked"] = True
                elif action == "unblock": data["devices"][did]["blocked"] = False
                _save(data)

    data = _load()
    devices = list(data["devices"].values())
    now = time.time()
    
    for d in devices:
        d["last_seen_str"] = _last_seen_str(d.get("last_seen", 0))
        d["role"] = str(d.get("role") or d.get("rank") or "user").lower()
        d["rank"] = d["role"]
        # Surface checks in about every 60 seconds. Use a 150-second grace window
        # so ordinary scheduling jitter does not make connected users flicker offline.
        d["status"] = "online" if _is_online(d, now) else "offline"
            
    devices.sort(key=lambda d: -d.get("last_seen", 0))
    
    return render_template_string(ADMIN_HTML, authed=authed, wrong=wrong,
                                  devices=devices, blocked=sum(1 for d in devices if d.get("blocked")),
                                  password=pw if authed else "")

if __name__ == "__main__":
    print(f"🛡  License server on http://localhost:{PORT}")
    print(f"    Admin page:  http://localhost:{PORT}/admin")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", PORT)), debug=False)

    print(f"    Admin page:  http://localhost:{PORT}/admin")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", PORT)), debug=False)
