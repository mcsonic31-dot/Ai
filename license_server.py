"""
Surface license server — roles, subscription plans, access control, and live presence.
"""

from flask import Flask, request, jsonify, render_template_string, send_from_directory
import hmac
import json
import copy
import os
import time
import threading
import secrets
import shutil
import tempfile
import ipaddress
from datetime import datetime, timezone

ADMIN_PASSWORD = os.environ.get("WA_ADMIN_PASSWORD", "admin123")   # ← change this!
PORT = 5050
# Check-ins run every 60 seconds in Surface; allow for normal scheduling/network jitter.
ONLINE_WINDOW_SECONDS = 150
VALID_ROLES = {"user", "admin", "codev", "owner"}
VALID_SUBSCRIPTION_PLANS = {"pro", "max", "ultra"}
UNASSIGNED_SUBSCRIPTION_PLAN = "unassigned"
# New device registrations start on the Pro (Starter) tier. Existing devices
# keep their saved plan; the Owner can still change or revoke it.
DEFAULT_NEW_DEVICE_SUBSCRIPTION_PLAN = "pro"
# Prefer an explicitly configured persistent location. On Render, attach a
# persistent disk (for example mounted at /var/data) and set
# SURFACE_LICENSE_DATA_DIR=/var/data. RENDER_DISK_PATH is also honored when
# the hosting environment provides it. The legacy in-project location remains
# the fallback for local development and older deployments.
_SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
_LEGACY_DB = os.path.join(_SERVER_DIR, "licenses.json")
_explicit_db = os.environ.get("SURFACE_LICENSE_DB_PATH") or os.environ.get("LICENSE_DB_PATH")
_data_dir = os.environ.get("SURFACE_LICENSE_DATA_DIR") or os.environ.get("RENDER_DISK_PATH")
if not _data_dir and os.path.isdir("/var/data"):
    _data_dir = "/var/data"  # Common Render persistent-disk mount path.
if _explicit_db:
    DB = os.path.abspath(os.path.expanduser(_explicit_db))
elif _data_dir:
    DB = os.path.join(os.path.abspath(os.path.expanduser(_data_dir)), "licenses.json")
else:
    DB = _LEGACY_DB

# When MONGODB_URI is configured, MongoDB becomes the authoritative shared
# store. The URI is read only from the hosting environment; it is never bundled
# into Surface source or returned by an API. Without it, local JSON remains the
# development/backward-compatible backend.
MONGODB_DB_NAME = (os.environ.get("MONGODB_DB") or os.environ.get("MONGO_DATABASE") or "SurfaceDB").strip() or "SurfaceDB"
MONGODB_COLLECTION_NAME = (os.environ.get("MONGODB_COLLECTION") or "license_state").strip() or "license_state"
MONGODB_CHAT_COLLECTION_NAME = (os.environ.get("MONGODB_CHAT_COLLECTION") or "chat_history").strip() or "chat_history"
IP_HISTORY_LIMIT = 20  # Keep a bounded history of distinct client IP addresses per device.
_MONGO_CLIENT = None
_MONGO_CLIENT_URI = None
_MONGO_CLIENT_LOCK = threading.Lock()


class LicenseDatabaseError(RuntimeError):
    """The license database could not be safely read or written."""


app = Flask(__name__)
_DB_LOCK = threading.Lock()


@app.errorhandler(LicenseDatabaseError)
def _database_error_response(error):
    app.logger.exception("Surface license database operation failed")
    return jsonify({
        "error": "The license database could not be read or saved. Existing data was not replaced. "
                 "Check the server storage path and permissions, then review the server logs."
    }), 503


def _backup_path():
    return os.fspath(DB) + ".bak"


def _read_database(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("database root must be a JSON object")
    return data


def _atomic_copy(source, destination):
    """Copy a recovery source without exposing a partially written database."""
    destination = os.path.abspath(os.fspath(destination))
    parent = os.path.dirname(destination) or "."
    os.makedirs(parent, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".surface-license-restore-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as out, open(source, "rb") as src:
            shutil.copyfileobj(src, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, destination)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _migrate_legacy_database_if_needed():
    """Copy the old in-project JSON database to the configured persistent disk once."""
    current = os.path.abspath(os.fspath(DB))
    legacy = os.path.abspath(_LEGACY_DB)
    if current == legacy or os.path.exists(current) or not os.path.isfile(legacy):
        return
    try:
        os.makedirs(os.path.dirname(current), exist_ok=True)
        _atomic_copy(legacy, current)
        app.logger.info("Migrated Surface license database from %s to %s", legacy, current)
    except OSError as exc:
        raise LicenseDatabaseError(
            f"could not migrate the existing database from {legacy} to {current}: {exc}"
        ) from exc


def _load_json_database():
    """Load the existing JSON license database without silently replacing damaged data.

    If the primary JSON file is missing or corrupt, a valid .bak copy is restored.
    An unreadable database with no valid backup raises an error rather than
    returning an empty database that the next check-in could overwrite.
    """
    database_path = os.path.abspath(os.fspath(DB))
    backup_path = _backup_path()
    _migrate_legacy_database_if_needed()

    data = None
    if os.path.isfile(database_path):
        try:
            data = _read_database(database_path)
        except (OSError, ValueError, json.JSONDecodeError) as primary_error:
            if os.path.isfile(backup_path):
                try:
                    data = _read_database(backup_path)
                    _atomic_copy(backup_path, database_path)
                    app.logger.warning(
                        "Recovered Surface license database from backup after primary read failure: %s",
                        primary_error,
                    )
                except Exception as backup_error:
                    raise LicenseDatabaseError(
                        f"the database and its backup are unreadable; existing files were left untouched. "
                        f"Primary error: {primary_error}; backup error: {backup_error}"
                    ) from backup_error
            else:
                raise LicenseDatabaseError(
                    f"could not read {database_path}; no valid backup exists, so the server refused "
                    f"to create an empty database: {primary_error}"
                ) from primary_error
    elif os.path.isfile(backup_path):
        try:
            data = _read_database(backup_path)
            _atomic_copy(backup_path, database_path)
            app.logger.warning("Restored missing Surface license database from %s", backup_path)
        except Exception as backup_error:
            raise LicenseDatabaseError(
                f"the primary database is missing and its backup could not be restored: {backup_error}"
            ) from backup_error
    else:
        data = {}

    return _normalize_database_data(data)



def _normalize_database_data(data):
    """Normalize legacy and current records without dropping unrelated fields."""
    if not isinstance(data, dict):
        raise LicenseDatabaseError("the license database root must be an object")

    # Keep old license databases compatible while preserving all existing data.
    data.setdefault("devices", {})
    data.setdefault("messages", [])
    data.setdefault("message_seq", 0)

    # Migrate older device records in memory while storing both rank aliases.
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
        device.setdefault("first_ip", device.get("ip", ""))
        device.setdefault("last_ip", device.get("ip", ""))
        device.setdefault("ip_updated_at", device.get("last_seen", 0))
        history = device.get("ip_history", [])
        if not isinstance(history, list):
            history = []
        # Retain only well-formed, bounded IP audit entries from older records.
        clean_history = []
        for entry in history[-IP_HISTORY_LIMIT:]:
            if not isinstance(entry, dict):
                continue
            ip_value = str(entry.get("ip") or "").strip()
            try:
                ip_value = str(ipaddress.ip_address(ip_value))
            except ValueError:
                continue
            clean_history.append({
                "ip": ip_value,
                "first_seen": _timestamp(entry.get("first_seen", 0)),
                "last_seen": _timestamp(entry.get("last_seen", entry.get("first_seen", 0))),
                "count": max(1, int(entry.get("count", 1) or 1)),
            })
        device["ip_history"] = clean_history
        device.setdefault("user_agent", "")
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


def _mongodb_is_enabled():
    return bool((os.environ.get("MONGODB_URI") or os.environ.get("MONGO_URI") or "").strip())


def _mongo_collection():
    """Return the shared MongoDB collection, creating a reusable client lazily."""
    global _MONGO_CLIENT, _MONGO_CLIENT_URI
    uri = (os.environ.get("MONGODB_URI") or os.environ.get("MONGO_URI") or "").strip()
    if not uri:
        raise LicenseDatabaseError("MONGODB_URI is not configured")
    try:
        with _MONGO_CLIENT_LOCK:
            if _MONGO_CLIENT is None or _MONGO_CLIENT_URI != uri:
                if _MONGO_CLIENT is not None:
                    try:
                        _MONGO_CLIENT.close()
                    except Exception:
                        pass
                try:
                    from pymongo import MongoClient
                except ImportError as exc:
                    raise LicenseDatabaseError(
                        "MongoDB is configured but PyMongo is not installed. Add pymongo to the license-server requirements and redeploy."
                    ) from exc
                _MONGO_CLIENT = MongoClient(
                    uri, serverSelectionTimeoutMS=10000, connectTimeoutMS=10000,
                    socketTimeoutMS=20000, appname="SurfaceLicenseServer",
                )
                _MONGO_CLIENT_URI = uri
            return _MONGO_CLIENT[MONGODB_DB_NAME][MONGODB_COLLECTION_NAME]
    except LicenseDatabaseError:
        raise
    except Exception as exc:
        raise LicenseDatabaseError(f"could not initialize the MongoDB client: {exc}") from exc


def _mongo_chat_collection():
    """Return the separate message-history collection to avoid MongoDB's 16 MB document limit."""
    uri = (os.environ.get("MONGODB_URI") or os.environ.get("MONGO_URI") or "").strip()
    if not uri:
        raise LicenseDatabaseError("MONGODB_URI is not configured")
    # _mongo_collection initializes and validates the shared MongoClient.
    _mongo_collection()
    with _MONGO_CLIENT_LOCK:
        return _MONGO_CLIENT[MONGODB_DB_NAME][MONGODB_CHAT_COLLECTION_NAME]


def _load_mongo_database():
    """Load shared account state and channel histories from separate MongoDB collections."""
    try:
        collection = _mongo_collection()
        document = collection.find_one({"_id": "surface-license-state"})
        if document is None:
            # One-time import from JSON. The legacy file and backup are kept intact.
            initial_data = _load_json_database()
            _save_mongo_database(initial_data)
            document = collection.find_one({"_id": "surface-license-state"})
        if not isinstance(document, dict) or not isinstance(document.get("data"), dict):
            raise LicenseDatabaseError(
                "the MongoDB Surface state document is missing or malformed; existing cloud data was not replaced"
            )

        # Backward compatibility: older builds may have embedded chat history in
        # the state document. Prefer the dedicated chat collection when present.
        data = copy.deepcopy(document["data"])
        chat_documents = list(_mongo_chat_collection().find({}))
        stored_channels = {}
        for item in chat_documents:
            if not isinstance(item, dict):
                continue
            channel_id = str(item.get("_id") or "").strip()
            if channel_id:
                stored_channels[channel_id] = {
                    "messages": item.get("messages") if isinstance(item.get("messages"), list) else [],
                    "message_seq": int(item.get("message_seq", 0) or 0),
                }
        if "general" in stored_channels:
            general = stored_channels.pop("general")
            data["messages"] = general["messages"]
            data["message_seq"] = general["message_seq"]
        else:
            data.setdefault("messages", [])
            data.setdefault("message_seq", 0)
        legacy_channels = data.get("channel_messages", {})
        if not isinstance(legacy_channels, dict):
            legacy_channels = {}
        # Keep channels that may still be embedded by an older Mongo-backed
        # build, then let the dedicated collection take precedence per channel.
        merged_channels = dict(legacy_channels)
        merged_channels.update(stored_channels)
        data["channel_messages"] = merged_channels
        return _normalize_database_data(data)
    except LicenseDatabaseError:
        raise
    except Exception as exc:
        raise LicenseDatabaseError(
            f"MongoDB could not load the Surface database. The server did not fall back to an empty local database: {exc}"
        ) from exc


def _load():
    """Load from MongoDB when configured, otherwise use the protected JSON store."""
    return _load_mongo_database() if _mongodb_is_enabled() else _load_json_database()


def _save_mongo_database(data):
    """Persist account state and chat channels separately in MongoDB."""
    if not isinstance(data, dict):
        raise LicenseDatabaseError("refusing to save a non-object license database")
    try:
        state_data = copy.deepcopy(data)
        general_messages = state_data.pop("messages", [])
        general_sequence = state_data.pop("message_seq", 0)
        channel_messages = state_data.pop("channel_messages", {})
        if not isinstance(general_messages, list):
            general_messages = []
        if not isinstance(channel_messages, dict):
            channel_messages = {}

        now = datetime.now(timezone.utc)
        _mongo_collection().update_one(
            {"_id": "surface-license-state"},
            {"$set": {"data": state_data, "updated_at": now},
             "$inc": {"revision": 1}, "$setOnInsert": {"created_at": now}},
            upsert=True,
        )

        chat_collection = _mongo_chat_collection()
        channels_to_save = {
            "general": {"messages": general_messages, "message_seq": int(general_sequence or 0)}
        }
        for channel_id, store in channel_messages.items():
            if not isinstance(store, dict):
                continue
            channel_id = str(channel_id).strip()
            if not channel_id or len(channel_id) > 40:
                continue
            messages = store.get("messages", [])
            channels_to_save[channel_id] = {
                "messages": messages if isinstance(messages, list) else [],
                "message_seq": int(store.get("message_seq", 0) or 0),
            }
        for channel_id, store in channels_to_save.items():
            chat_collection.update_one(
                {"_id": channel_id},
                {"$set": {"messages": store["messages"], "message_seq": store["message_seq"], "updated_at": now},
                 "$setOnInsert": {"created_at": now}},
                upsert=True,
            )
    except LicenseDatabaseError:
        raise
    except Exception as exc:
        raise LicenseDatabaseError(
            f"MongoDB could not save the Surface database. The change was not reported as saved: {exc}"
        ) from exc


def _timestamp(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _request_client_ip():
    """Return the normalized client IP reported by the hosting proxy/request.

    Render and other reverse proxies commonly provide X-Forwarded-For. The
    first valid address is used, falling back to REMOTE_ADDR. IPs are metadata,
    not authentication: clients may be able to influence forwarded headers on
    deployments that do not sanitize them at the proxy layer.
    """
    forwarded = request.headers.get("X-Forwarded-For", "")
    candidates = [part.strip() for part in str(forwarded).split(",") if part.strip()]
    remote = str(request.remote_addr or "").strip()
    if remote:
        candidates.append(remote)
    for candidate in candidates:
        # Remove IPv6 brackets and optional IPv4-mapped IPv6 representation is
        # retained in canonical form by ipaddress.
        candidate = candidate.strip().strip("[]")
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return ""


def _record_device_ip(device, ip, now):
    """Persist the current IP plus a bounded history of IP changes per device."""
    if not isinstance(device, dict) or not ip:
        return
    try:
        normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return

    current_ip = str(device.get("ip") or device.get("last_ip") or "").strip()
    if not device.get("first_ip"):
        device["first_ip"] = normalized_ip

    history = device.get("ip_history")
    if not isinstance(history, list):
        history = []
    if history and isinstance(history[-1], dict) and history[-1].get("ip") == normalized_ip:
        history[-1]["last_seen"] = now
        history[-1]["count"] = max(1, int(history[-1].get("count", 1) or 1)) + 1
    else:
        history.append({
            "ip": normalized_ip,
            "first_seen": now,
            "last_seen": now,
            "count": 1,
        })
    device["ip_history"] = history[-IP_HISTORY_LIMIT:]
    device["ip"] = normalized_ip
    device["last_ip"] = normalized_ip
    device["ip_updated_at"] = now


def _is_online(device, now=None):
    now = time.time() if now is None else now
    if isinstance(device, dict) and device.get("session_active") is False:
        return False
    last_seen = _timestamp(device.get("last_seen", 0)) if isinstance(device, dict) else 0.0
    return last_seen > 0 and max(0.0, now - last_seen) <= ONLINE_WINDOW_SECONDS

def _save(data):
    """Persist all state to MongoDB or to the protected local JSON store."""
    if _mongodb_is_enabled():
        _save_mongo_database(data)
        return
    if not isinstance(data, dict):
        raise LicenseDatabaseError("refusing to save a non-object license database")
    database_path = os.path.abspath(os.fspath(DB))
    parent = os.path.dirname(database_path) or "."
    backup_path = database_path + ".bak"
    temporary = None
    backup_temporary = None
    try:
        os.makedirs(parent, exist_ok=True)
        payload = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        fd, temporary = tempfile.mkstemp(prefix=".surface-license-", suffix=".tmp", dir=parent)
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())

        # Keep a backup of the previous valid database before replacing it.
        if os.path.isfile(database_path):
            try:
                _read_database(database_path)
                bfd, backup_temporary = tempfile.mkstemp(prefix=".surface-license-backup-", suffix=".tmp", dir=parent)
                with os.fdopen(bfd, "wb") as out, open(database_path, "rb") as src:
                    shutil.copyfileobj(src, out)
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(backup_temporary, backup_path)
                backup_temporary = None
            except (OSError, ValueError, json.JSONDecodeError) as backup_error:
                # Do not replace a known-good .bak with a damaged primary file.
                app.logger.warning("Could not refresh license database backup; retaining existing backup: %s", backup_error)

        os.replace(temporary, database_path)
        temporary = None
        # Flush the containing directory entry on POSIX hosts when supported.
        if hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    except Exception as exc:
        raise LicenseDatabaseError(
            f"could not save the license database at {database_path}: {exc}"
        ) from exc
    finally:
        for leftover in (temporary, backup_temporary):
            if leftover:
                try:
                    os.unlink(leftover)
                except OSError:
                    pass


def _resolve_device_key(devices, requested_id):
    """Resolve canonical IDs and legacy/short IDs without guessing ambiguously.

    Older Surface clients displayed and sometimes submitted only the first eight
    characters of a device ID. New clients send the full ID. Exact matches win;
    a prefix is accepted only when it identifies exactly one device.
    """
    target = str(requested_id or "").strip()
    if not target or not isinstance(devices, dict):
        return None
    if isinstance(devices.get(target), dict):
        return target

    folded = target.casefold()
    exact = []
    for stored_id, record in devices.items():
        if not isinstance(record, dict):
            continue
        key = str(stored_id)
        embedded = str(record.get("device_id") or "").strip()
        if key.casefold() == folded or embedded.casefold() == folded:
            exact.append(key)
    exact = list(dict.fromkeys(exact))
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        return None

    # Compatibility for older UI selections that sent the short visible ID.
    if len(target) < 6:
        return None
    matches = []
    for stored_id, record in devices.items():
        if not isinstance(record, dict):
            continue
        key = str(stored_id)
        embedded = str(record.get("device_id") or "").strip()
        if key.casefold().startswith(folded) or embedded.casefold().startswith(folded):
            matches.append(key)
    matches = list(dict.fromkeys(matches))
    return matches[0] if len(matches) == 1 else None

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
    ip = _request_client_ip()
    user_agent = str(request.headers.get("User-Agent", "") or "")[:256]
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
                "ip": "", "first_ip": "", "last_ip": "", "ip_history": [],
                "user_agent": user_agent,
                "first_seen": now, "registered_at": now, "last_seen": now,
                "session_active": True,
                "blocked": False, "role": "user", "rank": "user",
                "subscription_plan": DEFAULT_NEW_DEVICE_SUBSCRIPTION_PLAN,
                "plan": DEFAULT_NEW_DEVICE_SUBSCRIPTION_PLAN,
                "subscription_status": "active",
                "chat_token": secrets.token_urlsafe(32),
            }
            data["devices"][did] = dev
            _record_device_ip(dev, ip, now)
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
            _record_device_ip(dev, ip, now)
            if user_agent:
                dev["user_agent"] = user_agent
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
                "self_rank_enabled": False,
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
    target_id = str(body.get("device_id") or body.get("user_id") or body.get("target_id") or body.get("id") or "").strip()
    plan = str(body.get("plan", "")).strip().lower()
    if not target_id or len(target_id) > 64:
        return jsonify({"error": "Choose a valid user device."}), 400
    if plan not in VALID_SUBSCRIPTION_PLANS and plan != UNASSIGNED_SUBSCRIPTION_PLAN:
        return jsonify({"error": "Choose Pro, Max, Ultra, or No active plan."}), 400
    with _DB_LOCK:
        data = _load()
        devices = data.get("devices", {})
        # Resolve current canonical IDs and IDs retained by older Surface UIs.
        canonical_id = _resolve_device_key(devices, target_id)
        target = devices.get(canonical_id) if canonical_id else None
        if not isinstance(target, dict):
            return jsonify({"error": "The selected device could not be matched uniquely. Refresh the Users list and select it again."}), 404
        target_id = canonical_id
        target["device_id"] = canonical_id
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
    target_id = str(body.get("device_id") or body.get("user_id") or body.get("target_id") or body.get("id") or "").strip()
    new_role = str(body.get("rank") or body.get("role") or "").strip().lower()
    if not target_id or len(target_id) > 64:
        return jsonify({"error": "Choose a valid user device."}), 400
    if new_role not in VALID_ROLES:
        return jsonify({"error": "Choose User, Admin, Co-dev, or Owner."}), 400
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
        target_id = _resolve_device_key(data.get("devices", {}), target_id)
        target = data.get("devices", {}).get(target_id) if target_id else None
        if not isinstance(target, dict):
            return jsonify({"error": "The selected device could not be matched uniquely. Refresh the Users list and select it again."}), 404
        if target_id == owner_id and new_role != "owner":
            return jsonify({"error": "You cannot remove your own Owner rank from this device."}), 400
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



def _find_device_by_session_token(devices, token):
    """Resolve a device from its high-entropy per-device chat/session token.

    The token is a bearer credential. Only an exact, unique match is accepted;
    a device ID by itself is never sufficient to change a rank.
    """
    supplied = str(token or "").strip()
    if not (24 <= len(supplied) <= 200) or not isinstance(devices, dict):
        return None
    matches = []
    supplied_bytes = supplied.encode("utf-8")
    for key, record in devices.items():
        if not isinstance(record, dict):
            continue
        saved = str(record.get("chat_token") or "")
        if saved and hmac.compare_digest(supplied_bytes, saved.encode("utf-8")):
            matches.append(str(key))
            if len(matches) > 1:
                return None
    return matches[0] if len(matches) == 1 else None


@app.route("/rank/self.json", methods=["GET", "POST"])
def set_own_rank():
    """Read the current device rank, but never allow self-promotion.

    Rank changes must be made by an existing Owner through the Owner-only
    management endpoints or the protected web dashboard.
    """
    if request.method == "POST":
        return jsonify({
            "error": "Self-service rank changes are disabled. Only an Owner can assign ranks."
        }), 403

    did = str(request.headers.get("X-Device-ID", "")).strip()
    token = str(request.headers.get("X-Chat-Token", "")).strip()
    if not token:
        return jsonify({"error": "A valid Surface session is required."}), 401
    if len(token) > 200:
        return jsonify({"error": "Invalid Surface session token."}), 401

    with _DB_LOCK:
        data = _load()
        devices = data.get("devices", {})
        if did:
            if len(did) > 64:
                return jsonify({"error": "Invalid Surface device ID."}), 400
            canonical_id = _resolve_device_key(devices, did)
        else:
            canonical_id = _find_device_by_session_token(devices, token)
        if not canonical_id:
            return jsonify({"error": "This device session was not found."}), 404

        device = devices.get(canonical_id)
        if not isinstance(device, dict):
            return jsonify({"error": "This device is not registered with Surface."}), 404
        saved_token = str(device.get("chat_token", ""))
        if not saved_token or not hmac.compare_digest(token.encode("utf-8"), saved_token.encode("utf-8")):
            return jsonify({"error": "Invalid Surface session token."}), 401
        if device.get("blocked", False):
            return jsonify({"error": "This device is blocked."}), 403
        current_role = str(device.get("role") or device.get("rank") or "user").lower()
        return jsonify({
            "ok": True,
            "device_id": canonical_id,
            "rank": current_role,
            "role": current_role,
            "subscription_plan": str(device.get("subscription_plan") or device.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN),
            "self_rank_enabled": False,
        })


# ── Shared community chat ────────────────────────────────────────────────────
_CHAT_RATE = {}
_CHAT_RATE_LOCK = threading.Lock()
_CHAT_MAX_LENGTH = 2000
_CHAT_MAX_HISTORY = 2000
CHAT_CHANNELS = [
    {"id": "general", "name": "general", "description": "General Surface chat"},
    {"id": "help", "name": "help", "description": "Ask questions and help other users"},
    {"id": "showcase", "name": "showcase", "description": "Share projects and things you have built"},
    {"id": "off-topic", "name": "off-topic", "description": "Conversations outside Surface"},
]
_CHAT_CHANNEL_IDS = {item["id"] for item in CHAT_CHANNELS}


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
        return (did, str(dev.get("display_name") or dev.get("hostname") or "Surface user")[:64]), None


def _chat_public(message, did, channel_id="general"):
    return {
        "id": int(message.get("id", 0)),
        "channel_id": str(message.get("channel_id") or channel_id),
        "name": str(message.get("name") or "Surface user")[:64],
        "text": str(message.get("text") or "")[:_CHAT_MAX_LENGTH],
        "created_at": str(message.get("created_at") or ""),
        "is_mine": str(message.get("sender_id") or "") == did,
    }


def _chat_channel_store(data, channel_id):
    """Return mutable message list and sequence owner for a channel.

    The pre-channel global history is retained as the #general channel so
    existing conversations survive this update without a database reset.
    """
    if channel_id == "general":
        messages = data.get("messages", [])
        if not isinstance(messages, list):
            messages = []
            data["messages"] = messages
        return messages, data, "message_seq"
    stores = data.setdefault("channel_messages", {})
    if not isinstance(stores, dict):
        stores = {}
        data["channel_messages"] = stores
    store = stores.setdefault(channel_id, {"messages": [], "message_seq": 0})
    if not isinstance(store, dict):
        store = {"messages": [], "message_seq": 0}
        stores[channel_id] = store
    messages = store.get("messages", [])
    if not isinstance(messages, list):
        messages = []
        store["messages"] = messages
    return messages, store, "message_seq"


@app.route("/chat/channels", methods=["GET"])
def chat_channels():
    _, auth_error = _chat_authenticated_device()
    if auth_error:
        return auth_error
    return jsonify({"channels": CHAT_CHANNELS})


@app.route("/chat/messages", methods=["GET", "POST"])
def chat_messages():
    device, auth_error = _chat_authenticated_device()
    if auth_error:
        return auth_error
    did, display_name = device

    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        channel_id = str(body.get("channel") or "general").strip().lower()
        raw_text = body.get("text", "")
        if channel_id not in _CHAT_CHANNEL_IDS:
            return jsonify({"error": "Choose a valid chat channel."}), 400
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
            current = data.get("devices", {}).get(did, {})
            if not isinstance(current, dict) or current.get("blocked", False):
                return jsonify({"error": "This device is blocked from using Surface chat."}), 403
            messages, sequence_owner, sequence_key = _chat_channel_store(data, channel_id)
            sequence_owner[sequence_key] = int(sequence_owner.get(sequence_key, 0) or 0) + 1
            item = {
                "id": sequence_owner[sequence_key], "channel_id": channel_id,
                "sender_id": did,
                "name": str(current.get("display_name") or current.get("hostname") or display_name)[:64],
                "text": message_text,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            messages.append(item)
            if channel_id == "general":
                data["messages"] = messages[-_CHAT_MAX_HISTORY:]
            else:
                data["channel_messages"][channel_id]["messages"] = messages[-_CHAT_MAX_HISTORY:]
            _save(data)
        return jsonify({"message": _chat_public(item, did, channel_id)}), 201

    channel_id = str(request.args.get("channel") or "general").strip().lower()
    if channel_id not in _CHAT_CHANNEL_IDS:
        return jsonify({"error": "Choose a valid chat channel."}), 400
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
        messages, sequence_owner, sequence_key = _chat_channel_store(data, channel_id)
        if after > 0:
            selected = [m for m in messages if isinstance(m, dict) and int(m.get("id", 0) or 0) > after][:limit]
        else:
            selected = [m for m in messages if isinstance(m, dict)][-limit:]
        latest_id = max([int(m.get("id", 0) or 0) for m in messages if isinstance(m, dict)] or [0])
    return jsonify({"messages": [_chat_public(m, did, channel_id) for m in selected], "latest_id": latest_id,
                    "channel": channel_id})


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
 @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
 :root{color-scheme:dark;--bg:#080b13;--panel:#111827;--panel-2:#0d1422;--line:#243044;--muted:#98a5bd;--text:#e8edf7;--accent:#7467f0;--green:#34d399;--red:#fb7185;--amber:#fbbf24}
 *{box-sizing:border-box}
 body{font-family:Inter,system-ui,sans-serif;background:radial-gradient(ellipse at top,#151d32 0,#080b13 48%);color:var(--text);margin:0;padding:32px 22px 48px;min-height:100vh}
 .container{width:100%;max-width:1440px;margin:0 auto}
 h1,h2,h3,p{margin-top:0}
 h1{font-size:1.55rem;letter-spacing:-.04em;margin:0;color:#fff}
 .page-subtitle{color:var(--muted);font-size:.88rem;margin:7px 0 0;line-height:1.5}
 .topbar{display:flex;justify-content:space-between;align-items:center;gap:18px;margin-bottom:26px;padding-bottom:20px;border-bottom:1px solid rgba(152,165,189,.16)}
 .brand-row{display:flex;align-items:center;gap:13px}
 .brand-mark{width:42px;height:42px;border-radius:13px;display:grid;place-items:center;background:linear-gradient(145deg,#8175ff,#4d42c7);font-weight:800;font-size:1.1rem;color:white;box-shadow:0 8px 28px rgba(96,82,220,.25)}
 .topbar .actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
 .topbar .actions a{color:#c4cce0;text-decoration:none;font-size:.82rem;padding:9px 13px;border:1px solid var(--line);border-radius:9px;background:rgba(17,24,39,.72);transition:.15s}
 .topbar .actions a:hover{color:#fff;border-color:#766cf0;background:#191d35}
 .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:24px}
 .stat-card{background:linear-gradient(160deg,rgba(20,29,47,.96),rgba(14,20,33,.96));border:1px solid var(--line);padding:17px 19px;border-radius:14px;min-height:106px;box-shadow:0 8px 28px rgba(0,0,0,.12)}
 .stat-card .stat-label{color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.09em;font-weight:700}
 .stat-card h2{font-size:1.8rem;line-height:1;margin:12px 0 0;color:#fff;font-weight:800;letter-spacing:-.04em}
 .stat-card.total h2{color:#a69dff}.stat-card.online h2{color:var(--green)}.stat-card.offline h2{color:#bac5d8}.stat-card.blocked h2{color:var(--red)}
 .section-card{background:rgba(15,22,36,.94);border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:0 16px 42px rgba(0,0,0,.18)}
 .section-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;padding:21px 22px 17px;border-bottom:1px solid rgba(152,165,189,.15)}
 .section-head h2{font-size:1rem;letter-spacing:-.02em;margin:0 0 5px;color:#fff}
 .section-head p{font-size:.8rem;color:var(--muted);margin:0;line-height:1.5}
 .section-tools{display:flex;align-items:center;gap:9px;flex-wrap:wrap;padding:14px 22px;background:rgba(8,13,24,.45);border-bottom:1px solid rgba(152,165,189,.12)}
 .search-wrap{position:relative;flex:1;min-width:220px;max-width:440px}
 .search-wrap:before{content:'⌕';position:absolute;left:12px;top:7px;color:#8794ad;font-size:1.25rem}
 .search-input,.filter-select{background:#0a1120;border:1px solid #2a3850;border-radius:9px;color:#e8edf7;padding:10px 12px;font:inherit;font-size:.82rem;outline:none}
 .search-input{width:100%;padding-left:36px}.search-input:focus,.filter-select:focus{border-color:#8378ff;box-shadow:0 0 0 3px rgba(116,103,240,.14)}
 .filter-select{min-width:138px;cursor:pointer}
 .result-count{font-size:.77rem;color:var(--muted);margin-left:auto;white-space:nowrap}
 .owner-picker-label{font-size:.73rem;font-weight:750;color:#b9c5d9;white-space:nowrap}
 .owner-bootstrap-label{font-size:.74rem;font-weight:800;color:#f6c978;background:rgba(245,158,11,.09);border:1px solid rgba(245,158,11,.25);padding:9px 11px;border-radius:9px;white-space:nowrap}
 .table-wrap{width:100%;overflow-x:auto}
 table{width:100%;min-width:1120px;border-collapse:separate;border-spacing:0;font-size:.8rem;background:transparent}
 th,td{text-align:left;padding:14px 15px;border-bottom:1px solid rgba(152,165,189,.12);vertical-align:middle}
 th{position:sticky;top:0;z-index:1;color:#91a0bb;font-size:.68rem;text-transform:uppercase;letter-spacing:.085em;background:#101827;white-space:nowrap}
 tbody tr{transition:background .12s}tbody tr:hover{background:rgba(116,103,240,.07)}tbody tr:last-child td{border-bottom:0}
 td.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#b3bfd4;font-size:.76rem}
 .device-name{font-weight:650;color:#f3f6fc;max-width:190px;overflow-wrap:anywhere}.device-meta{display:block;color:#7f8da6;font-size:.7rem;margin-top:4px}
 .role{display:inline-flex;align-items:center;padding:5px 9px;border-radius:999px;font-size:.66rem;font-weight:800;text-transform:uppercase;letter-spacing:.045em;white-space:nowrap}
 .role-owner{background:rgba(168,85,247,.14);color:#d2a8ff;border:1px solid rgba(168,85,247,.34)}
 .role-codev{background:rgba(244,63,94,.13);color:#ff9bae;border:1px solid rgba(244,63,94,.3)}
 .role-admin{background:rgba(245,158,11,.13);color:#ffd078;border:1px solid rgba(245,158,11,.3)}
 .role-user{background:rgba(56,189,248,.12);color:#83d9ff;border:1px solid rgba(56,189,248,.26)}
 .device-rank-editor{display:flex;flex-direction:column;gap:8px;min-width:150px;align-items:flex-start}
 .device-rank-form{display:flex;align-items:center;gap:7px;flex-wrap:nowrap;margin:0}
 select.role-select{background:#0b1220;color:#fff;border:1px solid #34415a;padding:8px 9px;border-radius:8px;font-size:.75rem;cursor:pointer;min-width:95px}
 .b{display:inline-flex;justify-content:center;align-items:center;padding:8px 11px;border-radius:8px;border:1px solid transparent;cursor:pointer;font-weight:700;font-size:.72rem;transition:filter .15s,transform .15s;white-space:nowrap}
 .b:hover{filter:brightness(1.12);transform:translateY(-1px)}.rank-save-inline{background:#5e53d8;color:#fff;border-color:#766af4}
 .block{background:rgba(239,68,68,.12);color:#ff9aaa;border-color:rgba(239,68,68,.26)}
 .unblock{background:rgba(16,185,129,.12);color:#6ee7b7;border-color:rgba(16,185,129,.25)}
 .status-online,.status-offline{display:inline-flex;align-items:center;gap:7px;font-size:.75rem;font-weight:700;white-space:nowrap}
 .status-online{color:var(--green)}.status-offline{color:#a7b2c5}
 .status-online:before,.status-offline:before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 10px currentColor}
 .admin-notice{padding:12px 15px;margin:0 0 18px;border-radius:10px;background:rgba(16,185,129,.1);border:1px solid rgba(52,211,153,.28);color:#8ce4c2;font-size:.84rem}
 .admin-notice.error{background:rgba(244,63,94,.1);border-color:rgba(251,113,133,.3);color:#ffabb6}
 .rank-hint{color:#a9b5cb;font-size:.78rem;line-height:1.55;margin:0;padding:13px 22px;background:rgba(116,103,240,.055);border-bottom:1px solid rgba(152,165,189,.12)}
 .empty-state{display:none;text-align:center;color:var(--muted);padding:34px 16px;font-size:.85rem}
 .login{background:linear-gradient(160deg,#141d30,#0d1422);border:1px solid var(--line);padding:34px;border-radius:18px;width:100%;max-width:390px;margin:12vh auto 0;text-align:left;box-shadow:0 24px 70px rgba(0,0,0,.3)}
 .login h1{font-size:1.35rem;margin:0 0 7px}.login .login-subtitle{color:var(--muted);font-size:.84rem;line-height:1.5;margin:0 0 22px}
 input[type=password]{background:#080f1c;border:1px solid #2b3952;color:#e8edf7;border-radius:9px;padding:12px 13px;font-size:.9rem;width:100%;margin-bottom:13px;outline:none}
 input[type=password]:focus{border-color:#8378ff;box-shadow:0 0 0 3px rgba(116,103,240,.14)}
 .btn-login{background:linear-gradient(135deg,#7467f0,#5145c8);color:#fff;border:0;padding:12px;border-radius:9px;width:100%;font-size:.88rem;cursor:pointer;font-weight:750}
 .err{color:#ff9aaa;font-size:.82rem;margin-top:12px}
 .footer-note{color:#71809a;font-size:.7rem;text-align:right;padding:12px 2px 0}
 @media(max-width:900px){body{padding:24px 14px 36px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.section-head{padding:18px}.section-tools{padding:12px 18px}.rank-hint{padding:12px 18px}}
 @media(max-width:560px){body{padding:18px 10px 28px}.topbar{align-items:flex-start;flex-direction:column}.topbar .actions{width:100%}.stats{gap:9px}.stat-card{padding:14px;min-height:94px}.stat-card h2{font-size:1.55rem}.section-head{flex-direction:column}.section-tools{align-items:stretch}.search-wrap{max-width:none}.filter-select{width:100%}.result-count{margin-left:0}.login{padding:26px 22px}}
</style>
<script>
  // Refresh only the device rows; preserve current search/filter selections.
  function filterDevices() {
    const query = (document.getElementById('deviceSearch')?.value || '').toLowerCase().trim();
    const state = document.getElementById('statusFilter')?.value || 'all';
    const rows = Array.from(document.querySelectorAll('#deviceRows tr[data-device-row]'));
    let visible = 0;
    rows.forEach(row => {
      const matchesText = !query || row.innerText.toLowerCase().includes(query);
      const matchesState = state === 'all' || row.dataset.state === state;
      const show = matchesText && matchesState;
      row.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    const count = document.getElementById('resultCount');
    if (count) count.textContent = visible + ' of ' + rows.length + ' devices';
    const empty = document.getElementById('emptyState');
    if (empty) empty.style.display = visible ? 'none' : 'block';
  }
  document.addEventListener('DOMContentLoaded', function() {
    document.getElementById('deviceSearch')?.addEventListener('input', filterDevices);
    document.getElementById('statusFilter')?.addEventListener('change', filterDevices);
    // Delegated handler survives the 15-second table refresh, which replaces rows.
    document.addEventListener('submit', function(event) {
      const form = event.target;
      if (!form || !form.matches || !form.matches('.device-rank-form')) return;
      const ownerPicker = document.getElementById('actingOwnerDevice');
      const ownerField = form.querySelector('.owner-device-id-field');
      if (ownerField) ownerField.value = ownerPicker?.value || '';
    }, true);
    filterDevices();
    setInterval(function() {
      const currentPw = "{{ password }}";
      const url = "/admin?p=" + encodeURIComponent(currentPw);
      fetch(url, {credentials:'same-origin'})
        .then(r => r.text())
        .then(html => {
          const doc = new DOMParser().parseFromString(html, 'text/html');
          const newTbody = doc.querySelector('#deviceRows');
          const currentTbody = document.querySelector('#deviceRows');
          if (newTbody && currentTbody) {
            currentTbody.innerHTML = newTbody.innerHTML;
            filterDevices();
          }
          const newOwnerPicker = doc.querySelector('#actingOwnerDevice');
          const currentOwnerPicker = document.querySelector('#actingOwnerDevice');
          if (newOwnerPicker && currentOwnerPicker) {
            const priorValue = currentOwnerPicker.value;
            currentOwnerPicker.innerHTML = newOwnerPicker.innerHTML;
            currentOwnerPicker.disabled = newOwnerPicker.disabled;
            if (Array.from(currentOwnerPicker.options).some(option => option.value === priorValue)) {
              currentOwnerPicker.value = priorValue;
            }
          }
        })
        .catch(e => console.log('Auto-refresh error:', e));
    }, 15000);
  });
</script>
</head><body>
{% if not authed %}
  <div class="login">
    <div class="brand-row" style="margin-bottom:22px"><div class="brand-mark">S</div><div><h1>Surface Admin</h1><p class="page-subtitle" style="margin-top:4px">Sign in to manage registered devices.</p></div></div>
    <form method="post">
      <input type="password" name="p" placeholder="Enter admin password..." autofocus autocomplete="current-password">
      <button class="btn-login" type="submit">Sign in to dashboard</button>
    </form>
    {% if wrong %}<div class="err">Incorrect password. Please try again.</div>{% endif %}
  </div>
{% else %}
  <div class="container">
    <div class="topbar">
      <div class="brand-row">
        <div class="brand-mark">S</div>
        <div><h1>Surface Dashboard</h1><p class="page-subtitle">Manage devices, access ranks and connection status in one place.</p></div>
      </div>
      <div class="actions">
        <a href="/admin?p={{ password }}">↻ Refresh</a>
        <a href="/admin">Log out</a>
      </div>
    </div>
    {% if notice %}<div class="admin-notice {% if notice_kind == 'error' %}error{% endif %}" role="status">{{ notice }}</div>{% endif %}

    <section class="stats" aria-label="Device overview">
      <div class="stat-card total"><div class="stat-label">Total devices</div><h2>{{ devices|length }}</h2></div>
      <div class="stat-card online"><div class="stat-label">Online now</div><h2>{{ online_count }}</h2></div>
      <div class="stat-card offline"><div class="stat-label">Offline</div><h2>{{ offline_count }}</h2></div>
      <div class="stat-card blocked"><div class="stat-label">Blocked</div><h2>{{ blocked }}</h2></div>
    </section>

    <section class="section-card" aria-label="Registered devices">
      <div class="section-head">
        <div><h2>Registered devices</h2><p>View device details and manage each device's rank and access.</p></div>
        <p>Auto-refresh: every 15 seconds</p>
      </div>
      {% if not owner_exists %}
        <p class="rank-hint">No Owner is currently registered. Use this protected admin dashboard to assign the <strong>first Owner</strong> once. After the first Owner is set, only an online, unblocked Owner device can authorize rank changes.</p>
      {% elif owner_devices %}
        <p class="rank-hint">Only an <strong>online Owner device</strong> can authorize rank changes. Choose the Owner device below, then change another device's rank. Self-promotion is disabled. No chat key is required on this page; the dashboard password and Owner-device check are used.</p>
      {% else %}
        <p class="rank-hint">An Owner exists, but no unblocked Owner device is currently online. Open Surface on an Owner device, wait for it to check in, then refresh this page before changing ranks.</p>
      {% endif %}
      <div class="section-tools">
        {% if owner_exists %}
          <label class="owner-picker-label" for="actingOwnerDevice">Authorize as Owner</label>
          <select id="actingOwnerDevice" class="filter-select" aria-label="Choose an online Owner device" {% if not owner_devices %}disabled{% endif %}>
            {% for owner in owner_devices %}<option value="{{ owner.device_id }}">{{ owner.label }}</option>{% endfor %}
            {% if not owner_devices %}<option value="">No online Owner device</option>{% endif %}
          </select>
        {% else %}
          <span class="owner-bootstrap-label">First Owner setup · one-time</span>
        {% endif %}
        <div class="search-wrap"><input id="deviceSearch" class="search-input" type="search" placeholder="Search name, device ID, IP, platform or rank…" aria-label="Search devices"></div>
        <select id="statusFilter" class="filter-select" aria-label="Filter by connection status">
          <option value="all">All devices</option><option value="online">Online</option><option value="offline">Offline</option><option value="blocked">Blocked</option>
        </select>
        <span id="resultCount" class="result-count">{{ devices|length }} devices</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Device</th><th>Device ID</th><th>IP address</th><th>Platform</th><th>Version</th><th>Rank &amp; permissions</th><th>Last seen</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="deviceRows">
          {% for d in devices %}
            <tr data-device-row data-state="{% if d.blocked %}blocked{% elif d.status == 'online' %}online{% else %}offline{% endif %}">
              <td><div class="device-name">{{ d.display_name or d.hostname or "Unknown" }}</div><span class="device-meta">{{ d.hostname or "Device name unavailable" }}</span></td>
              <td class="mono" title="{{ d.device_id }}">{{ d.device_id[:8] }}…</td>
              <td class="mono" title="First IP: {{ d.first_ip or 'unknown' }}; IP changes recorded: {{ d.ip_history|length }}">{{ d.ip or "—" }}</td>
              <td>{{ d.platform or "—" }}</td>
              <td>{{ d.version or "—" }}</td>
              <td>
                <div class="device-rank-editor">
                  <span class="role role-{{ d.role }}">{{ d.rank or d.role }}</span>
                  <form method="post" class="device-rank-form">
                    <input type="hidden" name="did" value="{{ d.device_id }}">
                    <input type="hidden" name="p" value="{{ password }}">
                    <input type="hidden" name="owner_device_id" value="" class="owner-device-id-field">
                    <select class="role-select" name="new_role" aria-label="Set rank for {{ d.display_name or d.hostname or 'this device' }}">
                      {% if owner_exists %}
                        <option value="user" {% if d.role == 'user' %}selected{% endif %}>User</option>
                        <option value="admin" {% if d.role == 'admin' %}selected{% endif %}>Admin</option>
                        <option value="codev" {% if d.role == 'codev' %}selected{% endif %}>Co-dev</option>
                        <option value="owner" {% if d.role == 'owner' %}selected{% endif %}>Owner</option>
                      {% else %}
                        <option value="owner">Owner (first setup)</option>
                      {% endif %}
                    </select>
                    <button class="b rank-save-inline" name="action" value="set_role" {% if owner_exists and not owner_devices %}disabled title="An Owner device must be online first"{% endif %}>{% if owner_exists %}Save{% else %}Set first Owner{% endif %}</button>
                  </form>
                </div>
              </td>
              <td>{{ d.last_seen_str }}</td>
              <td>{% if d.blocked %}<span class="status-offline">Blocked</span>{% elif d.status == 'online' %}<span class="status-online">Online</span>{% else %}<span class="status-offline">Offline</span>{% endif %}</td>
              <td>
                <form method="post" style="margin:0">
                  <input type="hidden" name="did" value="{{ d.device_id }}">
                  <input type="hidden" name="p" value="{{ password }}">
                  {% if d.blocked %}<button class="b unblock" name="action" value="unblock">Unblock</button>{% else %}<button class="b block" name="action" value="block">Block</button>{% endif %}
                </form>
              </td>
            </tr>
          {% endfor %}
          </tbody>
        </table>
        <div id="emptyState" class="empty-state">No devices match your search or filter.</div>
      </div>
    </section>
    <div class="footer-note">IP history retained up to {{ ip_history_limit }} distinct addresses per device.</div>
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
            "id": str(device_id),
            "device_id": str(device_id),
            "selection_id": str(device_id),
            "name": str(device.get("display_name") or device.get("hostname") or "Unknown")[:64],
            "display_name": str(device.get("display_name") or device.get("username") or device.get("hostname") or "Unknown")[:64],
            "username": str(device.get("username") or device.get("display_name") or device.get("hostname") or "Unknown")[:64],
            "hostname": str(device.get("hostname") or "")[:64],
            "platform": str(device.get("platform") or "")[:80],
            "version": str(device.get("version") or "")[:32],
            "ip": str(device.get("ip") or device.get("last_ip") or "")[:64],
            "first_ip": str(device.get("first_ip") or "")[:64],
            "ip_updated_at": _timestamp(device.get("ip_updated_at", 0)),
            "ip_history": [
                {
                    "ip": str(item.get("ip") or "")[:64],
                    "first_seen": _timestamp(item.get("first_seen", 0)),
                    "last_seen": _timestamp(item.get("last_seen", 0)),
                    "count": max(1, int(item.get("count", 1) or 1)),
                }
                for item in (device.get("ip_history", []) if isinstance(device.get("ip_history"), list) else [])[-IP_HISTORY_LIMIT:]
                if isinstance(item, dict)
            ],
            "user_agent": str(device.get("user_agent") or "")[:256],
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
    expected_password = str(ADMIN_PASSWORD or "")
    authed = bool(expected_password) and hmac.compare_digest(pw.encode("utf-8"), expected_password.encode("utf-8"))
    wrong = bool(pw) and not authed
    notice = ""
    notice_kind = "success"

    if request.method == "POST" and authed:
        raw_did = str(request.form.get("did", "")).strip()
        action = str(request.form.get("action", "")).strip()
        with _DB_LOCK:
            data = _load()
            devices = data.get("devices", {}) if isinstance(data, dict) else {}
            canonical_id = _resolve_device_key(devices, raw_did) if raw_did else None
            target = devices.get(canonical_id) if canonical_id else None

            if action == "set_role":
                new_role = str(request.form.get("new_role", "")).strip().lower()
                if new_role not in VALID_ROLES:
                    notice = "Choose User, Admin, Co-dev or Owner."
                    notice_kind = "error"
                elif not isinstance(target, dict):
                    notice = "That device could not be found. Refresh the device list and try again."
                    notice_kind = "error"
                else:
                    owner_records = [
                        (str(key), value) for key, value in devices.items()
                        if isinstance(value, dict)
                        and str(value.get("role") or value.get("rank") or "user").strip().lower() == "owner"
                    ]
                    if not owner_records:
                        # One-time bootstrap: the protected dashboard password can
                        # nominate the first Owner only when no Owner exists yet.
                        if new_role != "owner":
                            notice = "No Owner exists yet. The first rank assignment must create the initial Owner."
                            notice_kind = "error"
                        elif target.get("blocked", False) or target.get("session_active") is False or not _is_online(target):
                            notice = "To create the first Owner, select an unblocked device that is currently online in Surface."
                            notice_kind = "error"
                        else:
                            now = time.time()
                            target["device_id"] = canonical_id
                            target["role"] = "owner"
                            target["rank"] = "owner"
                            target["rank_updated_at"] = now
                            target["rank_updated_by"] = "initial_owner_bootstrap"
                            plan = str(target.get("subscription_plan") or target.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN).strip().lower()
                            target["subscription_status"] = "active" if plan in VALID_SUBSCRIPTION_PLANS or target["role"] in {"owner", "codev"} else "inactive"
                            _save(data)
                            device_name = str(target.get("display_name") or target.get("hostname") or canonical_id)[:64]
                            notice = f"First Owner created: {device_name} is now Owner. Future rank changes require an online Owner device."
                    else:
                        acting_owner_raw = str(request.form.get("owner_device_id", "")).strip()
                        acting_owner_id = _resolve_device_key(devices, acting_owner_raw) if acting_owner_raw else None
                        acting_owner = devices.get(acting_owner_id) if acting_owner_id else None
                        acting_role = str((acting_owner or {}).get("role") or (acting_owner or {}).get("rank") or "user").strip().lower()
                        if (not isinstance(acting_owner, dict) or acting_role != "owner"
                                or acting_owner.get("blocked", False)
                                or acting_owner.get("session_active") is False
                                or not _is_online(acting_owner)):
                            notice = "Rank changes require an existing, unblocked Owner device that is currently online. Open Surface on the Owner device and refresh this page."
                            notice_kind = "error"
                        elif canonical_id == acting_owner_id:
                            notice = "You cannot change the authorizing Owner device's own rank. Use a different Owner device to change it."
                            notice_kind = "error"
                        else:
                            now = time.time()
                            target["device_id"] = canonical_id
                            target["role"] = new_role
                            target["rank"] = new_role
                            target["rank_updated_at"] = now
                            target["rank_updated_by"] = acting_owner_id
                            plan = str(target.get("subscription_plan") or target.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN).strip().lower()
                            target["subscription_status"] = "active" if plan in VALID_SUBSCRIPTION_PLANS or new_role in {"owner", "codev"} else "inactive"
                            _save(data)
                            device_name = str(target.get("display_name") or target.get("hostname") or canonical_id)[:64]
                            label = "Co-dev" if new_role == "codev" else new_role.title()
                            notice = f"Owner approved: {device_name} is now {label}."
            elif action in {"block", "unblock"} and isinstance(target, dict):
                target["blocked"] = action == "block"
                _save(data)
                device_name = str(target.get("display_name") or target.get("hostname") or canonical_id)[:64]
                notice = f"{device_name} has been {'blocked' if action == 'block' else 'unblocked'}."
            elif action in {"block", "unblock"}:
                notice = "That device could not be found. Refresh the device list and try again."
                notice_kind = "error"

    data = _load()
    devices_map = data.get("devices", {}) if isinstance(data, dict) else {}
    if not isinstance(devices_map, dict):
        devices_map = {}
    devices = list(devices_map.values())
    now = time.time()

    for d in devices:
        d["last_seen_str"] = _last_seen_str(d.get("last_seen", 0))
        d["role"] = str(d.get("role") or d.get("rank") or "user").lower()
        if d["role"] not in VALID_ROLES:
            d["role"] = "user"
        d["rank"] = d["role"]
        # Surface checks in about every 60 seconds. Use a 150-second grace window so
        # ordinary scheduling jitter does not make connected users flicker offline.
        d["status"] = "online" if _is_online(d, now) else "offline"

    devices.sort(key=lambda d: -_timestamp(d.get("last_seen", 0)))

    owner_exists = any(d.get("role") == "owner" for d in devices if isinstance(d, dict))
    owner_devices = []
    for d in devices:
        if (isinstance(d, dict) and d.get("role") == "owner" and not d.get("blocked")
                and d.get("session_active") is not False and _is_online(d, now)):
            owner_devices.append({
                "device_id": str(d.get("device_id") or ""),
                "label": f"{str(d.get('display_name') or d.get('hostname') or 'Owner device')[:48]} · {str(d.get('device_id') or '')[:8]}",
            })

    online_count = sum(1 for d in devices if d.get("status") == "online" and not d.get("blocked"))
    offline_count = sum(1 for d in devices if d.get("status") != "online" and not d.get("blocked"))
    return render_template_string(ADMIN_HTML, authed=authed, wrong=wrong,
                                  devices=devices, blocked=sum(1 for d in devices if d.get("blocked")),
                                  online_count=online_count, offline_count=offline_count,
                                  owner_exists=owner_exists, owner_devices=owner_devices,
                                  ip_history_limit=IP_HISTORY_LIMIT,
                                  password=pw if authed else "", notice=notice,
                                  notice_kind=notice_kind)

if __name__ == "__main__":
    print(f"🛡  License server on http://localhost:{PORT}")
    print(f"    Admin page and device rank controls:  http://localhost:{PORT}/admin")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", PORT)), debug=False)
