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
import re
from urllib.parse import urlsplit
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
_MONGO_LAST_ERROR = ""


class LicenseDatabaseError(RuntimeError):
    """The license database could not be safely read or written."""


app = Flask(__name__)
_DB_LOCK = threading.Lock()


def _safe_database_error_message(error):
    """Return useful database diagnostics without ever echoing credentials."""
    message = str(error or "Unknown database error")
    message = re.sub(r"(?i)(mongodb(?:\+srv)?://)[^@\s]+@", r"\1***@", message)
    # Do not return environment values or query-string credentials to callers.
    for key in ("MONGODB_URI", "MONGO_URI", "MONGODB_URL", "MONGO_URL", "MONGODB_CONNECTION_STRING"):
        secret = os.environ.get(key, "").strip()
        if secret:
            message = message.replace(secret, "<MongoDB URI hidden>")
    return message[:700]


@app.errorhandler(LicenseDatabaseError)
def _database_error_response(error):
    safe_message = _safe_database_error_message(error)
    app.logger.error("Surface license database operation failed: %s", safe_message)
    return jsonify({
        "error": "The license database could not be read or saved. Existing data was not replaced.",
        "details": safe_message,
        "storage_backend": "mongodb" if _mongodb_is_enabled() else "local_json",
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


def _get_mongodb_uri():
    """Accept common Render/Atlas environment-variable names for the same URI."""
    for key in ("MONGODB_URI", "MONGO_URI", "MONGODB_URL", "MONGO_URL", "MONGODB_CONNECTION_STRING"):
        value = str(os.environ.get(key) or "").strip()
        if value:
            return value
    return ""


def _mongodb_is_enabled():
    return bool(_get_mongodb_uri())


def _mongo_collection():
    """Return a reusable MongoDB collection after validating the URI and pinging Atlas."""
    global _MONGO_CLIENT, _MONGO_CLIENT_URI, _MONGO_LAST_ERROR
    uri = _get_mongodb_uri()
    if not uri:
        raise LicenseDatabaseError(
            "MongoDB is not enabled. Add MONGODB_URI to the Render service environment variables."
        )

    # A slash in a MongoDB username/password must be percent-encoded. The
    # malformed URI supplied during setup placed part of the password after
    # the authority, causing PyMongo to parse the host incorrectly.
    try:
        parsed = urlsplit(uri)
        if parsed.scheme not in {"mongodb", "mongodb+srv"}:
            raise LicenseDatabaseError("MONGODB_URI must start with mongodb:// or mongodb+srv://")
        if "@" in uri and ("@" not in parsed.netloc or parsed.netloc.count("@") != 1):
            raise LicenseDatabaseError(
                "MONGODB_URI is malformed: a reserved character in the username/password is not URL-encoded. "
                "Encode a slash as %2F, an at-sign as %40, a colon as %3A, and a hash as %23 in the password."
            )
        # Force evaluation of host and port so malformed authority strings fail here.
        if not parsed.hostname:
            raise LicenseDatabaseError("MONGODB_URI does not contain a valid MongoDB host.")
        _ = parsed.port
    except LicenseDatabaseError:
        raise
    except Exception as exc:
        raise LicenseDatabaseError(f"MONGODB_URI is malformed: {exc}") from exc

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
                        "MongoDB is configured but PyMongo is not installed. Add 'pymongo[srv]' to requirements.txt and redeploy."
                    ) from exc
                candidate = None
                try:
                    candidate = MongoClient(
                        uri,
                        serverSelectionTimeoutMS=15000,
                        connectTimeoutMS=15000,
                        socketTimeoutMS=30000,
                        retryWrites=True,
                        w="majority",
                        appname="SurfaceLicenseServer",
                    )
                    # MongoClient is lazy: construction alone does not prove
                    # credentials, DNS, network access, or Atlas availability.
                    candidate.admin.command("ping")
                except Exception as exc:
                    if candidate is not None:
                        try:
                            candidate.close()
                        except Exception:
                            pass
                    _MONGO_CLIENT = None
                    _MONGO_CLIENT_URI = None
                    _MONGO_LAST_ERROR = _safe_database_error_message(exc)
                    raise LicenseDatabaseError(
                        "Could not connect to MongoDB Atlas. Check the URL-encoded MONGODB_URI, "
                        "Database Access username/password, Atlas Network Access allowlist, and outbound Render access. "
                        f"Connection detail: {_MONGO_LAST_ERROR}"
                    ) from exc
                _MONGO_CLIENT = candidate
                _MONGO_CLIENT_URI = uri
                _MONGO_LAST_ERROR = ""
            return _MONGO_CLIENT[MONGODB_DB_NAME][MONGODB_COLLECTION_NAME]
    except LicenseDatabaseError:
        raise
    except Exception as exc:
        _MONGO_LAST_ERROR = _safe_database_error_message(exc)
        raise LicenseDatabaseError(f"Could not initialize the MongoDB client: {_MONGO_LAST_ERROR}") from exc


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



@app.route("/health/database", methods=["GET"])
def database_health():
    """Verify selected storage backend and perform a real MongoDB write/read probe."""
    if not _mongodb_is_enabled():
        return jsonify({
            "ok": False,
            "backend": "local_json",
            "message": "This Render service is not configured to use MongoDB. Add MONGODB_URI in Environment and redeploy.",
        }), 503
    try:
        # _mongo_collection validates the URI, authenticates, and runs ping.
        _mongo_collection()
        health_collection = _MONGO_CLIENT[MONGODB_DB_NAME]["surface_health"]
        now = datetime.now(timezone.utc)
        health_collection.update_one(
            {"_id": "license-server-write-read-check"},
            {"$set": {"last_checked_at": now, "status": "ok"}},
            upsert=True,
        )
        saved = health_collection.find_one({"_id": "license-server-write-read-check"})
        if not isinstance(saved, dict) or saved.get("status") != "ok":
            raise LicenseDatabaseError("MongoDB accepted the health update but the saved test record could not be read back.")
        return jsonify({
            "ok": True,
            "backend": "mongodb",
            "database": MONGODB_DB_NAME,
            "state_collection": MONGODB_COLLECTION_NAME,
            "chat_collection": MONGODB_CHAT_COLLECTION_NAME,
            "write_read_test": "passed",
            "message": "MongoDB connection, write, and read all succeeded.",
        })
    except LicenseDatabaseError as exc:
        return jsonify({"ok": False, "backend": "mongodb", "message": _safe_database_error_message(exc)}), 503
    except Exception as exc:
        safe = _safe_database_error_message(exc)
        app.logger.error("MongoDB health check failed: %s", safe)
        return jsonify({"ok": False, "backend": "mongodb", "message": safe}), 503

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
                "self_rank_enabled": True,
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


SELF_RANK_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Surface · Choose Your Rank</title>
<style>
:root{color-scheme:dark;--bg:#080a12;--panel:#111522;--border:#242b3e;--text:#edf0ff;--muted:#929bb5;--accent:#7567f8;--good:#38c995;--bad:#ff727e}
*{box-sizing:border-box}body{margin:0;min-height:100vh;padding:28px 16px;display:grid;place-items:center;background:radial-gradient(ellipse at 20% 0%,#1b1b3a 0,transparent 46%),var(--bg);color:var(--text);font:15px/1.5 Inter,Segoe UI,system-ui,sans-serif}
.card{width:min(100%,520px);padding:28px;border:1px solid var(--border);border-radius:20px;background:rgba(17,21,34,.96);box-shadow:0 24px 80px #0008}
.brand{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:#aaa4ff;font-weight:750}.title{margin:9px 0 4px;font-size:27px;letter-spacing:-.03em}.sub{margin:0 0 24px;color:var(--muted);font-size:13px}
label{display:block;font-size:12px;font-weight:700;color:#c5cbe0;margin:16px 0 7px}input,select{width:100%;padding:12px 13px;border-radius:10px;border:1px solid var(--border);background:#090d18;color:var(--text);font:inherit;outline:none}input:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px #7567f828}
.hint{font-size:12px;line-height:1.55;color:var(--muted);margin:8px 0 16px}.hint code{color:#d5d1ff;overflow-wrap:anywhere}.buttons{display:flex;gap:10px;margin-top:18px}.buttons button{flex:1;border:0;border-radius:10px;padding:12px 14px;font:inherit;font-weight:750;cursor:pointer}.check{background:#272e43;color:#e6e9fb}.save{background:linear-gradient(135deg,#786cff,#574be0);color:#fff}.buttons button:disabled{opacity:.55;cursor:wait}.status{min-height:22px;margin:16px 0 0;font-size:13px;color:var(--muted);overflow-wrap:anywhere}.status.good{color:var(--good)}.status.bad{color:var(--bad)}.security{border-top:1px solid var(--border);padding-top:16px;margin-top:20px;color:#808aa5;font-size:11px;line-height:1.6}
</style></head><body><main class="card"><div class="brand">Surface License Server</div><h1 class="title">Choose your rank</h1><p class="sub">Select the rank for your own registered Surface device.</p>
<label for="session-token">This device's Surface session token</label><input id="session-token" type="password" autocomplete="off" spellcheck="false" placeholder="Paste chat_token from config.json">
<p class="hint">On Windows, open <code>%APPDATA%\WebAnswer\config.json</code> and copy the value of <code>chat_token</code>. Keep this token private. It grants access to this device's session.</p>
<label for="rank">Your rank</label><select id="rank"><option value="user">User</option><option value="admin">Admin</option><option value="codev">Co-dev</option><option value="owner">Owner</option></select>
<div class="buttons"><button class="check" id="check" type="button" onclick="checkRank()">Check current rank</button><button class="save" id="save" type="button" onclick="saveRank()">Save my rank</button></div>
<p class="status" id="status" role="status" aria-live="polite"></p>
<div class="security">Rank changes apply only to the device authenticated by this session token. Anyone may choose any rank for their own device. Owner rank grants full Surface privileges. Do not share your session token.</div>
</main><script>
const tokenEl=document.getElementById('session-token'),rankEl=document.getElementById('rank'),statusEl=document.getElementById('status'),checkBtn=document.getElementById('check'),saveBtn=document.getElementById('save');
function setStatus(text,kind){statusEl.textContent=text;statusEl.className='status '+(kind||'');}
async function callRank(method,rank){const token=tokenEl.value.trim();if(token.length<24){throw new Error('Paste the chat_token value from this PC’s config.json first.');}const headers={'X-Chat-Token':token};const opts={method,headers};if(method==='POST'){headers['Content-Type']='application/json';opts.body=JSON.stringify({rank});}const response=await fetch('/rank/self.json',opts);const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||`Request failed (HTTP ${response.status}).`);return data;}
async function checkRank(){checkBtn.disabled=true;setStatus('Checking your Surface session…');try{const d=await callRank('GET');const role=String(d.rank||d.role||'user').toLowerCase();if(['user','admin','codev','owner'].includes(role))rankEl.value=role;setStatus('Your current rank is '+(role==='codev'?'Co-dev':role.charAt(0).toUpperCase()+role.slice(1))+'.','good');}catch(e){setStatus(e.message||'Could not check the session.','bad');}finally{checkBtn.disabled=false;}}
async function saveRank(){saveBtn.disabled=true;checkBtn.disabled=true;setStatus('Saving your rank…');try{const d=await callRank('POST',rankEl.value);const role=String(d.rank||d.role||rankEl.value).toLowerCase();setStatus('Saved. This device is now '+(role==='codev'?'Co-dev':role.charAt(0).toUpperCase()+role.slice(1))+'. Reopen Surface or refresh its account status to apply access changes.','good');}catch(e){setStatus(e.message||'Could not save your rank.','bad');}finally{saveBtn.disabled=false;checkBtn.disabled=false;}}
</script></body></html>"""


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


@app.route("/rank", methods=["GET"])
def self_rank_web_page():
    """A small hosted web page so users can choose their own device rank."""
    return render_template_string(SELF_RANK_HTML)


@app.route("/rank/self.json", methods=["GET", "POST"])
def set_own_rank():
    """Allow any authenticated, unblocked device to choose its own Surface rank.

    This is intentionally self-service: User, Admin, Co-dev, and Owner all have
    the same ability to set the rank of their currently authenticated device.
    It does not permit changing another device's rank.
    """
    did = str(request.headers.get("X-Device-ID", "")).strip()
    token = str(request.headers.get("X-Chat-Token", "")).strip()
    if not token:
        return jsonify({"error": "Enter the Surface session token from this PC's config.json file."}), 401
    if len(token) > 200:
        return jsonify({"error": "Invalid Surface session token."}), 401

    body = request.get_json(silent=True) or {}
    if request.method == "POST":
        if not isinstance(body, dict):
            return jsonify({"error": "A JSON object is required."}), 400
        new_role = str(body.get("rank") or body.get("role") or "").strip().lower()
        if new_role not in VALID_ROLES:
            return jsonify({"error": "Choose User, Admin, Co-dev, or Owner."}), 400
    else:
        new_role = ""

    with _DB_LOCK:
        data = _load()
        devices = data.get("devices", {})
        # The Surface desktop client sends both headers. The hosted web page
        # sends only the secret session token and the server resolves its device.
        if did:
            if len(did) > 64:
                return jsonify({"error": "Invalid Surface device ID."}), 400
            canonical_id = _resolve_device_key(devices, did)
            if not canonical_id:
                return jsonify({"error": "This device is not registered with Surface."}), 404
        else:
            canonical_id = _find_device_by_session_token(devices, token)
            if not canonical_id:
                return jsonify({"error": "That session token was not found. Copy the chat_token value from this PC's config.json and try again."}), 401

        device = devices.get(canonical_id)
        if not isinstance(device, dict):
            return jsonify({"error": "This device is not registered with Surface."}), 404
        saved_token = str(device.get("chat_token", ""))
        if not saved_token or not hmac.compare_digest(token.encode("utf-8"), saved_token.encode("utf-8")):
            return jsonify({"error": "Invalid Surface session token. Use the token from the same PC."}), 401
        if device.get("blocked", False):
            return jsonify({"error": "This device is blocked and cannot change its rank."}), 403

        if request.method == "GET":
            return jsonify({
                "ok": True,
                "device_id": canonical_id,
                "rank": str(device.get("role") or device.get("rank") or "user").lower(),
                "role": str(device.get("role") or device.get("rank") or "user").lower(),
                "subscription_plan": str(device.get("subscription_plan") or device.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN),
            })

        now = time.time()
        _record_device_ip(device, _request_client_ip(), now)
        current_agent = str(request.headers.get("User-Agent", "") or "")[:256]
        if current_agent:
            device["user_agent"] = current_agent
        device["role"] = new_role
        device["rank"] = new_role
        device["rank_updated_at"] = now
        device["rank_updated_by"] = canonical_id
        plan = str(device.get("subscription_plan") or device.get("plan") or UNASSIGNED_SUBSCRIPTION_PLAN).strip().lower()
        device["subscription_status"] = "active" if plan in VALID_SUBSCRIPTION_PLANS or new_role in {"owner", "codev"} else "inactive"
        _save(data)

    return jsonify({"ok": True, "device_id": canonical_id, "rank": new_role, "role": new_role,
                    "self_rank_enabled": True,
                    "subscription_status": device["subscription_status"], "updated_at": now})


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
        <a href="/rank">Choose my rank</a>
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
        <span style="color:#7a7f9a; font-size:0.9rem;">Auto-refreshing every 15s · IP history retained (last {{ ip_history_limit }} changes)</span>
      </div>
    </div>

    <table>
      <thead><tr><th>Username / Device</th><th>Device ID</th><th>IP Address</th><th>Platform</th><th>Version</th><th>Rank</th><th>Last seen</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>
      {% for d in devices %}
        <tr>
          <td><strong>{{ d.display_name or d.hostname or "Unknown" }}</strong></td>
          <td class="mono">{{ d.device_id[:8] }}…</td>
          <td class="mono" title="First IP: {{ d.first_ip or 'unknown' }}; IP changes recorded: {{ d.ip_history|length }}">{{ d.ip or "—" }}</td>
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
                                  ip_history_limit=IP_HISTORY_LIMIT,
                                  password=pw if authed else "")

if __name__ == "__main__":
    print(f"Surface License Server on port {os.environ.get('PORT', PORT)}")
    print(f"Storage backend: {'MongoDB Atlas' if _mongodb_is_enabled() else 'LOCAL JSON (MongoDB not configured)'}")
    print("Database diagnostics: /health/database")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", PORT)), debug=False)
