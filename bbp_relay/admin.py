"""Ban persistence, admin authentication/HTTP, and country lookup."""

import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import queue
import secrets
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def normalize_ban(value, *, ban_id=None, created_at=None):
    if not isinstance(value, dict) or set(value) != {"kind", "value", "reason"}:
        raise ValueError("ban fields")
    kind = value["kind"]
    if not isinstance(value["value"], str):
        raise ValueError("ban value")
    reason = value["reason"].strip() if isinstance(value["reason"], str) else ""
    if not 1 <= len(reason) <= 200:
        raise ValueError("ban reason")
    if kind == "client_id":
        try:
            normalized = str(uuid.UUID(value["value"]))
        except (AttributeError, TypeError, ValueError):
            raise ValueError("client id") from None
    elif kind == "ip":
        try:
            network = ipaddress.ip_network(value["value"], strict=False)
        except (TypeError, ValueError):
            raise ValueError("ip network") from None
        if network.version != 4:
            raise ValueError("IPv4 required")
        normalized = str(network)
    else:
        raise ValueError("ban kind")
    ban_id = secrets.token_hex(8) if ban_id is None else ban_id
    if not isinstance(ban_id, str) or len(ban_id) != 16 or any(
            char not in "0123456789abcdef" for char in ban_id):
        raise ValueError("ban id")
    created_at = (datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                  if created_at is None else created_at)
    if not isinstance(created_at, str) or not created_at.endswith("Z"):
        raise ValueError("created at")
    try:
        parsed_at = datetime.fromisoformat(created_at[:-1] + "+00:00")
    except (AttributeError, TypeError, ValueError):
        raise ValueError("created at") from None
    if parsed_at.utcoffset() != timezone.utc.utcoffset(parsed_at):
        raise ValueError("created at")
    return {"id": ban_id, "kind": kind, "value": normalized,
            "reason": reason, "created_at": created_at}

def load_bans(path):
    path = Path(path)
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("ban file must contain a list")
    bans = []
    ids = set()
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"id", "kind", "value", "reason", "created_at"}:
            raise ValueError("stored ban fields")
        ban = normalize_ban({key: item[key] for key in ("kind", "value", "reason")},
                            ban_id=item["id"], created_at=item["created_at"])
        if ban["id"] in ids:
            raise ValueError("duplicate ban id")
        ids.add(ban["id"])
        bans.append(ban)
    return bans

def save_bans(path, bans):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         prefix=path.name + ".", delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(bans, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

def load_country_lookup(path):
    if not path:
        return None
    try:
        import maxminddb
        reader = maxminddb.open_database(path)
    except (ImportError, OSError, ValueError) as error:
        print(f"country database unavailable: {error}", file=sys.stderr)
        return None

    def lookup(address):
        record = reader.get(address) or {}
        return record.get("country", {}).get("iso_code")

    return lookup

def _admin_hash_parts(encoded):
    try:
        algorithm, raw_salt, raw_digest = encoded.split(":")
        salt = bytes.fromhex(raw_salt)
        digest = bytes.fromhex(raw_digest)
    except (AttributeError, TypeError, ValueError):
        raise ValueError("invalid admin token hash") from None
    if algorithm != "sha256" or len(salt) < 16 or len(digest) != 32:
        raise ValueError("invalid admin token hash")
    return salt, digest

def hash_admin_token(token, *, salt=None):
    if not isinstance(token, str) or len(token) < 32:
        raise ValueError("invalid admin token")
    salt = secrets.token_bytes(16) if salt is None else salt
    if not isinstance(salt, bytes) or len(salt) < 16:
        raise ValueError("invalid token hash settings")
    digest = hashlib.sha256(salt + token.encode()).digest()
    return f"sha256:{salt.hex()}:{digest.hex()}"

def verify_admin_token(encoded, token):
    try:
        salt, expected = _admin_hash_parts(encoded)
    except ValueError:
        return False
    actual = hashlib.sha256(salt + token.encode()).digest()
    return secrets.compare_digest(actual, expected)

def dispatch_admin(relay, ban_path, action, payload, now):
    try:
        if action == "status":
            body = relay.admin_status(now)
            body["listener"] = getattr(relay, "listener", None)
            transport_status = getattr(relay, "transport_status", None)
            body["transport"] = (transport_status(now) if transport_status is not None
                                 else {"name": "v3"})
            return 200, body, []
        if action == "bans":
            return 200, {"bans": list(relay.bans)}, []
        if action == "disconnect":
            if set(payload) != {"client_id"}:
                raise ValueError("disconnect fields")
            client_id = uuid.UUID(payload["client_id"]).bytes
            replies = relay.admin_disconnect(client_id)
            return ((200, {"disconnected": payload["client_id"]}, replies)
                    if replies is not None else
                    (404, {"error": "client not found"}, []))
        if action == "add_ban":
            ban = normalize_ban(payload)
            save_bans(ban_path, relay.bans + [ban])
            replies = relay.admin_add_ban(ban)
            return 201, {"ban": ban}, replies
        if action == "delete_ban":
            if set(payload) != {"ban_id"}:
                raise ValueError("delete fields")
            remaining = [ban for ban in relay.bans if ban["id"] != payload["ban_id"]]
            if len(remaining) == len(relay.bans):
                return 404, {"error": "ban not found"}, []
            save_bans(ban_path, remaining)
            relay.admin_delete_ban(payload["ban_id"])
            return 200, {"deleted": payload["ban_id"]}, []
        return 404, {"error": "not found"}, []
    except (TypeError, ValueError):
        return 400, {"error": "invalid request"}, []
    except OSError:
        return 500, {"error": "ban file write failed"}, []

def drain_admin_commands(commands, relay, ban_path, now):
    replies = []
    while True:
        try:
            future, action, payload = commands.get_nowait()
        except queue.Empty:
            return replies
        if not future.set_running_or_notify_cancel():
            continue
        try:
            result = dispatch_admin(relay, ban_path, action, payload, now)
        except Exception as error:
            future.set_exception(error)
        else:
            future.set_result(result[:2])
            replies.extend(result[2])

def create_admin_server(address, dashboard, commands, admin_user,
                        admin_token_hash, command_timeout=1.0):
    if not isinstance(admin_user, str) or not admin_user or ":" in admin_user:
        raise ValueError("invalid admin user")
    _admin_hash_parts(admin_token_hash)

    def authorized(header):
        try:
            scheme, encoded = header.split(" ", 1)
            decoded = base64.b64decode(encoded, validate=True).decode()
            user, token = decoded.split(":", 1)
        except (AttributeError, UnicodeDecodeError, ValueError):
            return False
        token_matches = verify_admin_token(admin_token_hash, token)
        return (secrets.compare_digest(scheme, "Basic") and
                secrets.compare_digest(user, admin_user) and token_matches)

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, body, content_type="application/json; charset=utf-8",
                  extra_headers=()):
            if isinstance(body, dict):
                body = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in extra_headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def parse_request(self):
            if not super().parse_request():
                return False
            if authorized(self.headers.get("Authorization")):
                return True
            self._send(401, {"error": "authentication required"}, extra_headers=(
                ("WWW-Authenticate", 'Basic realm="BBP Relay Admin"'),))
            return False

        def _submit(self, action, payload=None):
            future = concurrent.futures.Future()
            commands.put((future, action, {} if payload is None else payload))
            try:
                status, body = future.result(timeout=command_timeout)
            except concurrent.futures.TimeoutError:
                if future.cancel():
                    status, body = 503, {"error": "relay unavailable"}
                else:
                    try:
                        status, body = future.result()
                    except Exception:
                        status, body = 500, {"error": "internal error"}
            except Exception:
                status, body = 500, {"error": "internal error"}
            self._send(status, body)

        def _mutation_body(self):
            if self.headers.get("X-BBP-Admin") != "1" or \
                    self.headers.get_content_type() != "application/json":
                self._send(400, {"error": "required mutation headers missing"})
                return None
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if length > 16384:
                self.close_connection = True
                self._send(413, {"error": "request body too large"})
                return None
            if length < 0:
                self._send(400, {"error": "invalid content length"})
                return None
            try:
                body = json.loads(self.rfile.read(length))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send(400, {"error": "invalid JSON"})
                return None
            if not isinstance(body, dict):
                self._send(400, {"error": "JSON object required"})
                return None
            return body

        def _not_allowed_or_found(self):
            client_part = (self.path[len("/api/clients/"):-len("/disconnect")]
                           if self.path.startswith("/api/clients/") and
                           self.path.endswith("/disconnect") else "")
            ban_part = (self.path[len("/api/bans/"):]
                        if self.path.startswith("/api/bans/") else "")
            known = self.path in ("/", "/api/status", "/api/bans") or \
                (bool(client_part) and "/" not in client_part) or \
                (bool(ban_part) and "/" not in ban_part)
            self._send(405 if known else 404,
                       {"error": "method not allowed" if known else "not found"})

        def do_GET(self):
            if self.path == "/":
                self._send(200, dashboard, "text/html; charset=utf-8")
            elif self.path == "/api/status":
                self._submit("status")
            elif self.path == "/api/bans":
                self._submit("bans")
            else:
                self._not_allowed_or_found()

        def do_POST(self):
            client_id = None
            prefix, suffix = "/api/clients/", "/disconnect"
            if self.path.startswith(prefix) and self.path.endswith(suffix):
                client_id = self.path[len(prefix):-len(suffix)]
                valid_route = bool(client_id) and "/" not in client_id
            else:
                valid_route = self.path == "/api/bans"
            if not valid_route:
                self._not_allowed_or_found()
                return
            body = self._mutation_body()
            if body is None:
                return
            if client_id is not None:
                if body:
                    self._send(400, {"error": "unknown fields"})
                else:
                    self._submit("disconnect", {"client_id": client_id})
            else:
                self._submit("add_ban", body)

        def do_DELETE(self):
            prefix = "/api/bans/"
            if not self.path.startswith(prefix) or not self.path[len(prefix):] or \
                    "/" in self.path[len(prefix):]:
                self._not_allowed_or_found()
                return
            body = self._mutation_body()
            if body is None:
                return
            if body:
                self._send(400, {"error": "unknown fields"})
            else:
                self._submit("delete_ban", {"ban_id": self.path[len(prefix):]})

        do_HEAD = do_PUT = do_PATCH = do_OPTIONS = _not_allowed_or_found

        def log_message(self, format_, *args):
            print("admin " + format_ % args, file=sys.stderr)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    return Server(address, Handler)
