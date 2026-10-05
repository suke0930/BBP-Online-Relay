import base64
import http.client
import queue
import struct
import tempfile
import threading
import uuid
from pathlib import Path

from bbp_relay import protocol as v3
from bbp_relay import relay as relay_core
from bbp_relay import admin
from bbp_relay import server as server_module

def _register_body(client, nonce, mode=0, namespace=0):
    return struct.pack("<16s16sQBBHI", client, nonce, 0x00040000000A0B00,
                       mode, 0, namespace, 0)

def _heartbeat(scope=bytes(16), roster_version=0):
    return struct.pack("<16sII", scope, roster_version, 0)

def _start_client(v3, relay, endpoint, client_byte, mode=0, namespace=0):
    client = bytes([client_byte]) * 16
    nonce = bytes([client_byte + 1]) * 16
    replies = relay.handle(v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS",
                           _register_body(client, nonce, mode, namespace), endpoint, 0.0)
    token = replies[0].token
    confirmed = relay.handle(v3.PKT_HEARTBEAT, 0, token, _heartbeat(),
                             endpoint, 0.1)
    assert confirmed
    return token

def test_ban_store_normalizes_roundtrips_and_preserves_old_file_on_failure():
    temporary = tempfile.TemporaryDirectory()
    path = Path(temporary.name) / "bans.json"
    client = admin.normalize_ban({
        "kind": "client_id",
        "value": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "reason": " repeated abuse ",
    }, ban_id="0123456789abcdef", created_at="2026-09-11T12:00:00Z")
    network = admin.normalize_ban({
        "kind": "ip", "value": "192.0.2.44/24", "reason": "flood",
    }, ban_id="fedcba9876543210", created_at="2026-09-11T12:01:00Z")
    assert client["value"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert client["reason"] == "repeated abuse"
    assert network["value"] == "192.0.2.0/24"

    admin.save_bans(path, [client, network])
    assert admin.load_bans(path) == [client, network]
    original = path.read_bytes()
    saved_replace = admin.os.replace
    admin.os.replace = lambda *_args: (_ for _ in ()).throw(OSError("disk full"))
    try:
        try:
            admin.save_bans(path, [client])
        except OSError:
            pass
        else:
            raise AssertionError("save must fail")
    finally:
        admin.os.replace = saved_replace
    assert path.read_bytes() == original

    for invalid in (
        {"kind": "ip", "value": "2001:db8::/32", "reason": "x"},
        {"kind": "ip", "value": "bad", "reason": "x"},
        {"kind": "client_id", "value": "bad", "reason": "x"},
        {"kind": "ip", "value": "192.0.2.1", "reason": ""},
        {"kind": "ip", "value": "192.0.2.1", "reason": "x", "extra": 1},
    ):
        try:
            admin.normalize_ban(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(invalid)
    temporary.cleanup()

def test_dispatch_admin_persists_mutations_before_applying_them():
    temporary = tempfile.TemporaryDirectory()
    path = Path(temporary.name) / "bans.json"
    relay = relay_core.Relay()
    endpoint = ("198.51.100.3", 5000)
    token = _start_client(v3, relay, endpoint, 3)

    status, body, replies = admin.dispatch_admin(relay, path, "add_ban", {
        "kind": "client_id",
        "value": str(uuid.UUID(bytes=b"\x03" * 16)),
        "reason": "abuse",
    }, 1.0)
    assert status == 201 and body["ban"] == relay.bans[0]
    assert token not in relay.clients and replies
    assert admin.load_bans(path) == relay.bans

    saved = admin.save_bans
    admin.save_bans = lambda *_args: (_ for _ in ()).throw(OSError("disk full"))
    try:
        status, body, replies = admin.dispatch_admin(relay, path, "add_ban", {
            "kind": "ip", "value": "192.0.2.1", "reason": "flood",
        }, 2.0)
    finally:
        admin.save_bans = saved
    assert status == 500 and len(relay.bans) == 1 and replies == []

    ban_id = relay.bans[0]["id"]
    status, _body, _replies = admin.dispatch_admin(
        relay, path, "delete_ban", {"ban_id": ban_id}, 3.0)
    assert status == 200 and relay.bans == [] and admin.load_bans(path) == []
    assert admin.dispatch_admin(relay, path, "delete_ban", {"ban_id": ban_id}, 4.0)[0] == 404
    temporary.cleanup()

def test_dispatch_admin_status_reports_v4_transport():
    service = server_module.SecureRelay(app=relay_core.Relay())
    status, body, replies = admin.dispatch_admin(
        service.app, "unused.json", "status", {}, 0.0)
    assert status == 200 and body["transport"]["name"] == "v4" and replies == []

def test_admin_http_boundary_and_timed_out_command_is_cancelled():
    commands = queue.Queue()
    dashboard = b"<!doctype html><title>Relay</title>"
    password = "t" * 32
    token_hash = admin.hash_admin_token(password, salt=b"s" * 16)
    assert admin.verify_admin_token(token_hash, password)
    assert not admin.verify_admin_token(token_hash, "wrong")
    authorization = "Basic " + base64.b64encode(
        ("admin:" + password).encode()).decode()
    server = admin.create_admin_server(("127.0.0.1", 0), dashboard, commands,
                                    "admin", token_hash,
                                    command_timeout=0.05)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection(*server.server_address, timeout=1)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        assert response.status == 401
        assert response.getheader("WWW-Authenticate") == 'Basic realm="BBP Relay Admin"'
        response.read()

        connection.request("GET", "/", headers={"Authorization": authorization})
        response = connection.getresponse()
        assert response.status == 200 and response.read() == dashboard
        assert response.getheader("Cache-Control") == "no-store"
        assert response.getheader("X-Content-Type-Options") == "nosniff"
        assert response.getheader("Access-Control-Allow-Origin") is None

        connection.request("POST", "/api/bans", body=b"{}",
                           headers={"Content-Type": "application/json",
                                    "Authorization": authorization})
        response = connection.getresponse()
        assert response.status == 400
        response.read()

        connection.request("POST", "/api/bans", body=b"x" * 16385,
                           headers={"Content-Type": "application/json",
                                    "X-BBP-Admin": "1",
                                    "Authorization": authorization})
        response = connection.getresponse()
        assert response.status == 413
        response.read()

        connection.request("GET", "/api/status", headers={"Authorization": authorization})
        response = connection.getresponse()
        assert response.status == 503
        response.read()
        future, _action, _payload = commands.get_nowait()
        assert future.cancelled()
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join()

def test_admin_http_rejects_hostile_auth_and_json_without_dropping():
    token = "T" * 40
    server = admin.create_admin_server(("127.0.0.1", 0), b"x", queue.Queue(),
                                       "admin", admin.hash_admin_token(token))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(method, authorization, body=None, headers=()):
        connection = http.client.HTTPConnection(*server.server_address, timeout=2)
        connection.putrequest(method, "/api/bans")
        connection.putheader("Authorization", authorization)
        for name, value in headers:
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        return connection.getresponse().status

    try:
        for credential in ("\u00fc:x", "admin:\u00fc"):
            encoded = base64.b64encode(credential.encode()).decode()
            assert request("GET", "Basic " + encoded) == 401
        assert request("GET", "B\u00e4sic eDp4".encode("latin-1")) == 401
        valid = "Basic " + base64.b64encode(f"admin:{token}".encode()).decode()
        assert request("POST", valid, b"[" * 15000,
                       (("Content-Type", "application/json"), ("X-BBP-Admin", "1"))) == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
