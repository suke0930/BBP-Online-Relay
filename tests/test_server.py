import json
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from bbp_relay import protocol as v3
from bbp_relay import transport as v4
from bbp_relay import relay as relay_core
from bbp_relay import server as server_module
from bbp_relay import admin

ROOT = Path(__file__).resolve().parents[1]

def _handshake(v4, service, client, endpoint, now=20.0):
    replies = service.receive(client.start(), endpoint, now)
    assert len(replies) == 1
    retry, plaintext = client.receive(replies[0][0])
    assert plaintext is None
    replies = service.receive(retry, endpoint, now)
    assert len(replies) == 1
    outbound, plaintext = client.receive(replies[0][0])
    assert outbound is None and plaintext is None and client.ready

def _inner_messages(v3, client, packets):
    reassembler = v3.Reassembler()
    messages = []
    for packet, _endpoint in packets:
        _outbound, inner = client.receive(packet)
        assert inner is not None
        message = reassembler.push(inner, ("relay", 24873), now=0)
        if message is not None:
            messages.append(message)
    return messages

def _register_body(client_id=b"C" * 16, nonce=b"N" * 16):
    return struct.pack("<16s16sQII", client_id, nonce,
                       0x00040000000A0B00, 0, 0)

def _room_create(epoch, room):
    network = bytearray(0x108)
    network[:6] = bytes.fromhex("021122334455")
    network[6] = 11
    network[8] = 1
    network[0x0C:0x10] = bytes.fromhex("001f3215")
    network[0x10:0x14] = bytes.fromhex("00002810")
    network[0x1C] = 1
    network[0x1D] = 4
    node = bytearray(0x28)
    node[0x20:0x22] = b"\x01\0"
    return struct.pack("<Q16s", epoch, room) + network + node

def test_encrypted_register_and_heartbeat_reach_existing_relay_core():

    endpoint = ("192.0.2.10", 40000)
    client = v4.Client(private_key=bytes(range(1, 33)))
    service = server_module.SecureRelay(
        transport=v4.Server(
            cookie_key=b"K" * 32,
            private_key_factory=lambda: bytes(range(33, 65)),
            connection_id_factory=lambda: 1,
        ))
    _handshake(v4, service, client, endpoint)

    register = v3.pack_fragments(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                                 _register_body())[0]
    replies = service.receive(client.wrap(register), endpoint, 21.0)
    messages = _inner_messages(v3, client, replies)
    assert len(messages) == 1 and messages[0].packet_type == v3.PKT_REGISTER_ACK
    token = messages[0].token

    heartbeat_body = struct.pack("<16sII", bytes(16), 0, 0)
    heartbeat = v3.pack_fragments(v3.PKT_HEARTBEAT, 0, token,
                                  heartbeat_body)[0]
    replies = service.receive(client.wrap(heartbeat), endpoint, 22.0)
    messages = _inner_messages(v3, client, replies)
    assert any(message.packet_type == v3.PKT_ROOM_LIST for message in messages)
    assert token in service.app.clients
    assert service.transport.sessions[client.connection_id].active

def test_probe_status_are_encrypted_and_plain_v3_is_silent():

    endpoint = ("192.0.2.10", 40000)
    client = v4.Client(private_key=bytes(range(1, 33)))
    service = server_module.SecureRelay(
        transport=v4.Server(
            cookie_key=b"K" * 32,
            private_key_factory=lambda: bytes(range(33, 65)),
            connection_id_factory=lambda: 1,
        ))
    probe = v3.pack_fragments(v3.PKT_PROBE, 0, v3.ADMISSION_MARKER,
                              b"12345678")[0]
    assert service.receive(probe, endpoint, 0.0) == []

    _handshake(v4, service, client, endpoint)
    encrypted = client.wrap(probe)
    replies = service.receive(encrypted, endpoint, 21.0)
    assert probe not in replies[0][0]
    messages = _inner_messages(v3, client, replies)
    assert messages[0].packet_type == v3.PKT_PROBE_ACK
    assert messages[0].body == b"12345678"

def test_transport_status_reports_v4_sessions_without_secrets():

    endpoint = ("192.0.2.10", 40000)
    client = v4.Client(private_key=bytes(range(1, 33)))
    service = server_module.SecureRelay(
        transport=v4.Server(
            cookie_key=b"K" * 32,
            private_key_factory=lambda: bytes(range(33, 65)),
            connection_id_factory=lambda: 1,
        ))
    _handshake(v4, service, client, endpoint, now=20.0)
    pending = service.transport_status(21.0)
    assert pending["session_count"] == 1 and pending["active_count"] == 0
    assert pending["pending_count"] == 1 and pending["sessions"][0]["active"] is False

    register = v3.pack_fragments(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                                 _register_body())[0]
    replies = service.receive(client.wrap(register), endpoint, 21.0)
    token = _inner_messages(v3, client, replies)[0].token
    heartbeat = v3.pack_fragments(
        v3.PKT_HEARTBEAT, 0, token, struct.pack("<16sII", bytes(16), 0, 0))[0]
    service.receive(client.wrap(heartbeat), endpoint, 22.0)

    status = service.transport_status(23.0)
    assert status["name"] == "v4"
    assert status["session_count"] == 1 and status["active_count"] == 1
    assert status["pending_count"] == 0
    assert status["session_limit"] == v4.MAX_SESSIONS
    assert status["sessions"] == [{
        "endpoint": {"ip": "192.0.2.10", "port": 40000},
        "active": True,
        "created_ago": 3.0,
        "last_valid_ago": 1.0,
    }]
    encoded = json.dumps(status)
    assert "key" not in encoded and "public" not in encoded
    assert "connection_id" not in encoded

def test_rtt_probe_is_encrypted_and_updates_admin_status():

    endpoint = ("192.0.2.10", 40000)
    client = v4.Client(private_key=bytes(range(1, 33)))
    service = server_module.SecureRelay(
        app=relay_core.Relay(challenge_factory=lambda: b"P" * 16),
        transport=v4.Server(
            cookie_key=b"K" * 32,
            private_key_factory=lambda: bytes(range(33, 65)),
            connection_id_factory=lambda: 1,
        ))
    _handshake(v4, service, client, endpoint)
    register = v3.pack_fragments(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                                 _register_body())[0]
    token = _inner_messages(v3, client,
                            service.receive(client.wrap(register), endpoint, 21.0))[0].token
    heartbeat = v3.pack_fragments(
        v3.PKT_HEARTBEAT, 0, token, struct.pack("<16sII", bytes(16), 0, 0))[0]
    service.receive(client.wrap(heartbeat), endpoint, 22.0)

    encrypted_probe = service.sweep(27.0)
    messages = _inner_messages(v3, client, encrypted_probe)
    assert messages[0].packet_type == v3.PKT_PATH_CHALLENGE
    assert messages[0].body == b"P" * 16
    response = v3.pack_fragments(v3.PKT_PATH_RESPONSE, 0, token, b"P" * 16)[0]
    service.receive(client.wrap(response), endpoint, 27.025)
    assert service.app.admin_status(27.025)["clients"][0]["rtt_ms"] == 25

def test_main_survives_iteration_error_and_preserves_sweep_receive_order(monkeypatch):
    events = []
    received_times = []
    endpoint = ("192.0.2.10", 40000)

    class FakeSocket:
        def __init__(self):
            self.receives = 0

        def bind(self, _address):
            pass

        def settimeout(self, _timeout):
            pass

        def sendto(self, data, destination):
            events.append(("send", data, destination))

        def recvfrom(self, _size):
            self.receives += 1
            events.append(("recv", self.receives))
            if self.receives == 1:
                raise RuntimeError("transient iteration error")
            if self.receives == 2:
                assert any(event[0] == "send" and event[1] == b"sweep"
                           for event in events)
                return b"ciphertext", endpoint
            raise KeyboardInterrupt

        def close(self):
            events.append(("socket-close",))

    class FakeAdmin:
        def serve_forever(self):
            pass

        def shutdown(self):
            events.append(("admin-shutdown",))

        def server_close(self):
            pass

    class FakeService:
        def __init__(self, **kwargs):
            self.app = kwargs["app"]

        def sweep(self, now):
            events.append(("sweep", now))
            return [(b"sweep", endpoint)]

        def encode_replies(self, _replies):
            return []

        def receive(self, packet, peer, now):
            assert packet == b"ciphertext" and peer == endpoint
            received_times.append(now)
            return []

    args = SimpleNamespace(
        bind="127.0.0.1:24873", admin_bind="127.0.0.1:24874",
        dashboard=str(ROOT / "bbp_relay" / "dashboard.html"),
        ban_file="unused-bans.json", hash_admin_token=False)
    monkeypatch.setattr(server_module.argparse.ArgumentParser, "parse_args",
                        lambda _self: args)
    monkeypatch.setattr(server_module.socket, "socket", lambda *_a, **_k: FakeSocket())
    monkeypatch.setattr(server_module.time, "monotonic",
                        iter((10.0, 11.0, 11.25, 12.0)).__next__)
    monkeypatch.setattr(server_module.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(admin, "load_bans", lambda _path: [])
    monkeypatch.setattr(admin, "create_admin_server", lambda *_a, **_k: FakeAdmin())
    monkeypatch.setattr(admin, "drain_admin_commands", lambda *_a, **_k: [])
    monkeypatch.setattr(relay_core, "Relay", lambda **_kwargs: SimpleNamespace())
    monkeypatch.setattr(server_module, "SecureRelay", FakeService)
    monkeypatch.setenv("BBP_RELAY_ADMIN_TOKEN_HASH", "sha256:" + "00" * 16 + ":" + "00" * 32)

    try:
        server_module.main()
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("fake receive loop did not stop")

    recv_positions = [index for index, event in enumerate(events)
                      if event[0] == "recv"]
    for recv_position in recv_positions[:2]:
        preceding_sweeps = [index for index, event in enumerate(events[:recv_position])
                            if event[0] == "sweep"]
        assert preceding_sweeps
        latest_sweep = preceding_sweeps[-1]
        assert any(event[0] == "send" and event[1] == b"sweep"
                   for event in events[latest_sweep + 1:recv_position])
    assert received_times == [11.25]


def test_hash_admin_token_cli_reads_secret_with_getpass(monkeypatch, capsys):
    args = SimpleNamespace(hash_admin_token=True)
    monkeypatch.setattr(server_module.argparse.ArgumentParser, "parse_args",
                        lambda _self: args)
    monkeypatch.setattr(server_module.getpass, "getpass", lambda prompt: "T" * 32)
    monkeypatch.setattr(server_module.admin_module, "hash_admin_token",
                        lambda token: "hash:" + token)

    server_module.main()

    assert capsys.readouterr().out == "hash:" + "T" * 32 + "\n"


def test_package_module_help_exits_cleanly():
    process = subprocess.run(
        [sys.executable, "-m", "bbp_relay", "--help"], cwd=str(ROOT),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.returncode == 0, process.stderr.decode()
    assert "usage" in process.stdout.decode() and "--hash-admin-token" in process.stdout.decode()
