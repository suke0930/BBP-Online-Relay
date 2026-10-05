import base64
import http.client
import json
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

TOKEN = bytes(range(16))


def _register_body(client, nonce, mode=0, namespace=0):
    return struct.pack("<16s16sQBBHI", client, nonce, 0x00040000000A0B00,
                       mode, 0, namespace, 0)

def _heartbeat(scope=bytes(16), roster_version=0):
    return struct.pack("<16sII", scope, roster_version, 0)

def _room_create(epoch, room, marker=0, wlan_comm_id=0x00002810):
    network = bytearray(0x108)
    network[:6] = bytes.fromhex("021122334455")
    network[6] = 11
    network[8] = 1
    network[0x0C:0x10] = bytes.fromhex("001f3215")
    network[0x10:0x14] = wlan_comm_id.to_bytes(4, "big")
    network[0x1C] = 1
    network[0x1D] = 4
    network[0x40] = marker
    node = bytearray(0x28)
    node[0x20:0x22] = b"\x01\0"
    return struct.pack("<Q16s", epoch, room) + network + node

def _join(epoch, room, membership, marker=0):
    node = bytearray(0x28)
    node[0] = marker
    return struct.pack("<Q16s16s", epoch, room, membership) + node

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

def test_online_admission_and_namespace_validation():
    relay = relay_core.Relay()
    ep = ("192.0.2.1", 4000)
    body = _register_body(b"C" * 16, b"N" * 16)
    for bad_token in (bytes(16), b"wrong".ljust(16, b"!")):
        assert relay.handle(1, 0, bad_token, body, ep, 0) == []
    assert not relay.pending
    for mode, namespace in ((0, 0), (0, 4), (1, 1), (1, 9999)):
        request = _register_body(b"C" * 16, b"N" * 16, mode, namespace)
        reply = relay.handle(1, 0, b"BBP_PROXY_ACCESS", request, ep, 0)
        assert reply[0].packet_type == 2
        assert reply[0].token not in (bytes(16), b"BBP_PROXY_ACCESS")
    for mode, namespace in ((0, 5), (1, 0), (1, 10000), (2, 1)):
        request = _register_body(b"C" * 16, b"N" * 16, mode, namespace)
        reply = relay.handle(1, 0, b"BBP_PROXY_ACCESS", request, ep, 0)
        assert reply[0].token == b"BBP_PROXY_ACCESS"
        assert reply[0].body == struct.pack("<IB3x16s", 9, 1, b"N" * 16)
    for offset in (41, 44):
        invalid = bytearray(body)
        invalid[offset] = 1
        assert relay.handle(1, 0, b"BBP_PROXY_ACCESS", bytes(invalid), ep, 0) == []

def test_private_pin_attempts_are_limited_per_source_without_blocking_retries():
    relay = relay_core.Relay()
    source = "192.0.2.1"

    for pin in range(1, 21):
        identity = pin.to_bytes(16, "little")
        reply = relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                             _register_body(identity, identity, 1, pin),
                             (source, 4000 + pin), 0.0)
        assert reply[0].packet_type == v3.PKT_REGISTER_ACK

    pending_before = len(relay.pending)
    budget_before = relay.preauth_bytes
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        _register_body(b"X" * 16, b"Y" * 16, 1, 21),
                        (source, 5000), 1.0) == []
    assert len(relay.pending) == pending_before
    assert relay.preauth_bytes == budget_before
    assert relay.pin_rate_limited == 1

    retry = relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                         _register_body(b"R" * 16, b"N" * 16, 1, 1),
                         (source, 5001), 1.0)
    assert retry[0].packet_type == v3.PKT_REGISTER_ACK
    assert relay.pin_rate_limited == 1

def test_private_pin_attempt_window_scope_and_validation_boundaries():
    relay = relay_core.Relay()
    source = "192.0.2.1"
    for pin in range(1, 21):
        identity = pin.to_bytes(16, "little")
        assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                            _register_body(identity, identity, 1, pin),
                            (source, 4000 + pin), 0.0)

    request = _register_body(b"X" * 16, b"Y" * 16, 1, 21)
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        request, (source, 5000), 59.999) == []
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        request, ("198.51.100.1", 5000), 59.999)
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        request, (source, 5000), 60.0)

    public = relay_core.Relay()
    assert public.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                         _register_body(b"P" * 16, b"Q" * 16),
                         (source, 6000), 0.0)
    assert public.pin_attempts == {}
    invalid = _register_body(b"I" * 16, b"J" * 16, 1, 0)
    assert public.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                         invalid, (source, 6001), 0.0)
    assert public.pin_attempts == {}

    ban = admin.normalize_ban({
        "kind": "client_id", "value": str(uuid.UUID(bytes=b"X" * 16)),
        "reason": "abuse",
    })
    banned = relay_core.Relay(bans=[ban])
    assert banned.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                         request, (source, 6002), 0.0) == []
    assert banned.pin_attempts == {} and banned.pin_rate_limited == 0

def test_private_pin_source_table_evicts_least_recent_source_at_256():
    relay = relay_core.Relay()
    for value in range(256):
        assert relay._private_pin_admitted(f"10.0.0.{value}", 1, float(value))
    assert relay._private_pin_admitted("10.0.0.0", 1, 256.0)
    assert relay._private_pin_admitted("10.0.1.0", 1, 257.0)

    assert len(relay.pin_attempts) == 256
    assert "10.0.0.0" in relay.pin_attempts
    assert "10.0.0.1" not in relay.pin_attempts

def test_online_probe_status_and_shared_reply_budget():
    relay = relay_core.Relay(preauth_rate=40, preauth_burst=96)
    ep = ("192.0.2.1", 4000)
    marker, nonce = b"BBP_PROXY_ACCESS", b"12345678"
    probe = relay.handle(0x11, 0, marker, nonce, ep, 0)
    assert probe[0].packet_type == 0x12 and probe[0].body == nonce
    assert len(v3.pack_reply(probe[0], 1)[0]) == 40
    status = relay.handle(0x13, 0, marker, nonce + bytes(12), ep, 0)
    assert status[0].body == nonce + bytes(12)
    assert len(v3.pack_reply(status[0], 1)[0]) == 52
    assert not relay.clients and not relay.pending and not relay.rooms
    assert relay.handle(1, 0, marker, _register_body(b"C"*16, b"N"*16), ep, 0) == []
    assert not relay.pending
    assert relay.handle(0x11, 0, marker, nonce, ep, 1)
    for kind, body in ((0x11, bytes(8)), (0x11, nonce + b"x"),
                       (0x13, nonce + bytes(11) + b"x")):
        assert relay.handle(kind, 0, marker, body, ep, 10) == []

def test_online_preauth_environment_and_error_share_budget():
    assert server_module.preauth_settings({}) == dict(preauth_rate=1024, preauth_burst=4096)
    for name in ("BBP_RELAY_PREAUTH_RATE_BPS", "BBP_RELAY_PREAUTH_BURST_BYTES"):
        for value in ("", "0", "-1", "1.5", " 100", "１２３"):
            try:
                server_module.preauth_settings({name: value})
            except ValueError:
                pass
            else:
                raise AssertionError((name, value))
    relay = relay_core.Relay(**server_module.preauth_settings({"BBP_RELAY_PREAUTH_RATE_BPS": "56",
                                         "BBP_RELAY_PREAUTH_BURST_BYTES": "56"}))
    ep = ("192.0.2.1", 4000)
    bad = _register_body(b"C" * 16, b"N" * 16, mode=2)
    assert relay.handle(1, 0, v3.ADMISSION_MARKER, bad, ep, 0)[0].packet_type == v3.PKT_ERROR
    assert relay.handle(0x11, 0, v3.ADMISSION_MARKER, b"12345678", ep, 0) == []
    assert relay.handle(0x11, 0, v3.ADMISSION_MARKER, b"12345678", ep, 1)

def test_online_namespace_filters_list_advert_join_and_status():
    relay = relay_core.Relay()
    eps = [("192.0.2.%d" % i, 4000) for i in range(1, 5)]
    tokens = [_start_client(v3, relay, eps[i], i * 2 + 1, mode, ns)
              for i, (mode, ns) in enumerate(((0, 4), (0, 4), (0, 0), (1, 1234)))]
    room = b"R"*16
    replies = relay.handle(4, 0, tokens[0], _room_create(1, room), eps[0], 1)
    lists = {r.token: r.body[8] for r in replies if r.packet_type == 6}
    assert lists == {tokens[1]: 1, tokens[2]: 0, tokens[3]: 0}
    payload = b"advert"
    body = v3.UDS_DATA.pack(room, 1, 0xffff, 1, 0, len(payload),
                            v3.fnv1a32(payload), 1) + payload
    adverts = relay.handle(10, 2, tokens[0], body, eps[0], 2)
    assert [r.token for r in adverts] == [tokens[1]]
    denied = relay.handle(8, 0, tokens[2], _join(1, room, b"M"*16), eps[2], 2)
    assert struct.unpack_from("<I", denied[0].body)[0] == 4
    relay.handle(8, 0, tokens[1], _join(1, room, b"J"*16), eps[1], 2)
    reply = relay.handle(0x13, 0, b"BBP_PROXY_ACCESS", b"12345678"+bytes(12), eps[3], 3)
    assert reply[0].body[8:] == struct.pack("<HH5B3x", 4, 0, 0, 0, 0, 0, 1)
    # No sweep required to exclude expired registrations from public stats.
    reply = relay.handle(0x13, 0, b"BBP_PROXY_ACCESS", b"12345678"+bytes(12), eps[3], 22)
    assert reply[0].body[8:] == bytes(12)
    relay.clients[tokens[0]]["last_seen"] = 22
    relay.rooms[room]["max_nodes"] = 2
    reply = relay.handle(0x13, 0, b"BBP_PROXY_ACCESS", b"12345678"+bytes(12), eps[3], 22)
    assert reply[0].body[8:] == struct.pack("<HH5B3x", 1, 0, 0, 0, 0, 0, 1)

def test_cross_namespace_join_rejection_keeps_existing_active_roles():
    tokens = iter((b"A" * 16, b"G" * 16, b"B" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_a_ep, guest_ep, host_b_ep = (("192.0.2.1", 4000),
                                      ("192.0.2.2", 4000),
                                      ("192.0.2.3", 4000))
    host_a = _start_client(v3, relay, host_a_ep, 1, 0, 0)
    guest = _start_client(v3, relay, guest_ep, 3, 0, 0)
    host_b = _start_client(v3, relay, host_b_ep, 5, 0, 1)
    room_a, room_b, membership = b"R" * 16, b"S" * 16, b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host_a,
                 _room_create(1, room_a), host_a_ep, 1.0)
    relay.handle(v3.PKT_ROOM_CREATE, 0, host_b,
                 _room_create(1, room_b), host_b_ep, 1.1)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room_a, membership), guest_ep, 1.2)

    host_membership = b"H" * 16
    denied_host = relay.handle(v3.PKT_JOIN, 0, host_a,
                               _join(2, room_b, host_membership), host_a_ep, 1.3)
    host_error = next(reply for reply in denied_host if reply.packet_type == v3.PKT_ERROR)
    assert struct.unpack_from("<I", host_error.body)[0] == v3.ERR_ROOM_NOT_FOUND
    assert host_error.body[8:] == host_membership
    assert relay.clients[host_a]["role"] == "host"
    assert relay.clients[host_a]["scope"] == room_a
    assert guest in relay.rooms[room_a]["members"]

    guest_membership = b"N" * 16
    denied = relay.handle(v3.PKT_JOIN, 0, guest,
                          _join(2, room_b, guest_membership), guest_ep, 1.4)

    error = next(reply for reply in denied if reply.packet_type == v3.PKT_ERROR)
    assert struct.unpack_from("<I", error.body)[0] == v3.ERR_ROOM_NOT_FOUND
    assert error.body[8:] == guest_membership
    assert relay.clients[guest]["role"] == "guest"
    assert relay.clients[guest]["scope"] == membership
    assert guest in relay.rooms[room_a]["members"]

def test_online_capacity_at_confirmation_and_namespace_room_limit():
    relay = relay_core.Relay()
    for i in range(63):
        _start_client(v3, relay, ("192.0.2.1", 4000+i), i*2+1)
    tokens = []
    for i in (200, 201):
        ep = ("192.0.2.1", 4000+i)
        tokens.append(relay.handle(1, 0, b"BBP_PROXY_ACCESS",
            _register_body(bytes([i])*16, b"N"*16), ep, 1)[0].token)
    for i, token in zip((200, 201), tokens):
        relay.handle(3, 0, token, _heartbeat(), ("192.0.2.1", 4000+i), 1)
    assert len(relay.clients) == 64 and not relay.pending
    assert tokens[1] not in relay.clients
    relay = relay_core.Relay()
    for ch in range(5):
        for slot in range(5):
            value = ch*5 + slot + 1
            ep = ("192.0.2.1", 4000+value)
            token = _start_client(v3, relay, ep, value*2, namespace=ch)
            reply = relay.handle(4, 0, token, _room_create(1, bytes([value])*16), ep, 1)
            own = next(r for r in reply if r.token == token)
            assert own.packet_type == (5 if slot < 4 else 13)
    assert len(relay.rooms) == 20

def test_online_unregister_pending_host_and_repeated_old_token():
    relay = relay_core.Relay()
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R"*16
    relay.handle(4, 0, host, _room_create(1, room), host_ep, 1)
    relay.handle(8, 0, guest, _join(1, room, b"M"*16), guest_ep, 1)
    assert relay.handle(0x15, 0, host, b"", guest_ep, 2) == []
    replies = relay.handle(0x15, 0, host, b"", host_ep, 2)
    assert host not in relay.clients and not relay.rooms
    assert any(r.packet_type == 12 and r.token == guest for r in replies)
    assert all(r.token != host for r in replies)
    pending = relay.handle(1, 0, b"BBP_PROXY_ACCESS",
        _register_body(b"C"*16, b"N"*16), host_ep, 3)[0].token
    assert relay.handle(0x15, 0, pending, b"", host_ep, 3) == []
    assert not relay.pending and not relay.pending_by_token
    fresh = _start_client(v3, relay, host_ep, 1)
    assert relay.handle(0x15, 0, host, b"", host_ep, 4) == []
    assert fresh in relay.clients

def test_room_create_rejects_nonsemantic_descriptor_without_creating_room():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    valid = _room_create(1, b"R" * 16)
    for offset, value in ((0, 1), (6, 0), (8, 0), (0x0D, 0), (0x1C, 0)):
        invalid = bytearray(valid)
        invalid[0x18 + offset] = value
        assert relay.handle(v3.PKT_ROOM_CREATE, 0, token, bytes(invalid),
                            endpoint, 1.0) == []
    assert relay.rooms == {}

def test_registration_is_pending_until_token_heartbeat_and_retry_is_idempotent():
    tokens = iter((b"A" * 16, b"B" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    endpoint = ("192.0.2.1", 4000)
    body = _register_body(b"C" * 16, b"N" * 16)

    first = relay.handle(v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS", body, endpoint, 0.0)
    second = relay.handle(v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS", body, endpoint, 0.1)
    assert first == second
    assert first[0].packet_type == v3.PKT_REGISTER_ACK
    assert not relay.clients

    relay.handle(v3.PKT_HEARTBEAT, 0, first[0].token, _heartbeat(), endpoint, 0.2)
    assert first[0].token in relay.clients

def test_registration_capacity_returns_marker_token_server_full():
    tokens = iter(value.to_bytes(16, "little") for value in range(1, 70))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    for value in range(64):
        endpoint = ("192.0.2.%d" % (value + 1), 4000)
        client = (value + 1).to_bytes(16, "little")
        nonce = (value + 101).to_bytes(16, "little")
        assert relay.handle(v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS",
                            _register_body(client, nonce), endpoint, 0.0)
    rejected = relay.handle(v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS",
                            _register_body(b"Z" * 16, b"N" * 16),
                            ("198.51.100.1", 4000), 0.1)
    assert rejected[0].packet_type == v3.PKT_ERROR
    assert rejected[0].token == b"BBP_PROXY_ACCESS"
    assert struct.unpack_from("<I", rejected[0].body)[0] == v3.ERR_SERVER_FULL
    assert rejected[0].body[8:] == b"N" * 16

def test_confirmed_capacity_still_allows_same_client_replacement():
    tokens = iter(value.to_bytes(16, "little") for value in range(1, 70))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    first_token = None
    for value in range(64):
        token = _start_client(v3, relay,
                              ("192.0.2.%d" % (value + 1), 4000),
                              value * 2 + 1)
        if first_token is None:
            first_token = token

    replacement_ep = ("198.51.100.1", 5000)
    replacement = relay.handle(
        v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS",
        _register_body(bytes([1]) * 16, b"N" * 16), replacement_ep, 1.0)
    assert replacement[0].packet_type == v3.PKT_REGISTER_ACK
    new_token = replacement[0].token
    relay.handle(v3.PKT_HEARTBEAT, 0, new_token, _heartbeat(),
                 replacement_ep, 1.1)
    assert first_token not in relay.clients
    assert relay.clients[new_token]["endpoint"] == replacement_ep

def test_unknown_token_has_no_reply_or_state():
    relay = relay_core.Relay()
    endpoint = ("192.0.2.1", 4000)
    token = b"U" * 16

    for scope in (bytes(16), b"S" * 16):
        reply = relay.handle(v3.PKT_HEARTBEAT, 0, token,
                             _heartbeat(scope), endpoint, 1.0)
        assert reply == []
        assert not relay.clients and not relay.pending

    valid_unknown_requests = (
        (v3.PKT_ROOM_CREATE, 0, _room_create(1, b"R" * 16)),
        (v3.PKT_JOIN, 0, _join(1, b"R" * 16, b"M" * 16)),
        (v3.PKT_ROOM_CLOSE, 0,
         struct.pack("<Q16sB7s", 1, b"R" * 16, 0, bytes(7))),
        (v3.PKT_LEAVE, 0,
         struct.pack("<Q16sB7s", 1, b"M" * 16, 0, bytes(7))),
        (v3.PKT_PATH_RESPONSE, 0, b"P" * 16),
    )
    for packet_type, flags, body in valid_unknown_requests:
        reply = relay.handle(packet_type, flags, token, body, endpoint, 2.0)
        assert reply == []
        assert not relay.clients and not relay.pending

def test_rebind_requires_challenge_from_exact_new_endpoint():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16,
                     challenge_factory=lambda: b"P" * 16)
    old = ("192.0.2.1", 4000)
    new = ("192.0.2.1", 5000)
    token = _start_client(v3, relay, old, 1)

    challenge = relay.handle(v3.PKT_HEARTBEAT, 0, token, _heartbeat(), new, 1.0)
    assert challenge[0].packet_type == v3.PKT_PATH_CHALLENGE
    assert relay.clients[token]["endpoint"] == old
    relay.handle(v3.PKT_PATH_RESPONSE, 0, token, b"P" * 16, new, 1.1)
    assert relay.clients[token]["endpoint"] == new

def test_rtt_probe_accepts_only_matching_current_endpoint_response():
    challenges = iter((b"P" * 16, b"Q" * 16))
    relay = relay_core.Relay(challenge_factory=lambda: next(challenges))
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)

    assert relay.sweep(5.09) == []
    probe = relay.sweep(5.1)
    assert [(reply.packet_type, reply.token, reply.body) for reply in probe] == [
        (v3.PKT_PATH_CHALLENGE, token, b"P" * 16)]
    assert relay.admin_status(5.1)["clients"][0]["rtt_ms"] is None
    relay.handle(v3.PKT_PATH_RESPONSE, 0, token, b"Q" * 16, endpoint, 5.11)
    relay.handle(v3.PKT_PATH_RESPONSE, 0, token, b"P" * 16,
                 ("192.0.2.2", 4000), 5.12)
    assert relay.admin_status(5.12)["clients"][0]["rtt_ms"] is None

    relay.handle(v3.PKT_PATH_RESPONSE, 0, token, b"P" * 16, endpoint, 5.123)
    assert relay.admin_status(5.123)["clients"][0]["rtt_ms"] == 23
    assert relay.clients[token]["last_seen"] == 0.1
    assert relay.admin_status(20.124)["clients"][0]["rtt_ms"] is None

def test_rtt_probe_timeout_does_not_change_client_or_room_state():
    relay = relay_core.Relay(challenge_factory=lambda: b"P" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token,
                 _room_create(1, room), endpoint, 1.0)

    assert any(reply.packet_type == v3.PKT_PATH_CHALLENGE
               for reply in relay.sweep(5.1))
    assert not [reply for reply in relay.sweep(8.101)
                if reply.packet_type == v3.PKT_PATH_CHALLENGE]
    assert token in relay.clients and room in relay.rooms
    assert relay.clients[token]["last_seen"] == 1.0

def test_country_lookup_is_cached_and_refreshes_only_after_verified_ip_change():
    calls = []

    def lookup(address):
        calls.append(address)
        return {"8.8.8.8": "US", "1.1.1.1": "AU"}[address]

    challenges = iter((b"P" * 16, b"Q" * 16))
    relay = relay_core.Relay(country_lookup=lookup,
                     challenge_factory=lambda: next(challenges))
    first = _start_client(v3, relay, ("8.8.8.8", 4000), 1)
    _start_client(v3, relay, ("8.8.8.8", 4001), 3)
    _start_client(v3, relay, ("192.0.2.1", 4002), 5)
    assert calls == ["8.8.8.8"]
    countries = {client["endpoint"]["port"]: client["country"]
                 for client in relay.admin_status(1.0)["clients"]}
    assert countries == {4000: "US", 4001: "US", 4002: None}

    new_endpoint = ("1.1.1.1", 5000)
    challenge = relay.handle(v3.PKT_HEARTBEAT, 0, first,
                             _heartbeat(), new_endpoint, 2.0)
    assert calls == ["8.8.8.8"]
    relay.handle(v3.PKT_PATH_RESPONSE, 0, first,
                 challenge[0].body, new_endpoint, 2.1)
    assert calls == ["8.8.8.8", "1.1.1.1"]
    first_status = next(client for client in relay.admin_status(2.1)["clients"]
                        if client["endpoint"]["port"] == 5000)
    assert first_status["country"] == "AU"

def test_country_lookup_failure_is_display_only():

    def broken(_address):
        raise ValueError("broken database")

    relay = relay_core.Relay(country_lookup=broken)
    endpoint = ("8.8.8.8", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    assert relay.admin_status(1.0)["clients"][0]["country"] is None
    assert relay.handle(v3.PKT_HEARTBEAT, 0, token,
                        _heartbeat(), endpoint, 1.1)

def test_rebind_challenge_does_not_require_new_endpoint_to_know_role_scope():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16,
                     challenge_factory=lambda: b"P" * 16)
    old = ("192.0.2.1", 4000)
    new = ("192.0.2.1", 5000)
    token = _start_client(v3, relay, old, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token, _room_create(1, room), old, 1.0)

    challenge = relay.handle(v3.PKT_HEARTBEAT, 0, token, _heartbeat(), new, 2.0)

    assert challenge[0].packet_type == v3.PKT_PATH_CHALLENGE
    assert relay.clients[token]["endpoint"] == old
    assert relay.clients[token]["last_seen"] == 1.0
    relay.handle(v3.PKT_PATH_RESPONSE, 0, token, b"P" * 16, new, 2.1)
    assert relay.clients[token]["endpoint"] == new

def test_client_replacement_clears_old_token_challenge():
    tokens = iter((b"A" * 16, b"B" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens),
                     challenge_factory=lambda: b"P" * 16)
    old_ep = ("192.0.2.1", 4000)
    new_ep = ("192.0.2.1", 5000)
    old_token = _start_client(v3, relay, old_ep, 1)
    relay.handle(v3.PKT_HEARTBEAT, 0, old_token, _heartbeat(), new_ep, 1.0)
    assert old_token in relay.challenges

    registered = relay.handle(
        v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS",
        _register_body(bytes([1]) * 16, b"N" * 16), new_ep, 1.1)
    relay.handle(v3.PKT_HEARTBEAT, 0, registered[0].token,
                 _heartbeat(), new_ep, 1.2)
    assert old_token not in relay.challenges

def test_terminal_rejection_does_not_turn_into_success_on_retry():
    relay = relay_core.Relay(token_factory=lambda: bytes([len(relay.pending) + len(relay.clients) + 1]) * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    missing = b"R" * 16
    membership = b"M" * 16
    request = _join(1, missing, membership)

    first = relay.handle(v3.PKT_JOIN, 0, token, request, endpoint, 1.0)
    assert first[0].packet_type == v3.PKT_ERROR
    assert first[0].body[8:] == membership

    host_endpoint = ("192.0.2.2", 4000)
    host_token = _start_client(v3, relay, host_endpoint, 3)
    relay.handle(v3.PKT_ROOM_CREATE, 0, host_token,
                 _room_create(1, missing), host_endpoint, 1.1)
    retry = relay.handle(v3.PKT_JOIN, 0, token, request, endpoint, 1.2)
    assert retry[0].packet_type == v3.PKT_ERROR
    assert retry[0].body == first[0].body

def test_retire_arriving_before_acquire_tombstones_epoch():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    close = struct.pack("<Q16sB7s", 5, room, 0, bytes(7))

    ack = relay.handle(v3.PKT_ROOM_CLOSE, 0, token, close, endpoint, 1.0)
    assert ack[0].packet_type == v3.PKT_RETIRE_ACK
    late = relay.handle(v3.PKT_ROOM_CREATE, 0, token,
                        _room_create(5, room), endpoint, 1.1)
    assert late[0].packet_type == v3.PKT_ERROR
    assert room not in relay.rooms

def test_same_epoch_with_different_descriptor_is_invalid_state():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token,
                 _room_create(1, room, 1), endpoint, 1.0)

    reply = relay.handle(v3.PKT_ROOM_CREATE, 0, token,
                         _room_create(1, room, 2), endpoint, 1.1)
    assert reply[0].packet_type == v3.PKT_ERROR
    assert relay.rooms[room]["network"][0x40] == 1

def test_room_and_membership_scope_ids_cannot_alias():
    tokens = iter((b"H" * 16, b"G" * 16, b"N" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep = ("192.0.2.1", 4000)
    guest_ep = ("192.0.2.2", 4000)
    next_ep = ("192.0.2.3", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    next_host = _start_client(v3, relay, next_ep, 5)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    rejected_join = relay.handle(v3.PKT_JOIN, 0, guest,
                                 _join(1, room, room), guest_ep, 1.1)
    assert struct.unpack_from("<I", rejected_join[0].body)[0] == v3.ERR_ID_CONFLICT

    membership = b"M" * 16
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(2, room, membership), guest_ep, 1.2)
    rejected_room = relay.handle(v3.PKT_ROOM_CREATE, 0, next_host,
                                 _room_create(1, membership), next_ep, 1.3)
    assert struct.unpack_from("<I", rejected_room[0].body)[0] == v3.ERR_ID_CONFLICT

def test_node_reuse_changes_source_generation_and_old_data_is_dropped():
    counter = iter(bytes([value]) * 16 for value in range(1, 10))
    relay = relay_core.Relay(token_factory=lambda: next(counter))
    host_ep, a_ep, b_ep = (("192.0.2.1", 4000), ("192.0.2.2", 4000),
                            ("192.0.2.3", 4000))
    host = _start_client(v3, relay, host_ep, 1)
    a = _start_client(v3, relay, a_ep, 3)
    b = _start_client(v3, relay, b_ep, 5)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host, _room_create(1, room), host_ep, 1.0)
    member_a = b"A" * 16
    map_a = relay.handle(v3.PKT_JOIN, 0, a, _join(1, room, member_a), a_ep, 1.1)
    generation_a = relay.rooms[room]["members"][a]["generation"]
    relay.handle(v3.PKT_LEAVE, 0, a,
                 struct.pack("<Q16sB7s", 1, member_a, 0, bytes(7)), a_ep, 1.2)
    member_b = b"B" * 16
    relay.handle(v3.PKT_JOIN, 0, b, _join(1, room, member_b), b_ep, 1.3)
    generation_b = relay.rooms[room]["members"][b]["generation"]
    assert generation_b != generation_a

    payload = b"old"
    stale = struct.pack("<16sHHBBHII", member_a, 2, 1, 0xF3, 0,
                        len(payload), v3.fnv1a32(payload), generation_a) + payload
    assert relay.handle(v3.PKT_UDS_DATA, v3.FLAG_UNICAST, a, stale, a_ep, 1.4) == []
    assert relay.clients[a]["last_seen"] == 1.2
    assert relay.rooms[room]["members"][b]["node_info"][0x20:0x22] == b"\x02\x00"
    current = struct.pack("<16sHHBBHII", member_b, 2, 16, 0xF3, 0,
                          len(payload), v3.fnv1a32(payload), generation_b) + payload
    assert relay.handle(v3.PKT_UDS_DATA, v3.FLAG_UNICAST, b, current, b_ep, 1.5) == []
    assert relay.clients[b]["last_seen"] == 1.3
    assert map_a

def test_host_channel1_broadcast_reaches_joined_guest_and_confirmed_idle_client():
    tokens = iter(bytes([value]) * 16 for value in range(1, 8))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep = ("192.0.2.1", 4000)
    guest_ep = ("192.0.2.2", 4000)
    idle_ep = ("192.0.2.3", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    idle = _start_client(v3, relay, idle_ep, 5)
    room = b"R" * 16
    membership = b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, membership), guest_ep, 1.1)

    payload = b"\x01advert"
    body = struct.pack("<16sHHBBHII", room, 1, 0xFFFF, 1, 0,
                       len(payload), v3.fnv1a32(payload), 1) + payload
    replies = relay.handle(v3.PKT_UDS_DATA, v3.FLAG_BROADCAST,
                           host, body, host_ep, 1.2)
    assert {reply.endpoint for reply in replies} == {guest_ep, idle_ep}
    routed = {reply.endpoint: v3.decode_body(reply.packet_type, reply.flags,
                                              reply.body)
              for reply in replies}
    assert routed[guest_ep]["scope"] == membership
    assert routed[idle_ep]["scope"] == room
    assert routed[idle_ep]["payload"] == payload
    assert relay.clients[idle]["state"] == "idle"

    channel2 = bytearray(body)
    channel2[20] = 2
    replies = relay.handle(v3.PKT_UDS_DATA, v3.FLAG_BROADCAST,
                           host, bytes(channel2), host_ep, 1.3)
    assert {reply.endpoint for reply in replies} == {guest_ep}

def test_host_close_disconnects_guest_and_replays_notice_on_heartbeat():
    tokens = iter(bytes([value]) * 16 for value in range(1, 5))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    membership = b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host, _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest, _join(1, room, membership), guest_ep, 1.1)

    closed = relay.handle(v3.PKT_ROOM_CLOSE, 0, host,
                          struct.pack("<Q16sB7s", 1, room, 2, bytes(7)), host_ep, 1.2)
    assert closed[0].packet_type == v3.PKT_RETIRE_ACK
    notice = relay.handle(v3.PKT_HEARTBEAT, 0, guest,
                          _heartbeat(membership), guest_ep, 1.3)
    assert notice[0].packet_type == v3.PKT_DISCONNECT
    assert notice[0].body == struct.pack("<16sI4s", membership, 2, bytes(4))

    next_host_ep = ("192.0.2.3", 4000)
    next_host = _start_client(v3, relay, next_host_ep, 5)
    next_room = b"S" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, next_host,
                 _room_create(1, next_room), next_host_ep, 1.4)
    joined = relay.handle(v3.PKT_JOIN, 0, guest,
                          _join(2, next_room, b"N" * 16), guest_ep, 1.5)
    assert any(reply.packet_type == v3.PKT_PEER_MAP and reply.token == guest
               for reply in joined)
    current = relay.handle(v3.PKT_HEARTBEAT, 0, guest,
                           _heartbeat(b"N" * 16), guest_ep, 1.6)
    assert current[0].packet_type == v3.PKT_HEARTBEAT

def test_new_epoch_does_not_inherit_previous_room_roster_ack():
    tokens = iter((b"H" * 16, b"G" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    first_room, first_membership = b"R" * 16, b"M" * 16

    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, first_room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, first_room, first_membership), guest_ep, 1.1)
    relay.handle(v3.PKT_HEARTBEAT, 0, host,
                 _heartbeat(first_room, 2), host_ep, 1.2)
    relay.handle(v3.PKT_HEARTBEAT, 0, guest,
                 _heartbeat(first_membership, 2), guest_ep, 1.3)
    relay.handle(v3.PKT_LEAVE, 0, guest,
                 struct.pack("<Q16sB7s", 1, first_membership, 0, bytes(7)),
                 guest_ep, 1.4)
    relay.handle(v3.PKT_ROOM_CLOSE, 0, host,
                 struct.pack("<Q16sB7s", 1, first_room, 0, bytes(7)),
                 host_ep, 1.5)

    next_room, next_membership = b"S" * 16, b"N" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(2, next_room), host_ep, 1.6)
    joined = relay.handle(v3.PKT_JOIN, 0, guest,
                          _join(2, next_room, next_membership), guest_ep, 1.7)

    assert {reply.token for reply in joined
            if reply.packet_type == v3.PKT_PEER_MAP} == {host, guest}

def test_retire_ack_allows_zero_scope_idle_heartbeat_on_same_token():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token,
                 _room_create(1, room), endpoint, 1.0)
    relay.handle(v3.PKT_ROOM_CLOSE, 0, token,
                 struct.pack("<Q16sB7s", 1, room, 0, bytes(7)), endpoint, 1.1)

    reply = relay.handle(v3.PKT_HEARTBEAT, 0, token, _heartbeat(),
                         endpoint, 1.2)

    assert reply[0].packet_type == v3.PKT_ROOM_LIST
    assert relay.clients[token]["state"] == "retired"
    assert relay.clients[token]["last_seen"] == 1.2

    next_ep = ("192.0.2.2", 4000)
    relay.token_factory = lambda: b"N" * 16
    next_host = _start_client(v3, relay, next_ep, 3)
    created = relay.handle(v3.PKT_ROOM_CREATE, 0, next_host,
                           _room_create(1, b"S" * 16), next_ep, 1.3)
    assert any(item.packet_type == v3.PKT_ROOM_LIST and item.token == token
               for item in created)
    payload = b"\x01advert"
    data = struct.pack("<16sHHBBHII", b"S" * 16, 1, 0xFFFF, 1, 0,
                       len(payload), v3.fnv1a32(payload), 1) + payload
    routed = relay.handle(v3.PKT_UDS_DATA, v3.FLAG_BROADCAST,
                          next_host, data, next_ep, 1.4)
    assert any(item.packet_type == v3.PKT_UDS_DATA and item.token == token
               for item in routed)

def test_peer_map_retries_only_until_recipient_acks_current_roster():
    tokens = iter((b"H" * 16, b"G" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    membership = b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    joined = relay.handle(v3.PKT_JOIN, 0, guest,
                          _join(1, room, membership), guest_ep, 1.1)
    assert {reply.token for reply in joined if reply.packet_type == v3.PKT_PEER_MAP} == {
        host, guest}

    assert relay.sweep(1.34) == []
    retry = relay.sweep(1.35)
    assert {reply.token for reply in retry if reply.packet_type == v3.PKT_PEER_MAP} == {
        host, guest}

    relay.handle(v3.PKT_HEARTBEAT, 0, guest,
                 _heartbeat(membership, 2), guest_ep, 1.4)
    retry = relay.sweep(1.85)
    assert [reply.token for reply in retry
            if reply.packet_type == v3.PKT_PEER_MAP] == [host]

def test_roster_ack_cannot_advance_past_or_regress_below_current_version():
    tokens = iter((b"H" * 16, b"G" * 16, b"N" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep, next_ep = (("192.0.2.1", 4000),
                                   ("192.0.2.2", 4000),
                                   ("192.0.2.3", 4000))
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, b"M" * 16), guest_ep, 1.1)
    relay.handle(v3.PKT_HEARTBEAT, 0, host,
                 _heartbeat(room, 2), host_ep, 1.2)
    relay.handle(v3.PKT_HEARTBEAT, 0, host,
                 _heartbeat(room, v3.MAX_U32), host_ep, 1.3)
    assert relay.clients[host]["roster_ack"] == 2
    relay.handle(v3.PKT_HEARTBEAT, 0, host,
                 _heartbeat(room, 1), host_ep, 1.4)
    assert relay.clients[host]["roster_ack"] == 2

    newcomer = _start_client(v3, relay, next_ep, 5)
    joined = relay.handle(v3.PKT_JOIN, 0, newcomer,
                          _join(1, room, b"N" * 16), next_ep, 1.5)
    assert any(reply.packet_type == v3.PKT_PEER_MAP and reply.token == host
               for reply in joined)

def test_timeout_sweep_returns_immediate_disconnect_to_joined_guest():
    tokens = iter((b"H" * 16, b"G" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    membership = b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, membership), guest_ep, 1.1)
    relay.handle(v3.PKT_HEARTBEAT, 0, guest,
                 _heartbeat(membership, 2), guest_ep, 19.0)

    replies = relay.sweep(21.1)

    disconnects = [reply for reply in replies
                   if reply.packet_type == v3.PKT_DISCONNECT]
    assert len(disconnects) == 1
    assert disconnects[0].token == guest
    assert disconnects[0].body[16] == 1

def test_connection_expires_at_exact_20_second_boundary():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    relay.clients[token]["last_seen"] = 1.0

    relay.sweep(21.0)

    assert token not in relay.clients

def test_acked_active_heartbeat_is_echoed_for_client_liveness():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token,
                 _room_create(1, room), endpoint, 1.0)
    body = _heartbeat(room, 1)

    replies = relay.handle(v3.PKT_HEARTBEAT, 0, token, body, endpoint, 2.0)

    assert len(replies) == 1
    assert replies[0].packet_type == v3.PKT_HEARTBEAT
    assert replies[0].body == body

def test_version_limits_fail_closed_without_counter_wrap():
    tokens = iter((b"H" * 16, b"G" * 16, b"N" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep, next_ep = (("192.0.2.1", 4000),
                                  ("192.0.2.2", 4000),
                                  ("192.0.2.3", 4000))
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    next_host = _start_client(v3, relay, next_ep, 5)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)

    relay.rooms[room]["roster"] = v3.MAX_U32
    rejected = relay.handle(v3.PKT_JOIN, 0, guest,
                            _join(1, room, b"M" * 16), guest_ep, 1.1)
    assert room not in relay.rooms
    assert any(reply.packet_type == v3.PKT_ERROR for reply in rejected)

    relay.list_version = v3.MAX_U64
    rejected = relay.handle(v3.PKT_ROOM_CREATE, 0, next_host,
                            _room_create(1, b"S" * 16), next_ep, 1.2)
    assert relay.list_version == v3.MAX_U64
    assert b"S" * 16 not in relay.rooms
    assert any(reply.packet_type == v3.PKT_ERROR for reply in rejected)

def test_active_role_overflow_reset_does_not_continue_into_ghost_room():
    relay = relay_core.Relay(token_factory=lambda: b"H" * 16)
    endpoint = ("192.0.2.1", 4000)
    host = _start_client(v3, relay, endpoint, 1)
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, b"R" * 16), endpoint, 1.0)
    relay.list_version = v3.MAX_U64

    reply = relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                         _room_create(2, b"S" * 16), endpoint, 1.1)

    assert reply[0].packet_type == v3.PKT_ERROR
    assert struct.unpack_from("<I", reply[0].body)[0] == v3.ERR_INVALID_STATE
    assert relay.list_version == 1
    assert relay.clients == {} and relay.rooms == {}

def test_active_role_rejects_wrong_retire_type():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token, _room_create(1, room), endpoint, 1.0)
    wrong = relay.handle(v3.PKT_LEAVE, 0, token,
                         struct.pack("<Q16sB7s", 1, room, 0, bytes(7)), endpoint, 1.1)
    assert wrong[0].packet_type == v3.PKT_ERROR
    assert room in relay.rooms

def test_newer_epoch_retire_keeps_role_teardown_notices():
    tokens = iter((b"H" * 16, b"G" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, b"M" * 16), guest_ep, 1.1)

    replies = relay.handle(
        v3.PKT_ROOM_CLOSE, 0, host,
        struct.pack("<Q16sB7s", 2, room, 0, bytes(7)), host_ep, 1.2)
    assert any(reply.packet_type == v3.PKT_RETIRE_ACK and reply.token == host
               for reply in replies)
    assert any(reply.packet_type == v3.PKT_DISCONNECT and reply.token == guest
               for reply in replies)

def test_guest_leave_sends_one_immediate_peer_map_to_host():
    tokens = iter((b"H" * 16, b"G" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    membership = b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, membership), guest_ep, 1.1)

    replies = relay.handle(
        v3.PKT_LEAVE, 0, guest,
        struct.pack("<Q16sB7s", 1, membership, 0, bytes(7)), guest_ep, 1.2)
    maps = [reply for reply in replies
            if reply.packet_type == v3.PKT_PEER_MAP and reply.token == host]
    assert len(maps) == 1

def test_list_version_limit_rejects_close_and_leave_without_topology_change():
    tokens = iter((b"H" * 16, b"G" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep, guest_ep = ("192.0.2.1", 4000), ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    membership = b"M" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, membership), guest_ep, 1.1)
    relay.list_version = v3.MAX_U64

    leave = relay.handle(
        v3.PKT_LEAVE, 0, guest,
        struct.pack("<Q16sB7s", 1, membership, 0, bytes(7)), guest_ep, 1.2)
    close = relay.handle(
        v3.PKT_ROOM_CLOSE, 0, host,
        struct.pack("<Q16sB7s", 1, room, 0, bytes(7)), host_ep, 1.3)
    assert all(reply.packet_type == v3.PKT_ERROR for reply in leave + close)
    assert room in relay.rooms and guest in relay.rooms[room]["members"]

def test_list_version_limit_resets_all_connections_on_role_timeout():
    tokens = iter((b"H" * 16, b"I" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    host_ep = ("192.0.2.1", 4000)
    idle_ep = ("192.0.2.2", 4000)
    host = _start_client(v3, relay, host_ep, 1)
    _start_client(v3, relay, idle_ep, 3)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.clients[host]["last_seen"] = 1.0
    relay.list_version = v3.MAX_U64

    relay.sweep(21.0)

    assert relay.list_version == 1
    assert relay.clients == {} and relay.rooms == {}

def test_list_version_limit_restarts_topology_before_client_replacement():
    tokens = iter((b"A" * 16, b"B" * 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    old_ep = ("192.0.2.1", 4000)
    new_ep = ("192.0.2.1", 5000)
    old = _start_client(v3, relay, old_ep, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, old,
                 _room_create(1, room), old_ep, 1.0)
    relay.list_version = v3.MAX_U64
    registered = relay.handle(
        v3.PKT_REGISTER, 0, b"BBP_PROXY_ACCESS",
        _register_body(bytes([1]) * 16, b"N" * 16), new_ep, 1.1)
    replacement = registered[0].token

    replies = relay.handle(v3.PKT_HEARTBEAT, 0, replacement,
                           _heartbeat(), new_ep, 1.2)

    assert replies[0].packet_type == v3.PKT_ROOM_LIST
    assert relay.list_version == 1 and relay.rooms == {}
    assert set(relay.clients) == {replacement}

def test_malformed_heartbeat_does_not_extend_liveness_and_expiry_closes_room():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token, _room_create(1, room), endpoint, 1.0)

    invalid = struct.pack("<16sII", room, 0, 1)
    assert relay.handle(v3.PKT_HEARTBEAT, 0, token, invalid, endpoint, 19.0) == []
    relay.sweep(21.1)
    assert token not in relay.clients
    assert room not in relay.rooms

def test_stale_scope_heartbeat_does_not_extend_active_role_liveness():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token, _room_create(1, room), endpoint, 1.0)

    assert relay.handle(v3.PKT_HEARTBEAT, 0, token, _heartbeat(), endpoint, 19.1) == []
    relay.sweep(21.1)
    assert token not in relay.clients
    assert room not in relay.rooms

def test_wrong_scope_retire_does_not_extend_active_role_liveness():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    endpoint = ("192.0.2.1", 4000)
    token = _start_client(v3, relay, endpoint, 1)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, token, _room_create(1, room), endpoint, 1.0)

    wrong = struct.pack("<Q16sB7s", 1, b"W" * 16, 0, bytes(7))
    reply = relay.handle(v3.PKT_ROOM_CLOSE, 0, token, wrong, endpoint, 19.1)
    assert reply[0].packet_type == v3.PKT_ERROR
    relay.sweep(21.1)
    assert token not in relay.clients
    assert room not in relay.rooms

def test_admin_status_exposes_clients_and_rooms_without_wire_secrets():
    relay = relay_core.Relay()
    relay.started = 0.0
    host_ep = ("192.0.2.1", 4000)
    guest_ep = ("198.51.100.2", 5000)
    host = _start_client(v3, relay, host_ep, 1, 1, 42)
    guest = _start_client(v3, relay, guest_ep, 3, 1, 42)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, b"M" * 16), guest_ep, 1.1)
    relay.pin_rate_limited = 3

    status = relay.admin_status(2.0)

    host_status = next(client for client in status["clients"]
                       if client["client_id"] == str(uuid.UUID(bytes=b"\x01" * 16)))
    guest_status = next(client for client in status["clients"]
                        if client["client_id"] == str(uuid.UUID(bytes=b"\x03" * 16)))
    assert host_status["endpoint"] == {"ip": "192.0.2.1", "port": 4000}
    assert host_status["channel"] is None and host_status["pin"] == 42
    assert host_status["role"] == "host" and host_status["node"] == 1
    assert host_status["phase"] == "Phase A"
    assert guest_status["role"] == "guest" and guest_status["node"] == 2
    assert guest_status["phase"] == "Phase A"
    assert status["rooms"] == [{
        "room_id": room.hex(),
        "channel": None,
        "pin": 42,
        "host_client_id": str(uuid.UUID(bytes=b"\x01" * 16)),
        "member_client_ids": [str(uuid.UUID(bytes=b"\x03" * 16))],
        "players": 2,
        "max_nodes": 4,
        "joinable": True,
        "phase": "Phase A",
        "created_ago": 1.0,
    }]
    assert status["uptime"] == 2.0
    assert status["pin_rate_limited"] == 3
    encoded = json.dumps(status)
    assert all(secret not in encoded for secret in ("token", "nonce", "challenge"))
    assert "pin_attempts" not in encoded and "first_seen" not in encoded

def test_admin_status_maps_channel_and_pin_without_rooms():
    relay = relay_core.Relay()
    relay.started = 0.0
    _start_client(v3, relay, ("192.0.2.1", 4000), 1, 0, 4)
    _start_client(v3, relay, ("198.51.100.2", 5000), 3, 1, 9999)

    status = relay.admin_status(1.0)

    channel_client = next(client for client in status["clients"]
                          if client["channel"] is not None)
    pin_client = next(client for client in status["clients"]
                      if client["pin"] is not None)
    assert channel_client["channel"] == 5 and channel_client["pin"] is None
    assert pin_client["pin"] == 9999 and pin_client["channel"] is None
    assert channel_client["role"] is None and channel_client["node"] is None
    assert channel_client["phase"] == "Idle" and pin_client["phase"] == "Idle"

def test_room_phase_controls_public_status_without_hiding_gameplay_rooms():
    relay = relay_core.Relay()
    endpoints = [(f"192.0.2.{index}", 4000) for index in range(1, 7)]
    tokens = [_start_client(v3, relay, endpoint, index * 2 + 1, 0, 0)
              for index, endpoint in enumerate(endpoints)]
    phase_a, phase_b, unknown = b"A" * 16, b"B" * 16, b"U" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, tokens[0],
                 _room_create(1, phase_a), endpoints[0], 1.0)
    relay.handle(v3.PKT_ROOM_CREATE, 0, tokens[1],
                 _room_create(1, phase_b, wlan_comm_id=0x000A0B10), endpoints[1], 1.0)
    relay.handle(v3.PKT_ROOM_CREATE, 0, tokens[2],
                 _room_create(1, unknown, wlan_comm_id=0x12345678), endpoints[2], 1.0)

    listed = relay._room_list_body((0, 0))
    assert listed[8] == 3
    assert phase_a in listed and phase_b in listed and unknown in listed
    status = relay._status_body(b"12345678", 2.0)
    assert status[8:] == struct.pack("<HH5B3x", 6, 1, 1, 0, 0, 0, 0)
    rooms = {room["room_id"]: room for room in relay.admin_status(2.0)["rooms"]}
    assert rooms[phase_a.hex()]["phase"] == "Phase A"
    assert rooms[phase_b.hex()]["phase"] == "Phase B"
    assert rooms[unknown.hex()]["phase"] == "Unknown"

def test_private_and_full_phase_a_rooms_are_not_public_recruiting():
    relay = relay_core.Relay()
    public_ep = ("192.0.2.1", 4000)
    guest_ep = ("198.51.100.2", 4000)
    private_ep = ("203.0.113.3", 4000)
    host = _start_client(v3, relay, public_ep, 1, 0, 0)
    guest = _start_client(v3, relay, guest_ep, 3, 0, 0)
    private = _start_client(v3, relay, private_ep, 5, 1, 42)
    room = b"R" * 16
    create = bytearray(_room_create(1, room))
    create[0x18 + 0x1D] = 2
    relay.handle(v3.PKT_ROOM_CREATE, 0, host, bytes(create), public_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest, _join(1, room, b"M" * 16), guest_ep, 1.1)
    relay.handle(v3.PKT_ROOM_CREATE, 0, private,
                 _room_create(1, b"P" * 16), private_ep, 1.0)

    assert relay._status_body(b"12345678", 2.0)[8:] == struct.pack(
        "<HH5B3x", 3, 0, 0, 0, 0, 0, 0)
    rooms = relay.admin_status(2.0)["rooms"]
    assert sum(room["phase"] == "Phase A" and room["joinable"] for room in rooms) == 1

def test_admin_status_marks_full_room_not_joinable():
    relay = relay_core.Relay()
    host_ep = ("192.0.2.1", 4000)
    guest_ep = ("198.51.100.2", 5000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    create = bytearray(_room_create(1, room))
    create[0x18 + 0x1D] = 2
    relay.handle(v3.PKT_ROOM_CREATE, 0, host, bytes(create), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest, _join(1, room, b"M" * 16), guest_ep, 1.1)

    room_status = relay.admin_status(2.0)["rooms"][0]
    assert room_status["players"] == 2 and room_status["max_nodes"] == 2
    assert room_status["joinable"] is False

def test_admin_disconnect_reuses_retire_and_removes_registration():
    relay = relay_core.Relay()
    host_ep = ("192.0.2.1", 4000)
    guest_ep = ("198.51.100.2", 5000)
    host = _start_client(v3, relay, host_ep, 1)
    guest = _start_client(v3, relay, guest_ep, 3)
    room = b"R" * 16
    relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                 _room_create(1, room), host_ep, 1.0)
    relay.handle(v3.PKT_JOIN, 0, guest,
                 _join(1, room, b"M" * 16), guest_ep, 1.1)

    replies = relay.admin_disconnect(b"\x03" * 16)

    assert guest not in relay.clients
    assert guest not in relay.rooms[room]["members"]
    assert any(reply.packet_type == v3.PKT_DISCONNECT and reply.token == guest
               for reply in replies)
    assert relay.admin_disconnect(b"\xff" * 16) is None

def test_bans_block_ip_and_client_id_and_disconnect_matching_client():
    client_id = b"\x03" * 16
    client_ban = admin.normalize_ban({
        "kind": "client_id", "value": str(uuid.UUID(bytes=client_id)), "reason": "abuse",
    })
    network_ban = admin.normalize_ban({
        "kind": "ip", "value": "192.0.2.0/24", "reason": "flood",
    })
    relay = relay_core.Relay(bans=[network_ban])
    assert not relay.endpoint_admitted(("192.0.2.9", 4000))
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        _register_body(b"\x01" * 16, b"N" * 16),
                        ("192.0.2.9", 4000), 0.0) == []
    assert not relay.pending

    endpoint = ("198.51.100.3", 5000)
    token = _start_client(v3, relay, endpoint, 3)
    replies = relay.admin_add_ban(client_ban)
    assert token not in relay.clients
    assert any(reply.packet_type == v3.PKT_DISCONNECT for reply in replies)
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        _register_body(client_id, b"N" * 16), endpoint, 1.0) == []
    assert relay.admin_delete_ban(client_ban["id"])
    assert relay.handle(v3.PKT_REGISTER, 0, v3.ADMISSION_MARKER,
                        _register_body(client_id, b"N" * 16), endpoint, 2.0)
