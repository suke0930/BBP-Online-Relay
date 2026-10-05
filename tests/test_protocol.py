import struct

from bbp_relay import protocol as v3
from bbp_relay import relay as relay_core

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

def test_single_datagram_uses_literal_32_byte_envelope():
    body = b"\xAA\xBB\xCC"

    packet = v3.pack_fragments(v3.PKT_PATH_RESPONSE, 0, TOKEN, body)[0]

    assert packet == struct.pack("<I H B B 16s I B B H", 0x50534455, 3,
                                 v3.PKT_PATH_RESPONSE, 0, TOKEN, 0, 0, 1, 3) + body
    parsed = v3.parse_datagram(packet)
    assert parsed.token == TOKEN
    assert parsed.body == body

def test_fragment_round_trip_accepts_reverse_order_and_caps_datagrams_at_1200():
    body = bytes(range(251)) * 6
    fragments = v3.pack_fragments(v3.PKT_UDS_DATA, v3.FLAG_BROADCAST,
                                  TOKEN, body, fragment_id=7)

    assert len(fragments) == 2
    assert all(len(packet) <= 1200 for packet in fragments)
    reassembler = v3.Reassembler()
    assert reassembler.push(fragments[1], ("192.0.2.1", 4000), 0.0) is None
    message = reassembler.push(fragments[0], ("192.0.2.1", 4000), 0.1)
    assert message.body == body

def test_reassembly_rejects_conflicting_duplicate_and_expires_partial():
    body = b"x" * 1400
    fragments = v3.pack_fragments(v3.PKT_ROOM_LIST, 0, TOKEN, body,
                                  fragment_id=9)
    reassembler = v3.Reassembler()
    assert reassembler.push(fragments[0], ("192.0.2.1", 4000), 0.0) is None
    conflict = bytearray(fragments[0])
    conflict[-1] ^= 1
    assert reassembler.push(bytes(conflict), ("192.0.2.1", 4000), 0.1) is None
    assert reassembler.push(fragments[1], ("192.0.2.1", 4000), 0.2) is None

    assert reassembler.push(fragments[0], ("192.0.2.1", 4000), 2.0) is None
    message = reassembler.push(fragments[1], ("192.0.2.1", 4000), 2.1)
    assert message.body == body

def test_reassembly_limit_is_per_connection_not_global():
    reassembler = v3.Reassembler()
    endpoint_a = ("192.0.2.1", 4000)
    endpoint_b = ("192.0.2.2", 4000)
    for fragment_id in range(1, 9):
        packets = v3.pack_fragments(v3.PKT_ROOM_LIST, 0, b"A" * 16,
                                    b"x" * 1400, fragment_id)
        assert reassembler.push(packets[0], endpoint_a, 0.0) is None
    packets = v3.pack_fragments(v3.PKT_ROOM_LIST, 0, b"B" * 16,
                                b"y" * 1400, 1)
    assert reassembler.push(packets[0], endpoint_b, 0.1) is None
    message = reassembler.push(packets[1], endpoint_b, 0.2)
    assert message.body == b"y" * 1400

def test_fragment_reservation_requires_confirmed_token_and_endpoint():
    relay = relay_core.Relay(token_factory=lambda: b"T" * 16)
    confirmed_ep = ("192.0.2.1", 4000)
    wrong_ep = ("192.0.2.1", 5000)
    token = _start_client(v3, relay, confirmed_ep, 1)
    packets = v3.pack_fragments(v3.PKT_ROOM_LIST, 0, token,
                                b"x" * 1400, fragment_id=7)
    reassembler = v3.Reassembler()

    assert reassembler.push(packets[0], wrong_ep, 0.0,
                            relay.fragment_admitted) is None
    assert reassembler.pending == {}
    assert reassembler.push(packets[0], confirmed_ep, 0.1,
                            relay.fragment_admitted) is None
    assert len(reassembler.pending) == 1

def test_parser_rejects_invalid_envelope():
    packet = v3.pack_fragments(v3.PKT_HEARTBEAT, 0, TOKEN, bytes(24))[0]
    mutations = [
        lambda value: value[:4] + b"\x04\x00" + value[6:],
        lambda value: value[:28] + b"\x02\x00" + value[30:],
        lambda value: value[:29] + b"\x03" + value[30:],
        lambda value: value[:30] + b"\x01\x00" + value[32:],
    ]
    for mutate in mutations:
        try:
            v3.parse_datagram(mutate(packet))
        except ValueError:
            pass
        else:
            raise AssertionError("invalid envelope accepted")

def test_parser_rejects_two_fragments_when_body_fits_one():
    packet = v3.HEADER.pack(v3.MAGIC, v3.VERSION, v3.PKT_UDS_DATA, 0,
                            TOKEN, 1, 0, 2, 0) + bytes(v3.MAX_FRAGMENT_BODY)

    try:
        v3.parse_datagram(packet)
    except ValueError:
        pass
    else:
        raise AssertionError("impossible fragmented length accepted")

def test_body_parser_validates_uds_data_source_generation_and_hash():
    payload = b"BBP"
    body = struct.pack("<16s H H B B H I I", bytes(reversed(TOKEN)), 2,
                       0xFFFF, 0xF3, 0, len(payload), v3.fnv1a32(payload), 11) + payload

    decoded = v3.decode_body(v3.PKT_UDS_DATA, v3.FLAG_BROADCAST, body)
    assert decoded["source_generation"] == 11
    assert decoded["payload"] == payload

    for flags, invalid in ((v3.FLAG_BROADCAST, body[:-1]),
                           (v3.FLAG_UNICAST, body),
                           (v3.FLAG_BROADCAST, bytes(16) + body[16:])):
        try:
            v3.decode_body(v3.PKT_UDS_DATA, flags, invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid UDS_DATA accepted")

def test_body_parser_requires_exact_fixed_lengths():
    valid = {
        v3.PKT_REGISTER: _register_body(b"C" * 16, b"N" * 16),
        v3.PKT_REGISTER_ACK: b"N" * 16,
        v3.PKT_HEARTBEAT: _heartbeat(),
        v3.PKT_ROOM_CREATE: _room_create(1, b"R" * 16),
        v3.PKT_ROOM_CREATED: struct.pack("<Q16s", 1, b"R" * 16),
        v3.PKT_ROOM_CLOSE: struct.pack("<Q16sB7s", 1, b"R" * 16, 0, bytes(7)),
        v3.PKT_JOIN: _join(1, b"R" * 16, b"M" * 16),
        v3.PKT_LEAVE: struct.pack("<Q16sB7s", 1, b"M" * 16, 0, bytes(7)),
        v3.PKT_DISCONNECT: struct.pack("<16sI4s", b"M" * 16, 0, bytes(4)),
        v3.PKT_ERROR: struct.pack("<IB3x16s", 1, v3.PKT_JOIN, b"M" * 16),
        v3.PKT_RETIRE_ACK: struct.pack("<B7xQ16s", v3.PKT_LEAVE, 1, b"M" * 16),
        v3.PKT_PATH_CHALLENGE: b"P" * 16,
        v3.PKT_PATH_RESPONSE: b"P" * 16,
    }
    for packet_type, body in valid.items():
        assert v3.decode_body(packet_type, 0, body) is not None
        try:
            v3.decode_body(packet_type, 0, body + b"\0")
        except ValueError:
            pass
        else:
            raise AssertionError(f"type {packet_type} accepted trailing bytes")
    for request_type in (v3.PKT_ROOM_CLOSE, v3.PKT_LEAVE):
        assert v3.decode_body(
            v3.PKT_ERROR, 0,
            struct.pack("<IB3x16s", v3.ERR_INVALID_STATE,
                        request_type, b"S" * 16))

def test_body_parser_rejects_invalid_reason_error_and_reserved_fields():
    invalid = (
        (v3.PKT_ROOM_CLOSE,
         struct.pack("<Q16sB7s", 1, b"R" * 16, 4, bytes(7))),
        (v3.PKT_DISCONNECT, b"M" * 16 + b"\x01\x01" + bytes(6)),
        (v3.PKT_ERROR,
         struct.pack("<IB3x16s", 9, v3.PKT_JOIN, b"M" * 16)),
        (v3.PKT_ERROR,
         struct.pack("<IB3x16s", v3.ERR_ROOM_NOT_FOUND,
                     v3.PKT_JOIN, bytes(16))),
    )
    for packet_type, body in invalid:
        try:
            v3.decode_body(packet_type, 0, body)
        except ValueError:
            pass
        else:
            raise AssertionError(f"type {packet_type} accepted invalid fields")

def test_send_error_does_not_stop_other_replies():

    class Socket:
        def __init__(self):
            self.calls = 0
            self.sent = []

        def sendto(self, packet, endpoint):
            self.calls += 1
            if self.calls == 1:
                raise OSError("unreachable")
            self.sent.append((packet, endpoint))

    replies = [v3.Reply(("192.0.2.1", 1), v3.PKT_PATH_RESPONSE, 0, b"A" * 16, b"P" * 16),
               v3.Reply(("192.0.2.2", 2), v3.PKT_PATH_RESPONSE, 0, b"B" * 16, b"Q" * 16)]
    sock = Socket()
    assert v3.send_replies(sock, replies, 1) == 1
    assert len(sock.sent) == 1

def test_full_room_list_reply_uses_two_valid_datagrams():
    tokens = iter(bytes([value]) * 16 for value in range(1, 10))
    relay = relay_core.Relay(token_factory=lambda: next(tokens))
    observer_ep = ("192.0.2.99", 4000)
    observer = _start_client(v3, relay, observer_ep, 1)
    for index in range(4):
        endpoint = ("192.0.2.%d" % (index + 2), 4000)
        host = _start_client(v3, relay, endpoint, index + 3)
        relay.handle(v3.PKT_ROOM_CREATE, 0, host,
                     _room_create(1, bytes([index + 1]) * 16), endpoint, 1.0)

    reply = relay.handle(v3.PKT_HEARTBEAT, 0, observer,
                         _heartbeat(), observer_ep, 2.0)[0]
    packets = v3.pack_reply(reply, fragment_id=7)
    assert len(packets) == 2
    reassembler = v3.Reassembler()
    assert reassembler.push(packets[1], observer_ep, 2.1) is None
    message = reassembler.push(packets[0], observer_ep, 2.2)
    assert message.body == reply.body

def test_fragment_id_max_stops_before_wrap_for_connection_reset():

    class Socket:
        def __init__(self):
            self.sent = []

        def sendto(self, packet, endpoint):
            self.sent.append((packet, endpoint))

    sock = Socket()
    replies = [
        v3.Reply(("192.0.2.1", 4000), v3.PKT_ROOM_LIST, 0,
                 b"A" * 16, b"x" * 1400),
        v3.Reply(("192.0.2.2", 4000), v3.PKT_ROOM_LIST, 0,
                 b"B" * 16, b"y" * 1400),
    ]

    assert v3.send_replies(sock, replies, v3.MAX_U32) == 0
    assert len(sock.sent) == 2
    assert {v3.parse_datagram(packet).fragment_id
            for packet, _ in sock.sent} == {v3.MAX_U32}
