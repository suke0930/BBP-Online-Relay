"""The deployed Luma3DS-BBP-Online v3 inner wire protocol."""

import struct
import time
from collections import namedtuple


MAGIC = 0x50534455

VERSION = 3

HEADER_SIZE = 32

MAX_DATAGRAM = 1200

MAX_FRAGMENT_BODY = MAX_DATAGRAM - HEADER_SIZE

MAX_LOGICAL_BODY = 1510

MAX_FRAGMENTS = 2

MAX_REASSEMBLIES = 8

MAX_TOTAL_REASSEMBLIES = 512

REASSEMBLY_TIMEOUT = 1.0

CONNECTION_TIMEOUT = 20.0

RTT_PROBE_INTERVAL = 5.0

RTT_PROBE_TIMEOUT = 3.0

RTT_STALE_AFTER = 15.0

MAP_RETRY_DELAYS = (0.25, 0.5, 1.0)

MAX_U32 = 0xFFFFFFFF

MAX_U64 = 0xFFFFFFFFFFFFFFFF

MAX_PENDING = 64

PIN_ATTEMPT_LIMIT = 20

PIN_ATTEMPT_WINDOW = 60.0

MAX_PIN_SOURCES = 256

MAX_CLIENTS = 64

MAX_ROOMS = 64

ADMISSION_MARKER = b"BBP_PROXY_ACCESS"

PKT_REGISTER = 0x01

PKT_REGISTER_ACK = 0x02

PKT_HEARTBEAT = 0x03

PKT_ROOM_CREATE = 0x04

PKT_ROOM_CREATED = 0x05

PKT_ROOM_LIST = 0x06

PKT_ROOM_CLOSE = 0x07

PKT_JOIN = 0x08

PKT_PEER_MAP = 0x09

PKT_UDS_DATA = 0x0A

PKT_LEAVE = 0x0B

PKT_DISCONNECT = 0x0C

PKT_ERROR = 0x0D

PKT_RETIRE_ACK = 0x0E

PKT_PATH_CHALLENGE = 0x0F

PKT_PATH_RESPONSE = 0x10

PKT_PROBE = 0x11

PKT_PROBE_ACK = 0x12

PKT_STATUS_QUERY = 0x13

PKT_STATUS_REPLY = 0x14

PKT_UNREGISTER = 0x15

FLAG_UNICAST = 0x01

FLAG_BROADCAST = 0x02

HEADER = struct.Struct("<I H B B 16s I B B H")

UDS_DATA = struct.Struct("<16s H H B B H I I")

Packet = namedtuple("Packet", "packet_type flags token fragment_id fragment_index fragment_count logical_body_length body")

Message = namedtuple("Message", "packet_type flags token body")

Reply = namedtuple("Reply", "endpoint packet_type flags token body")

BASE_TITLE_ID = 0x00040000000A0B00

PHASE_A_WLAN_COMM_ID = 0x00002810

PHASE_B_WLAN_COMM_ID = 0x000A0B10

ERR_REGISTER_REQUIRED = 1

ERR_SERVER_FULL = 2

ERR_ROOM_LIMIT = 3

ERR_ROOM_NOT_FOUND = 4

ERR_ROOM_FULL = 5

ERR_STALE_ROLE_EPOCH = 6

ERR_INVALID_STATE = 7

ERR_ID_CONFLICT = 8

ERR_INVALID_NAMESPACE = 9

_FIXED_BODY_SIZES = {
    PKT_REGISTER: 0x30,
    PKT_REGISTER_ACK: 0x10,
    PKT_HEARTBEAT: 0x18,
    PKT_ROOM_CREATE: 0x148,
    PKT_ROOM_CREATED: 0x18,
    PKT_ROOM_CLOSE: 0x20,
    PKT_JOIN: 0x50,
    PKT_LEAVE: 0x20,
    PKT_DISCONNECT: 0x18,
    PKT_ERROR: 0x18,
    PKT_RETIRE_ACK: 0x20,
    PKT_PATH_CHALLENGE: 0x10,
    PKT_PATH_RESPONSE: 0x10,
    PKT_PROBE: 8,
    PKT_PROBE_ACK: 8,
    PKT_STATUS_QUERY: 20,
    PKT_STATUS_REPLY: 20,
    PKT_UNREGISTER: 0,
}

def fnv1a32(data):
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value

def pack_fragments(packet_type, flags, token, body, fragment_id=0):
    if not 1 <= packet_type <= PKT_UNREGISTER:
        raise ValueError("packet type")
    if len(token) != 16 or len(body) > MAX_LOGICAL_BODY:
        raise ValueError("size")
    count = max(1, (len(body) + MAX_FRAGMENT_BODY - 1) // MAX_FRAGMENT_BODY)
    if count > MAX_FRAGMENTS or (count == 1 and fragment_id != 0) or (count > 1 and fragment_id == 0):
        raise ValueError("fragment id")
    packets = []
    for index in range(count):
        chunk = body[index * MAX_FRAGMENT_BODY:(index + 1) * MAX_FRAGMENT_BODY]
        packets.append(HEADER.pack(MAGIC, VERSION, packet_type, flags, token,
                                   fragment_id, index, count, len(body)) + chunk)
    return packets

def pack_reply(reply, fragment_id):
    return pack_fragments(reply.packet_type, reply.flags, reply.token, reply.body,
                          fragment_id if len(reply.body) > MAX_FRAGMENT_BODY else 0)

def send_replies(sock, replies, fragment_id):
    for reply in replies:
        packets = pack_reply(reply, fragment_id)
        for packet in packets:
            try:
                sock.sendto(packet, reply.endpoint)
            except OSError:
                break
        if len(packets) > 1:
            if fragment_id == MAX_U32:
                return 0
            fragment_id += 1
    return fragment_id

def parse_datagram(packet):
    if len(packet) < HEADER_SIZE or len(packet) > MAX_DATAGRAM:
        raise ValueError("datagram size")
    magic, version, packet_type, flags, token, fragment_id, index, count, logical_len = HEADER.unpack_from(packet)
    body = packet[HEADER_SIZE:]
    if magic != MAGIC or version != VERSION or not 1 <= packet_type <= PKT_UNREGISTER:
        raise ValueError("header")
    if not 1 <= count <= MAX_FRAGMENTS or index >= count or logical_len > MAX_LOGICAL_BODY:
        raise ValueError("fragment")
    if (count == 1 and (fragment_id != 0 or index != 0 or logical_len != len(body))) or \
            (count > 1 and (fragment_id == 0 or logical_len <= MAX_FRAGMENT_BODY)):
        raise ValueError("fragment shape")
    if count > 1:
        expected = MAX_FRAGMENT_BODY if index + 1 < count else logical_len - MAX_FRAGMENT_BODY * (count - 1)
        if expected <= 0 or len(body) != expected:
            raise ValueError("fragment length")
    return Packet(packet_type, flags, token, fragment_id, index, count, logical_len, body)

class Reassembler:
    def __init__(self):
        self.pending = {}

    def push(self, packet, endpoint, now=None, admit=None):
        now = time.monotonic() if now is None else now
        self.pending = {key: value for key, value in self.pending.items()
                        if now - value[0] <= REASSEMBLY_TIMEOUT}
        fragment = parse_datagram(packet)
        if fragment.fragment_count == 1:
            return Message(fragment.packet_type, fragment.flags, fragment.token, fragment.body)
        if admit is not None and not admit(fragment, endpoint):
            return None
        key = (endpoint, fragment.token, fragment.fragment_id)
        signature = (fragment.packet_type, fragment.flags, fragment.fragment_count,
                     fragment.logical_body_length)
        entry = self.pending.get(key)
        if entry is None:
            owner = (endpoint, fragment.token)
            if (len(self.pending) >= MAX_TOTAL_REASSEMBLIES or
                    sum(pending_key[:2] == owner for pending_key in self.pending) >= MAX_REASSEMBLIES):
                return None
            entry = [now, signature, {}]
            self.pending[key] = entry
        elif entry[1] != signature:
            self.pending.pop(key, None)
            return None
        old = entry[2].get(fragment.fragment_index)
        if old is not None and old != fragment.body:
            self.pending.pop(key, None)
            return None
        entry[2][fragment.fragment_index] = fragment.body
        if len(entry[2]) != fragment.fragment_count:
            return None
        body = b"".join(entry[2][index] for index in range(fragment.fragment_count))
        self.pending.pop(key, None)
        if len(body) != fragment.logical_body_length:
            return None
        return Message(fragment.packet_type, fragment.flags, fragment.token, body)

def _host_descriptor_valid(network, node):
    return (network[:6] != bytes(6) and not network[0] & 1 and
            network[6] != 0 and network[8] == 1 and
            network[0x0C:0x10] == bytes.fromhex("001f3215") and
            network[0x1C] == 1 and 2 <= network[0x1D] <= 16 and
            network[0x3F] <= 0xC8 and
            struct.unpack_from("<H", node, 0x20)[0] == 1)

def decode_body(packet_type, flags, body):
    if packet_type == PKT_UDS_DATA:
        if len(body) < UDS_DATA.size:
            raise ValueError("UDS_DATA length")
        scope, src, dst, channel, reserved, payload_len, checksum, generation = UDS_DATA.unpack_from(body)
        payload = body[UDS_DATA.size:]
        expected_flag = FLAG_BROADCAST if dst == 0xFFFF else FLAG_UNICAST
        if (scope == bytes(16) or flags != expected_flag or reserved != 0 or not 1 <= src <= 16 or
                (dst != 0xFFFF and not 1 <= dst <= 16) or channel == 0 or
                generation == 0 or payload_len != len(payload) or payload_len > 0x5C6 or
                checksum != fnv1a32(payload)):
            raise ValueError("UDS_DATA fields")
        return {"scope": scope, "src_node": src, "dst_node": dst, "channel": channel,
                "source_generation": generation, "payload": payload}
    if packet_type == PKT_ROOM_LIST:
        if len(body) < 0x10 or body[8] > 4 or len(body) != 0x10 + body[8] * 0x140:
            raise ValueError("ROOM_LIST length")
        if any(body[9:16]):
            raise ValueError("ROOM_LIST reserved")
        for offset in range(0x10, len(body), 0x140):
            if (body[offset:offset + 16] == bytes(16) or
                    not _host_descriptor_valid(body[offset + 16:offset + 16 + 0x108],
                                               body[offset + 16 + 0x108:offset + 0x140])):
                raise ValueError("ROOM_LIST entry")
        return body
    if packet_type == PKT_PEER_MAP:
        if len(body) < 0x28 or not 1 <= body[0x22] <= 16 or len(body) != 0x28 + body[0x22] * 0x30:
            raise ValueError("PEER_MAP length")
        if (body[:16] == bytes(16) or body[16:32] == bytes(16) or
                not 1 <= struct.unpack_from("<H", body, 0x20)[0] <= 16 or body[0x23] != 0):
            raise ValueError("PEER_MAP fields")
        seen = set()
        for offset in range(0x28, len(body), 0x30):
            node, reserved, generation = struct.unpack_from("<HHI", body, offset)
            if not 1 <= node <= 16 or reserved or not generation or node in seen:
                raise ValueError("PEER_MAP entry")
            seen.add(node)
        return body
    expected = _FIXED_BODY_SIZES.get(packet_type)
    if expected is None or len(body) != expected or flags != 0:
        raise ValueError("body length")
    nonzero = lambda value: value != bytes(len(value))
    if packet_type == PKT_REGISTER:
        client_id, nonce, title_id, _caps, reserved = struct.unpack("<16s16sQII", body)
        # Selector ranges are handled by admission so only they get an ERROR.
        valid = (nonzero(client_id) and nonzero(nonce) and title_id == BASE_TITLE_ID
                 and body[0x29] == 0 and reserved == 0)
    elif packet_type == PKT_REGISTER_ACK:
        valid = nonzero(body)
    elif packet_type == PKT_HEARTBEAT:
        valid = struct.unpack_from("<I", body, 20)[0] == 0
    elif packet_type == PKT_ROOM_CREATE:
        epoch, room_id = struct.unpack_from("<Q16s", body)
        valid = (epoch != 0 and nonzero(room_id) and
                 _host_descriptor_valid(body[0x18:0x120], body[0x120:0x148]))
    elif packet_type == PKT_ROOM_CREATED:
        epoch, room_id = struct.unpack("<Q16s", body)
        valid = epoch != 0 and nonzero(room_id)
    elif packet_type in (PKT_ROOM_CLOSE, PKT_LEAVE):
        epoch, scope = struct.unpack_from("<Q16s", body)
        valid = (epoch != 0 and nonzero(scope) and body[24] <= 3 and
                 not any(body[25:]))
    elif packet_type == PKT_JOIN:
        epoch, room_id, membership_id = struct.unpack_from("<Q16s16s", body)
        valid = epoch != 0 and nonzero(room_id) and nonzero(membership_id)
    elif packet_type == PKT_DISCONNECT:
        valid = nonzero(body[:16]) and body[16] <= 3 and not any(body[17:])
    elif packet_type == PKT_ERROR:
        code, request_type = struct.unpack_from("<IB", body)
        valid = (1 <= code <= ERR_INVALID_NAMESPACE and
                 (code != ERR_INVALID_NAMESPACE or request_type == PKT_REGISTER) and
                 request_type in (PKT_REGISTER, PKT_ROOM_CREATE, PKT_ROOM_CLOSE,
                                  PKT_JOIN, PKT_LEAVE) and
                 not any(body[5:8]) and nonzero(body[8:]))
    elif packet_type == PKT_RETIRE_ACK:
        valid = (body[0] in (PKT_ROOM_CLOSE, PKT_LEAVE) and not any(body[1:8]) and
                 struct.unpack_from("<Q", body, 8)[0] != 0 and nonzero(body[16:32]))
    elif packet_type in (PKT_PROBE, PKT_PROBE_ACK):
        valid = nonzero(body)
    elif packet_type == PKT_STATUS_QUERY:
        valid = nonzero(body[:8]) and not any(body[8:])
    elif packet_type == PKT_STATUS_REPLY:
        online, in_game = struct.unpack_from("<HH", body, 8)
        valid = (nonzero(body[:8]) and in_game <= online <= MAX_CLIENTS
                 and all(count <= 4 for count in body[12:17]) and not any(body[17:]))
    elif packet_type == PKT_UNREGISTER:
        valid = True
    else:
        valid = nonzero(body)
    if not valid:
        raise ValueError("body fields")
    return body
