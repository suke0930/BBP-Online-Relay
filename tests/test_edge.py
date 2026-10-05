import errno
import select
import socket
import struct
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

import bbp_relay.edge as edge
import bbp_relay.protocol as relay_v3
import bbp_relay.relay as relay_core


ROOT = Path(__file__).resolve().parents[1]


class FakeSocket:
    next_fd = 10

    def __init__(self):
        self.sent = []
        self.closed = False
        self.fd = FakeSocket.next_fd
        FakeSocket.next_fd += 1

    def connect(self, endpoint):
        self.connected = endpoint

    def setblocking(self, enabled):
        self.blocking = enabled

    def send(self, data):
        self.sent.append(data)

    def close(self):
        self.closed = True

    def fileno(self):
        return self.fd


def test_two_downstream_endpoints_use_independent_upstream_sockets_byte_exact():
    made = []

    def factory():
        sock = FakeSocket()
        made.append(sock)
        return sock

    mappings = edge.EdgeMappings(("100.64.0.1", 24873), factory)
    first = ("192.168.1.10", 3000)
    second = ("192.168.1.11", 3000)
    packet = bytes(range(256)) * 4 + b"x" * 176

    mappings.forward(first, packet, 0.0)
    mappings.forward(second, packet, 0.1)

    assert len(made) == 2
    assert made[0].sent == [packet]
    assert made[1].sent == [packet]
    assert mappings.destination(made[0]) == first
    assert mappings.destination(made[1]) == second
    assert not mappings.forward(first, bytes(edge.MAX_DATAGRAM + 1), 0.2)
    assert made[0].sent == [packet]


def test_mapping_expires_after_60_seconds_and_capacity_is_64():
    made = []

    def factory():
        sock = FakeSocket()
        made.append(sock)
        return sock

    mappings = edge.EdgeMappings(("100.64.0.1", 24873), factory)
    for port in range(64):
        assert mappings.forward(("192.0.2.1", 1000 + port), b"x", 0.0)
    assert not mappings.forward(("192.0.2.2", 9999), b"x", 0.0)

    mappings.expire(60.0)
    assert not mappings.by_endpoint
    assert all(sock.closed for sock in made)


def test_first_packet_after_idle_timeout_uses_a_fresh_upstream_socket():
    made = []

    def factory():
        sock = FakeSocket()
        made.append(sock)
        return sock

    mappings = edge.EdgeMappings(("100.64.0.1", 24873), factory)
    endpoint = ("192.0.2.1", 4000)
    assert mappings.forward(endpoint, b"old", 0.0)
    assert mappings.forward(endpoint, b"new", 60.1)
    assert len(made) == 2
    assert made[0].closed
    assert made[1].sent == [b"new"]


def test_upstream_send_error_drops_only_that_mapping():
    class BrokenSocket(FakeSocket):
        def send(self, data):
            raise OSError("unreachable")

    mappings = edge.EdgeMappings(("100.64.0.1", 24873), BrokenSocket)
    endpoint = ("192.0.2.1", 4000)
    assert not mappings.forward(endpoint, b"x", 0.0)
    assert endpoint not in mappings.by_endpoint


def test_downstream_send_error_drops_only_that_mapping():
    class Downstream(FakeSocket):
        def bind(self, endpoint):
            self.bound = endpoint

        def recvfrom(self, size):
            return b"request", ("192.0.2.1", 4000)

        def sendto(self, data, endpoint):
            raise OSError("unreachable")

    class Upstream(FakeSocket):
        def recv(self, size):
            return b"reply"

    downstream = Downstream()
    upstream = Upstream()
    ready = [([downstream], [], []), ([upstream], [], []), StopIteration]
    args = SimpleNamespace(listen="127.0.0.1:24873",
                           relay="127.0.0.1:24874")
    with patch.object(edge.argparse.ArgumentParser, "parse_args",
                      return_value=args), \
         patch.object(edge.socket, "socket",
                      side_effect=[downstream, upstream]), \
         patch.object(edge.select, "select", side_effect=ready):
        try:
            edge.main()
        except StopIteration:
            pass

    assert upstream.closed


def test_socket_create_and_connect_errors_do_not_touch_other_mappings():
    good = FakeSocket()
    made = iter((good, OSError("create"), FakeSocket()))

    def factory():
        value = next(made)
        if isinstance(value, Exception):
            raise value
        return value

    mappings = edge.EdgeMappings(("100.64.0.1", 24873), factory)
    first = ("192.0.2.1", 4000)
    assert mappings.forward(first, b"first", 0.0)
    assert not mappings.forward(("192.0.2.2", 4000), b"create", 0.1)

    class ConnectError(FakeSocket):
        def connect(self, endpoint):
            raise OSError("connect")

    broken = ConnectError()
    mappings.socket_factory = lambda: broken
    assert not mappings.forward(("192.0.2.3", 4000), b"connect", 0.2)
    assert broken.closed
    assert mappings.forward(first, b"still-alive", 0.3)
    assert good.sent == [b"first", b"still-alive"]


def test_upstream_is_nonblocking_and_eagain_drops_only_the_datagram():
    class WouldBlock(FakeSocket):
        def send(self, data):
            if data == b"drop":
                raise BlockingIOError(errno.EAGAIN, "again")
            super().send(data)

    upstream = WouldBlock()
    endpoint = ("192.0.2.1", 4000)
    mappings = edge.EdgeMappings(("100.64.0.1", 24873), lambda: upstream)

    assert not mappings.forward(endpoint, b"drop", 0.0)
    assert mappings.destination(upstream) == endpoint
    assert not upstream.blocking
    assert mappings.forward(endpoint, b"next", 0.1)
    assert upstream.sent == [b"next"]


def test_real_udp_direct_and_two_edge_endpoints_cover_fragments_and_rebind():
    opened = []

    def udp_socket():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        opened.append(sock)
        return sock

    relay_socket = udp_socket()
    edge_socket = udp_socket()
    relay_address = relay_socket.getsockname()
    edge_address = edge_socket.getsockname()
    mappings = edge.EdgeMappings(relay_address, udp_socket)
    tokens = iter(value.to_bytes(16, "little") for value in range(1, 16))
    relay = relay_core.Relay(token_factory=lambda: next(tokens),
                             challenge_factory=lambda: b"P" * 16)
    relay_reassembly = relay_v3.Reassembler()
    relay_fragment_id = [1]

    def pump():
        for _ in range(40):
            now = time.monotonic()
            replies = relay.sweep(now)
            if replies:
                relay_fragment_id[0] = relay_v3.send_replies(
                    relay_socket, replies, relay_fragment_id[0])
            sources = [relay_socket, edge_socket] + mappings.sockets()
            ready, _, _ = select.select(sources, [], [], 0.002)
            for source in ready:
                if source is relay_socket:
                    data, endpoint = relay_socket.recvfrom(
                        relay_v3.MAX_DATAGRAM + 1)
                    message = relay_reassembly.push(
                        data, endpoint, now, relay.fragment_admitted)
                    if message is not None:
                        replies = relay.handle(message.packet_type,
                                               message.flags,
                                               message.token,
                                               message.body, endpoint, now)
                        relay_fragment_id[0] = relay_v3.send_replies(
                            relay_socket, replies, relay_fragment_id[0])
                elif source is edge_socket:
                    data, endpoint = edge_socket.recvfrom(edge.MAX_DATAGRAM + 1)
                    mappings.forward(endpoint, data, now)
                else:
                    try:
                        data = source.recv(edge.MAX_DATAGRAM + 1)
                    except BlockingIOError:
                        continue
                    endpoint = mappings.destination(source)
                    if endpoint is not None and 0 < len(data) <= edge.MAX_DATAGRAM:
                        edge_socket.sendto(data, endpoint)
                        mappings.note_reply(source, now)

    client_reassembly = {}

    def receive(client):
        messages = []
        reassembly = client_reassembly.setdefault(client, relay_v3.Reassembler())
        while True:
            try:
                packet, endpoint = client.recvfrom(relay_v3.MAX_DATAGRAM + 1)
            except BlockingIOError:
                break
            message = reassembly.push(packet, endpoint, time.monotonic())
            if message is not None:
                messages.append(message)
        return messages

    def exchange(client, destination, packet_type, token, body, flags=0,
                 fragment_id=1):
        for packet in relay_v3.pack_fragments(
                packet_type, flags, token, body,
                fragment_id if len(body) > relay_v3.MAX_FRAGMENT_BODY else 0):
            client.sendto(packet, destination)
        pump()
        return receive(client)

    def register(client, destination, value):
        client_id = bytes([value]) * 16
        nonce = bytes([value + 1]) * 16
        body = struct.pack("<16s16sQII", client_id, nonce,
                           relay_v3.BASE_TITLE_ID, 0, 0)
        ack = exchange(client, destination, relay_v3.PKT_REGISTER,
                       b"BBP_PROXY_ACCESS", body)[0]
        exchange(client, destination, relay_v3.PKT_HEARTBEAT,
                 ack.token, struct.pack("<16sII", bytes(16), 0, 0))
        return ack.token

    def room_create(epoch, room):
        network = bytearray(0x108)
        network[:6] = bytes.fromhex("021122334455")
        network[6] = 11
        network[8] = 1
        network[0x0C:0x10] = bytes.fromhex("001f3215")
        network[0x1C] = 1
        network[0x1D] = 4
        node = bytearray(0x28)
        struct.pack_into("<H", node, 0x20, 1)
        return struct.pack("<Q16s", epoch, room) + network + node

    clients = [udp_socket() for _ in range(6)]
    destinations = [relay_address, edge_address, relay_address,
                    relay_address, edge_address, relay_address]
    try:
        client_tokens = [register(client, destination, index * 2 + 1)
                         for index, (client, destination) in enumerate(
                             zip(clients, destinations))]
        rooms = [bytes([0x40 + index]) * 16 for index in range(4)]
        for index in range(4):
            messages = exchange(clients[index], destinations[index],
                                relay_v3.PKT_ROOM_CREATE,
                                client_tokens[index],
                                room_create(1, rooms[index]))
            assert any(message.packet_type == relay_v3.PKT_ROOM_CREATED
                       for message in messages)
            exchange(clients[5], destinations[5], relay_v3.PKT_HEARTBEAT,
                     client_tokens[5], struct.pack("<16sII", bytes(16), 0, 0))

        full_list = exchange(
            clients[5], destinations[5], relay_v3.PKT_HEARTBEAT,
            client_tokens[5], struct.pack("<16sII", bytes(16), 0, 0))
        room_lists = [message for message in full_list
                      if message.packet_type == relay_v3.PKT_ROOM_LIST]
        assert room_lists and room_lists[-1].body[8] == 4
        expected_list = relay._room_list_body((0, 0))
        assert room_lists[-1].body == expected_list
        assert len(relay_v3.pack_fragments(relay_v3.PKT_ROOM_LIST, 0,
                                           client_tokens[5], expected_list,
                                           fragment_id=1)) == 2

        membership = b"M" * 16
        guest_node = bytearray(0x28)
        join_body = (struct.pack("<Q16s16s", 2, rooms[0], membership) +
                     guest_node)
        joined = exchange(clients[4], destinations[4], relay_v3.PKT_JOIN,
                          client_tokens[4], join_body)
        assert any(message.packet_type == relay_v3.PKT_PEER_MAP
                   for message in joined)

        payload = bytes(range(251)) * 5 + b"z" * (0x5C6 - 1255)
        data_body = struct.pack(
            "<16sHHBBHII", rooms[0], 1, 0xFFFF, 0xF3, 0,
            len(payload), relay_v3.fnv1a32(payload), 1) + payload
        exchange(clients[0], destinations[0], relay_v3.PKT_UDS_DATA,
                 client_tokens[0], data_body,
                 relay_v3.FLAG_BROADCAST, 77)
        routed = receive(clients[4])
        delivered = [relay_v3.decode_body(message.packet_type,
                                          message.flags, message.body)
                     for message in routed
                     if message.packet_type == relay_v3.PKT_UDS_DATA]
        assert delivered and delivered[-1]["payload"] == payload

        old_endpoint = relay.clients[client_tokens[4]]["endpoint"]
        mappings.expire(time.monotonic() + edge.IDLE_TIMEOUT + 1.0)
        heartbeat = struct.pack("<16sII", membership, 0, 0)
        challenge = exchange(clients[4], edge_address,
                             relay_v3.PKT_HEARTBEAT,
                             client_tokens[4], heartbeat)
        challenge = [message for message in challenge
                     if message.packet_type == relay_v3.PKT_PATH_CHALLENGE]
        assert challenge and challenge[-1].body == b"P" * 16
        exchange(clients[4], edge_address, relay_v3.PKT_PATH_RESPONSE,
                 client_tokens[4], b"P" * 16)
        retried = exchange(clients[4], edge_address, relay_v3.PKT_JOIN,
                           client_tokens[4], join_body)
        assert any(message.packet_type == relay_v3.PKT_PEER_MAP
                   for message in retried)
        assert relay.clients[client_tokens[4]]["role"] == "guest"
        assert relay.clients[client_tokens[4]]["endpoint"] != old_endpoint
    finally:
        for sock in set(opened):
            try:
                sock.close()
            except OSError:
                pass


def test_downstream_recv_oserror_does_not_stop_the_loop():
    class Downstream(FakeSocket):
        def __init__(self):
            super().__init__()
            self.calls = 0

        def bind(self, endpoint):
            self.bound = endpoint

        def recvfrom(self, size):
            self.calls += 1
            if self.calls == 1:
                raise OSError("transient")
            return b"request", ("192.0.2.1", 4000)

    class Upstream(FakeSocket):
        pass

    downstream = Downstream()
    upstream = Upstream()
    ready = [([downstream], [], []), ([downstream], [], []), StopIteration]
    args = SimpleNamespace(listen="127.0.0.1:24873",
                           relay="127.0.0.1:24874")
    with patch.object(edge.argparse.ArgumentParser, "parse_args",
                      return_value=args), \
         patch.object(edge.socket, "socket",
                      side_effect=[downstream, upstream]), \
         patch.object(edge.select, "select", side_effect=ready):
        try:
            edge.main()
        except StopIteration:
            pass

    # The first recvfrom raised OSError; the loop must still process the next one.
    assert downstream.calls >= 2
    assert upstream.sent == [b"request"]


def test_edge_cli_help_exits_cleanly():
    process = subprocess.run(
        [sys.executable, "-m", "bbp_relay.edge", "--help"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.returncode == 0
    text = process.stdout.decode()
    assert "usage" in text and "--listen" in text and "--relay" in text
