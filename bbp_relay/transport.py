"""Noise NN based encrypted UDP transport for BBP Proxy v4."""

import hashlib
import hmac
import ipaddress
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


MAGIC = 0x50534455
VERSION = 4
MAX_INNER = 1200
MAX_DATAGRAM = 1240
COOKIE_SECONDS = 10
PENDING_SECONDS = 5
SESSION_SECONDS = 20
MAX_PENDING = 64
MAX_PENDING_PER_IP = 4
MAX_SESSIONS = 64
MAX_SESSIONS_PER_IP = 30
MAX_SOURCE_BUCKETS = 256
MAX_U64 = 0xFFFFFFFFFFFFFFFF
PREAUTH_RATE = 1024
PREAUTH_BURST = 4096
IP_PREAUTH_RATE = 256
IP_PREAUTH_BURST = 1024
SESSION_PACKET_RATE = 256
SESSION_PACKET_BURST = 512
SESSION_BYTE_RATE = 256 * 1024
SESSION_BYTE_BURST = 512 * 1024

CLIENT_HELLO = 1
COOKIE = 2
CLIENT_RETRY = 3
SERVER_HELLO = 4
DATA = 5
ERROR = 6

SERVER_BUSY = 1
SOURCE_LIMIT = 2

COMMON = struct.Struct("<IHBB")
ERROR_CODE = struct.Struct("<I")
DATA_HEADER = struct.Struct("<IHBBQQ")
PROTOCOL_NAME = b"Noise_NN_25519_ChaChaPoly_BLAKE2b"


def _public(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _private(raw):
    if isinstance(raw, X25519PrivateKey):
        return raw
    if not isinstance(raw, bytes) or len(raw) != 32:
        raise ValueError("X25519 private key")
    return X25519PrivateKey.from_private_bytes(raw)


def _hmac(key, data):
    return hmac.new(key, data, hashlib.blake2b).digest()


def _hkdf(chaining_key, input_key_material, count=2):
    temporary = _hmac(chaining_key, input_key_material)
    outputs = []
    previous = b""
    for index in range(1, count + 1):
        previous = _hmac(temporary, previous + bytes([index]))
        outputs.append(previous)
    return outputs


def _initial_state(client_public):
    if len(PROTOCOL_NAME) <= 64:
        handshake_hash = PROTOCOL_NAME.ljust(64, b"\0")
    else:
        handshake_hash = hashlib.blake2b(PROTOCOL_NAME).digest()
    return handshake_hash, hashlib.blake2b(
        handshake_hash + client_public).digest()


def _server_state(client_public, server_private, connection_id):
    chaining_key, handshake_hash = _initial_state(client_public)
    server_public = _public(server_private)
    handshake_hash = hashlib.blake2b(handshake_hash + server_public).digest()
    try:
        shared = server_private.exchange(X25519PublicKey.from_public_bytes(client_public))
    except ValueError:
        raise ValueError("invalid X25519 peer") from None
    if secrets.compare_digest(shared, bytes(32)):
        raise ValueError("invalid X25519 shared secret")
    chaining_key, handshake_key = _hkdf(chaining_key, shared)
    handshake_key = handshake_key[:32]
    encrypted_id = ChaCha20Poly1305(handshake_key).encrypt(
        bytes(12), struct.pack("<Q", connection_id), handshake_hash)
    handshake_hash = hashlib.blake2b(handshake_hash + encrypted_id).digest()
    recv_key, send_key = (value[:32] for value in _hkdf(chaining_key, b""))
    return server_public, encrypted_id, recv_key, send_key


def _client_state(client_private, server_public, encrypted_id):
    client_public = _public(client_private)
    chaining_key, handshake_hash = _initial_state(client_public)
    handshake_hash = hashlib.blake2b(handshake_hash + server_public).digest()
    try:
        shared = client_private.exchange(X25519PublicKey.from_public_bytes(server_public))
    except ValueError:
        raise ValueError("invalid X25519 peer") from None
    if secrets.compare_digest(shared, bytes(32)):
        raise ValueError("invalid X25519 shared secret")
    chaining_key, handshake_key = _hkdf(chaining_key, shared)
    try:
        raw_id = ChaCha20Poly1305(handshake_key[:32]).decrypt(
            bytes(12), encrypted_id, handshake_hash)
    except InvalidTag:
        raise ValueError("invalid server hello") from None
    handshake_hash = hashlib.blake2b(handshake_hash + encrypted_id).digest()
    send_key, recv_key = (value[:32] for value in _hkdf(chaining_key, b""))
    connection_id = struct.unpack("<Q", raw_id)[0]
    if connection_id == 0:
        raise ValueError("zero connection id")
    return connection_id, send_key, recv_key


def _nonce(packet_number):
    return bytes(4) + struct.pack("<Q", packet_number)


class ReplayWindow:
    def __init__(self):
        self.maximum = None
        self.mask = 0

    def allows(self, packet_number):
        if self.maximum is None or packet_number > self.maximum:
            return True
        distance = self.maximum - packet_number
        return distance < 64 and not self.mask & (1 << distance)

    def mark(self, packet_number):
        if self.maximum is None:
            self.maximum = packet_number
            self.mask = 1
        elif packet_number > self.maximum:
            distance = packet_number - self.maximum
            self.mask = 1 if distance >= 64 else ((self.mask << distance) | 1) & MAX_U64
            self.maximum = packet_number
        else:
            self.mask |= 1 << (self.maximum - packet_number)


class _Bucket:
    def __init__(self, rate, burst):
        if rate <= 0 or burst <= 0:
            raise ValueError("token bucket")
        self.rate = rate
        self.burst = burst
        self.tokens = burst
        self.updated = 0.0

    def refill(self, now):
        if now > self.updated:
            self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
            self.updated = now


class Client:
    def __init__(self, private_key=None):
        self.private_key = _private(private_key or secrets.token_bytes(32))
        self.public_key = _public(self.private_key)
        self.phase = "new"
        self.connection_id = None
        self.send_key = None
        self.recv_key = None
        self.send_number = 0
        self.replay = ReplayWindow()
        self.error_code = None

    @property
    def ready(self):
        return self.phase == "ready"

    def start(self):
        self.phase = "hello"
        return COMMON.pack(MAGIC, VERSION, CLIENT_HELLO, 0) + self.public_key

    def receive(self, packet):
        if not isinstance(packet, bytes) or len(packet) < COMMON.size:
            return None, None
        magic, version, kind, reserved = COMMON.unpack_from(packet)
        if magic != MAGIC or version != VERSION or reserved != 0:
            return None, None
        if kind == COOKIE and self.phase == "hello" and len(packet) == 32:
            self.phase = "retry"
            return (COMMON.pack(MAGIC, VERSION, CLIENT_RETRY, 0) +
                    self.public_key + packet[COMMON.size:]), None
        if kind == SERVER_HELLO and self.phase == "retry" and len(packet) == 64:
            try:
                connection_id, self.send_key, self.recv_key = _client_state(
                    self.private_key, packet[8:40], packet[40:64])
            except ValueError:
                return None, None
            self.connection_id = connection_id
            self.phase = "ready"
            return None, None
        if kind == ERROR and self.phase == "retry" and len(packet) == 12:
            code = ERROR_CODE.unpack_from(packet, COMMON.size)[0]
            if code in (SERVER_BUSY, SOURCE_LIMIT):
                self.error_code = code
            return None, None
        if kind != DATA or not self.ready or len(packet) < 40:
            return None, None
        _, _, _, _, connection_id, packet_number = DATA_HEADER.unpack_from(packet)
        if connection_id != self.connection_id or not self.replay.allows(packet_number):
            return None, None
        try:
            plaintext = ChaCha20Poly1305(self.recv_key).decrypt(
                _nonce(packet_number), packet[24:], packet[:24])
        except InvalidTag:
            return None, None
        self.replay.mark(packet_number)
        return None, plaintext

    def wrap(self, plaintext):
        if not self.ready or not isinstance(plaintext, bytes) or not 0 < len(plaintext) <= MAX_INNER:
            raise ValueError("inner datagram")
        if self.send_number > MAX_U64:
            raise OverflowError("packet number exhausted")
        header = DATA_HEADER.pack(
            MAGIC, VERSION, DATA, 0, self.connection_id, self.send_number)
        packet = header + ChaCha20Poly1305(self.send_key).encrypt(
            _nonce(self.send_number), plaintext, header)
        self.send_number += 1
        return packet


class _Session:
    def __init__(self, connection_id, endpoint, client_public, recv_key, send_key,
                 response, created, packet_rate, packet_burst, byte_rate,
                 byte_burst):
        self.connection_id = connection_id
        self.endpoint = endpoint
        self.client_public = client_public
        self.recv_key = recv_key
        self.send_key = send_key
        self.response = response
        self.pending_key = (endpoint, client_public)
        self.created = created
        self.last_valid = created
        self.active = False
        self.send_number = 0
        self.replay = ReplayWindow()
        self.packet_bucket = _Bucket(packet_rate, packet_burst)
        self.byte_bucket = _Bucket(byte_rate, byte_burst)


class Server:
    def __init__(self, cookie_key=None, private_key_factory=None,
                 connection_id_factory=None, preauth_rate=PREAUTH_RATE,
                 preauth_burst=PREAUTH_BURST, ip_rate=IP_PREAUTH_RATE,
                 ip_burst=IP_PREAUTH_BURST,
                 session_packet_rate=SESSION_PACKET_RATE,
                 session_packet_burst=SESSION_PACKET_BURST,
                 session_byte_rate=SESSION_BYTE_RATE,
                 session_byte_burst=SESSION_BYTE_BURST):
        self.cookie_key = cookie_key or secrets.token_bytes(32)
        self.private_key_factory = private_key_factory or (lambda: secrets.token_bytes(32))
        self.connection_id_factory = connection_id_factory or (
            lambda: int.from_bytes(secrets.token_bytes(8), "little"))
        self.pending = {}
        self.sessions = {}
        self.preauth = _Bucket(preauth_rate, preauth_burst)
        self.ip_rate = ip_rate
        self.ip_burst = ip_burst
        self.ip_buckets = {}
        self.session_limits = (session_packet_rate, session_packet_burst,
                               session_byte_rate, session_byte_burst)

    def _cookie(self, endpoint, client_public, bucket):
        address = ipaddress.ip_address(endpoint[0]).packed
        message = address + struct.pack("<H", endpoint[1]) + client_public + struct.pack("<Q", bucket)
        return _hmac(self.cookie_key, message)[:16]

    def _preauth_take(self, endpoint, amount, now):
        bucket = self.ip_buckets.get(endpoint[0])
        if bucket is None:
            if len(self.ip_buckets) >= MAX_SOURCE_BUCKETS:
                self.ip_buckets.pop(next(iter(self.ip_buckets)))
            bucket = _Bucket(self.ip_rate, self.ip_burst)
            self.ip_buckets[endpoint[0]] = bucket
        self.preauth.refill(now)
        bucket.refill(now)
        if self.preauth.tokens < amount or bucket.tokens < amount:
            return False
        self.preauth.tokens -= amount
        bucket.tokens -= amount
        return True

    def sweep(self, now):
        for key, session in list(self.pending.items()):
            if now - session.created >= PENDING_SECONDS:
                self.pending.pop(key, None)
                self.sessions.pop(session.connection_id, None)
        for connection_id, session in list(self.sessions.items()):
            if session.active and now - session.last_valid >= SESSION_SECONDS:
                self.sessions.pop(connection_id, None)
                self.pending.pop((session.endpoint, session.client_public), None)

    def receive(self, packet, endpoint, now):
        self.sweep(now)
        if not isinstance(packet, bytes) or len(packet) < COMMON.size or len(packet) > MAX_DATAGRAM:
            return None, None, None
        magic, version, kind, reserved = COMMON.unpack_from(packet)
        if magic != MAGIC or version != VERSION or reserved != 0:
            return None, None, None
        if kind == CLIENT_HELLO and len(packet) == 40:
            bucket = int(now // COOKIE_SECONDS)
            cookie = self._cookie(endpoint, packet[8:], bucket)
            response = COMMON.pack(MAGIC, VERSION, COOKIE, 0) + struct.pack("<Q", bucket) + cookie
            if not self._preauth_take(endpoint, len(response), now):
                return None, None, None
            return response, None, None
        if kind == CLIENT_RETRY and len(packet) == 64:
            client_public = packet[8:40]
            bucket = struct.unpack_from("<Q", packet, 40)[0]
            current = int(now // COOKIE_SECONDS)
            if bucket not in (current, current - 1) or not secrets.compare_digest(
                    packet[48:64], self._cookie(endpoint, client_public, bucket)):
                return None, None, None
            key = (endpoint, client_public)
            existing = self.pending.get(key)
            if existing is not None:
                if not self._preauth_take(endpoint, len(existing.response), now):
                    return None, None, None
                return existing.response, None, None
            if len(self.pending) >= MAX_PENDING or len(self.sessions) >= MAX_SESSIONS:
                code = SERVER_BUSY
            elif (sum(item.endpoint[0] == endpoint[0] for item in self.pending.values()) >= MAX_PENDING_PER_IP or
                  sum(item.endpoint[0] == endpoint[0] for item in self.sessions.values()) >= MAX_SESSIONS_PER_IP):
                code = SOURCE_LIMIT
            else:
                code = None
            if code is not None:
                response = COMMON.pack(MAGIC, VERSION, ERROR, 0) + ERROR_CODE.pack(code)
                if not self._preauth_take(endpoint, len(response), now):
                    return None, None, None
                return response, None, None
            if not self._preauth_take(endpoint, 64, now):
                return None, None, None
            connection_id = self.connection_id_factory()
            if not isinstance(connection_id, int) or not 0 < connection_id <= MAX_U64 or connection_id in self.sessions:
                return None, None, None
            try:
                server_private = _private(self.private_key_factory())
                server_public, encrypted_id, recv_key, send_key = _server_state(
                    client_public, server_private, connection_id)
            except ValueError:
                return None, None, None
            response = COMMON.pack(MAGIC, VERSION, SERVER_HELLO, 0) + server_public + encrypted_id
            session = _Session(connection_id, endpoint, client_public, recv_key,
                               send_key, response, now, *self.session_limits)
            self.pending[key] = session
            self.sessions[connection_id] = session
            return response, None, None
        if kind != DATA or len(packet) < 40:
            return None, None, None
        _, _, _, _, connection_id, packet_number = DATA_HEADER.unpack_from(packet)
        session = self.sessions.get(connection_id)
        if (session is None or endpoint[0] != session.endpoint[0] or
                not session.replay.allows(packet_number)):
            return None, None, None
        try:
            plaintext = ChaCha20Poly1305(session.recv_key).decrypt(
                _nonce(packet_number), packet[24:], packet[:24])
        except InvalidTag:
            return None, None, None
        if not 0 < len(plaintext) <= MAX_INNER:
            return None, None, None
        session.replay.mark(packet_number)
        session.packet_bucket.refill(now)
        session.byte_bucket.refill(now)
        if session.packet_bucket.tokens < 1 or session.byte_bucket.tokens < len(packet):
            return None, None, None
        session.packet_bucket.tokens -= 1
        session.byte_bucket.tokens -= len(packet)
        session.endpoint = endpoint
        return None, plaintext, connection_id

    def note_valid(self, connection_id, now):
        session = self.sessions.get(connection_id)
        if session is not None:
            session.active = True
            session.last_valid = now
            self.pending.pop(session.pending_key, None)

    def wrap(self, connection_id, plaintext):
        session = self.sessions.get(connection_id)
        if session is None or not isinstance(plaintext, bytes) or not 0 < len(plaintext) <= MAX_INNER:
            raise ValueError("session or inner datagram")
        if session.send_number > MAX_U64:
            raise OverflowError("packet number exhausted")
        header = DATA_HEADER.pack(
            MAGIC, VERSION, DATA, 0, connection_id, session.send_number)
        packet = header + ChaCha20Poly1305(session.send_key).encrypt(
            _nonce(session.send_number), plaintext, header)
        session.send_number += 1
        return packet, session.endpoint
