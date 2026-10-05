"""Encrypted UDP server and command-line entry point for BBP relay v4."""

import argparse
import getpass
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path

from . import admin as admin_module
from . import protocol
from . import capture as capture_module
from . import transport as transport_module
from . import relay as relay_core


class SecureRelay:
    def __init__(self, app=None, transport=None, capture=None):
        self.app = app or relay_core.Relay()
        self.transport = transport or transport_module.Server()
        self.capture = capture if capture is not None else capture_module.CaptureMirror()
        self.reassembler = protocol.Reassembler()
        self.connection_by_endpoint = {}
        self.fragment_id = 1
        self.app.transport_status = self.transport_status

    def transport_status(self, now=None):
        now = time.monotonic() if now is None else now
        sessions = []
        for session in sorted(self.transport.sessions.values(),
                              key=lambda item: item.created):
            sessions.append({
                "endpoint": {"ip": session.endpoint[0], "port": session.endpoint[1]},
                "active": session.active,
                "created_ago": max(0, now - session.created),
                "last_valid_ago": max(0, now - session.last_valid),
            })
        return {
            "name": "v4",
            "sessions": sessions,
            "session_count": len(self.transport.sessions),
            "active_count": sum(1 for item in self.transport.sessions.values()
                                if item.active),
            "pending_count": len(self.transport.pending),
            "session_limit": transport_module.MAX_SESSIONS,
            "capture": self._capture_status(),
        }

    def _capture_status(self):
        try:
            return self.capture.status()
        except Exception:
            return {"active": False, "sent": 0, "dropped": 0}

    def _capture(self, direction, connection_id, endpoint, inner):
        try:
            self.capture.emit(direction, connection_id, endpoint, inner)
        except Exception:
            pass

    def _associate(self, connection_id, endpoint):
        for old_endpoint, old_id in list(self.connection_by_endpoint.items()):
            if old_id == connection_id and old_endpoint != endpoint:
                self.connection_by_endpoint.pop(old_endpoint, None)
        self.connection_by_endpoint[endpoint] = connection_id

    def _accepted(self, message, endpoint, replies, known_before):
        if message.packet_type in (protocol.PKT_REGISTER, protocol.PKT_PROBE,
                                   protocol.PKT_STATUS_QUERY):
            return bool(replies)
        if message.packet_type == protocol.PKT_UNREGISTER:
            return known_before
        client = self.app.clients.get(message.token)
        pending = self.app.pending_by_token.get(message.token)
        return ((client is not None and client["endpoint"] == endpoint) or
                (pending is not None and pending["endpoint"] == endpoint))

    def encode_replies(self, replies):
        packets = []
        for reply in replies:
            connection_id = self.connection_by_endpoint.get(reply.endpoint)
            if connection_id not in self.transport.sessions:
                continue
            inner_packets = protocol.pack_reply(reply, self.fragment_id)
            for inner in inner_packets:
                try:
                    packet, endpoint = self.transport.wrap(connection_id, inner)
                except (OverflowError, ValueError):
                    break
                self._capture(capture_module.OUTBOUND, connection_id, endpoint, inner)
                packets.append((packet, endpoint))
            if len(inner_packets) > 1:
                self.fragment_id = 1 if self.fragment_id == protocol.MAX_U32 else self.fragment_id + 1
        return packets

    def receive(self, packet, endpoint, now=None):
        now = time.monotonic() if now is None else now
        if not self.app.endpoint_admitted(endpoint):
            return []
        response, inner, connection_id = self.transport.receive(packet, endpoint, now)
        if response is not None:
            return [(response, endpoint)]
        if inner is None:
            return []
        self._capture(capture_module.INBOUND, connection_id, endpoint, inner)
        try:
            message = self.reassembler.push(
                inner, endpoint, now=now, admit=self.app.fragment_admitted)
            if message is None:
                return []
            protocol.decode_body(message.packet_type, message.flags, message.body)
        except ValueError:
            return []
        self._associate(connection_id, endpoint)
        known_before = (message.token in self.app.clients or
                        message.token in self.app.pending_by_token)
        replies = self.app.handle(message.packet_type, message.flags,
                                  message.token, message.body, endpoint, now)
        if self._accepted(message, endpoint, replies, known_before):
            self.transport.note_valid(connection_id, now)
        return self.encode_replies(replies)

    def sweep(self, now=None):
        now = time.monotonic() if now is None else now
        self.transport.sweep(now)
        live = set(self.transport.sessions)
        self.connection_by_endpoint = {
            endpoint: connection_id
            for endpoint, connection_id in self.connection_by_endpoint.items()
            if connection_id in live
        }
        return self.encode_replies(self.app.sweep(now))


def preauth_settings(environ):
    values = []
    for name, default in (("BBP_RELAY_PREAUTH_RATE_BPS", "1024"),
                          ("BBP_RELAY_PREAUTH_BURST_BYTES", "4096")):
        raw = environ.get(name, default)
        if not raw or not raw.isascii() or not raw.isdecimal():
            raise ValueError(name + " must be a positive decimal integer")
        values.append(int(raw))
    if values[0] <= 0 or values[1] < 56:
        raise ValueError("preauth rate must be positive and burst >= 56 bytes")
    return dict(preauth_rate=values[0], preauth_burst=values[1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="0.0.0.0:24873")
    parser.add_argument("--admin-bind", default="127.0.0.1:24874")
    parser.add_argument("--public-listener")
    parser.add_argument("--capture-socket")
    parser.add_argument("--dashboard", default=str(Path(__file__).with_name("dashboard.html")))
    parser.add_argument("--ban-file", default="bbp-relay-bans.json")
    parser.add_argument("--country-db")
    parser.add_argument("--hash-admin-token", action="store_true")
    args = parser.parse_args()
    if args.hash_admin_token:
        print(admin_module.hash_admin_token(getpass.getpass("Admin token: ")))
        return
    settings = preauth_settings(os.environ)
    admin_user = os.environ.get("BBP_RELAY_ADMIN_USER", "admin")
    admin_token_hash = os.environ.get("BBP_RELAY_ADMIN_TOKEN_HASH")
    if admin_token_hash is None:
        raise ValueError("BBP_RELAY_ADMIN_TOKEN_HASH is required")
    bans = admin_module.load_bans(args.ban_file)
    app = relay_core.Relay(**settings, bans=bans,
                         country_lookup=admin_module.load_country_lookup(args.country_db))
    app.listener = args.public_listener or args.bind
    service = SecureRelay(
        app=app, capture=capture_module.CaptureMirror(args.capture_socket))
    host, port = args.bind.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, int(port)))
    sock.settimeout(0.25)
    admin_host, admin_port = args.admin_bind.rsplit(":", 1)
    commands = queue.Queue()
    admin = admin_module.create_admin_server(
        (admin_host, int(admin_port)), Path(args.dashboard).read_bytes(), commands,
        admin_user, admin_token_hash)
    admin_thread = threading.Thread(target=admin.serve_forever, daemon=True)
    admin_thread.start()
    try:
        while True:
            try:
                now = time.monotonic()
                packets = service.sweep(now)
                admin_replies = admin_module.drain_admin_commands(
                    commands, service.app, args.ban_file, now)
                packets.extend(service.encode_replies(admin_replies))
                for data, endpoint in packets:
                    try:
                        sock.sendto(data, endpoint)
                    except OSError:
                        pass
                try:
                    data, endpoint = sock.recvfrom(transport_module.MAX_DATAGRAM + 1)
                    packets = service.receive(data, endpoint, time.monotonic())
                except socket.timeout:
                    packets = []
                for data, endpoint in packets:
                    try:
                        sock.sendto(data, endpoint)
                    except OSError:
                        pass
            except Exception:
                try:
                    print("relay iteration failed:", repr(sys.exc_info()[1]),
                          file=sys.stderr)
                except OSError:
                    pass
                time.sleep(0.05)
    finally:
        admin.shutdown()
        admin.server_close()
        admin_thread.join()
        sock.close()
