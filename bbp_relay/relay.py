"""Single-threaded state owner for the BBP relay."""

import ipaddress
import secrets
import struct
import time
import uuid

from .protocol import (
    ADMISSION_MARKER,
    BASE_TITLE_ID,
    CONNECTION_TIMEOUT,
    ERR_ID_CONFLICT,
    ERR_INVALID_NAMESPACE,
    ERR_INVALID_STATE,
    ERR_ROOM_FULL,
    ERR_ROOM_LIMIT,
    ERR_ROOM_NOT_FOUND,
    ERR_SERVER_FULL,
    ERR_STALE_ROLE_EPOCH,
    HEADER_SIZE,
    MAP_RETRY_DELAYS,
    MAX_CLIENTS,
    MAX_PENDING,
    MAX_PIN_SOURCES,
    MAX_ROOMS,
    MAX_U32,
    MAX_U64,
    PHASE_A_WLAN_COMM_ID,
    PHASE_B_WLAN_COMM_ID,
    PIN_ATTEMPT_LIMIT,
    PIN_ATTEMPT_WINDOW,
    PKT_DISCONNECT,
    PKT_ERROR,
    PKT_HEARTBEAT,
    PKT_JOIN,
    PKT_LEAVE,
    PKT_PATH_CHALLENGE,
    PKT_PATH_RESPONSE,
    PKT_PEER_MAP,
    PKT_PROBE,
    PKT_PROBE_ACK,
    PKT_REGISTER,
    PKT_REGISTER_ACK,
    PKT_RETIRE_ACK,
    PKT_ROOM_CLOSE,
    PKT_ROOM_CREATE,
    PKT_ROOM_CREATED,
    PKT_ROOM_LIST,
    PKT_STATUS_QUERY,
    PKT_STATUS_REPLY,
    PKT_UDS_DATA,
    PKT_UNREGISTER,
    RTT_PROBE_INTERVAL,
    RTT_PROBE_TIMEOUT,
    RTT_STALE_AFTER,
    Reply,
    UDS_DATA,
    decode_body,
    fnv1a32,
)

def _scope_fields(match):
    mode, value = match
    if mode == 1:
        return {"channel": None, "pin": value}
    return {"channel": value + 1, "pin": None}

class Relay:
    """Small single-threaded state owner; socket I/O stays in main()."""

    def __init__(self, token_factory=None, challenge_factory=None,
                 preauth_rate=1024, preauth_burst=4096, bans=(), country_lookup=None):
        if preauth_rate <= 0 or preauth_burst < HEADER_SIZE + 24:
            raise ValueError("preauth rate must be positive and burst >= 56 bytes")
        self.token_factory = token_factory or (lambda: secrets.token_bytes(16))
        self.challenge_factory = challenge_factory or (lambda: secrets.token_bytes(16))
        self.pending = {}
        self.pending_by_token = {}
        self.clients = {}
        self.rooms = {}
        self.list_version = 1
        self.challenges = {}
        self.rtt_probes = {}
        self.now = 0.0
        self.started = time.monotonic()
        self.preauth_rate = preauth_rate
        self.preauth_burst = preauth_burst
        self.preauth_bytes = float(preauth_burst)
        self.preauth_updated = None
        self.pin_attempts = {}
        self.pin_rate_limited = 0
        self.bans = list(bans)
        self.country_lookup = country_lookup
        self.country_cache = {}

    def _country(self, address):
        if not ipaddress.ip_address(address).is_global or self.country_lookup is None:
            return None
        if address not in self.country_cache:
            try:
                code = self.country_lookup(address)
                code = code.upper() if isinstance(code, str) else None
                self.country_cache[address] = (code if code is not None and len(code) == 2 and
                                               code.isascii() and code.isalpha() else None)
            except Exception:
                self.country_cache[address] = None
        return self.country_cache[address]

    def _preauth_take(self, body_length, now):
        if self.preauth_updated is not None:
            self.preauth_bytes = min(self.preauth_burst, self.preauth_bytes +
                max(0, now - self.preauth_updated) * self.preauth_rate)
        self.preauth_updated = now
        cost = HEADER_SIZE + body_length
        if self.preauth_bytes < cost:
            return False
        self.preauth_bytes -= cost
        return True

    def _registration_error(self, endpoint, code, nonce, now):
        if not self._preauth_take(24, now):
            return []
        return [self._reply(endpoint, PKT_ERROR, ADMISSION_MARKER,
                           struct.pack("<IB3x16s", code, PKT_REGISTER, nonce))]

    def _private_pin_admitted(self, address, pin, now):
        if address not in self.pin_attempts and len(self.pin_attempts) >= MAX_PIN_SOURCES:
            oldest = min(self.pin_attempts,
                         key=lambda value: self.pin_attempts[value]["last_seen"])
            self.pin_attempts.pop(oldest)
        source = self.pin_attempts.setdefault(address, {"last_seen": now, "pins": {}})
        source["pins"] = {value: first_seen for value, first_seen in source["pins"].items()
                          if first_seen > now - PIN_ATTEMPT_WINDOW}
        source["last_seen"] = now
        if pin in source["pins"]:
            return True
        if len(source["pins"]) >= PIN_ATTEMPT_LIMIT:
            self.pin_rate_limited += 1
            return False
        source["pins"][pin] = now
        return True

    def _status_body(self, nonce, now):
        alive = {token for token, client in self.clients.items()
                 if now - client["last_seen"] < CONNECTION_TIMEOUT}
        in_game = 0
        counts = [0] * 5
        for room in self.rooms.values():
            if room["host_token"] not in alive:
                continue
            members = set(room["members"]) & alive
            if room["match"][0] != 0:
                continue
            phase = self._room_phase(room)
            if phase == "Phase B":
                in_game += 1
            elif phase == "Phase A" and len(members) + 1 < room["max_nodes"]:
                counts[room["match"][1]] += 1
        return nonce + struct.pack("<HH5B3x", len(alive), in_game, *counts)

    @staticmethod
    def _room_phase(room):
        wlan_comm_id = struct.unpack_from(">I", room["network"], 0x10)[0]
        if wlan_comm_id == PHASE_A_WLAN_COMM_ID:
            return "Phase A"
        if wlan_comm_id == PHASE_B_WLAN_COMM_ID:
            return "Phase B"
        return "Unknown"

    def _drop_pending(self, pending):
        key = (pending["client_id"], pending["nonce"], pending["endpoint"], pending["match"])
        self.pending.pop(key, None)
        self.pending_by_token.pop(pending["token"], None)

    def _unregister(self, token, endpoint, now):
        client = self.clients.get(token)
        if client is not None and client["endpoint"] == endpoint:
            replies = self._retire_role(client, 0, now)
            self.clients.pop(token, None)
            self.challenges.pop(token, None)
            self.rtt_probes.pop(token, None)
            return [r for r in replies if r.token != token and r.token in self.clients]
        pending = self.pending_by_token.get(token)
        if pending is not None and pending["endpoint"] == endpoint:
            self._drop_pending(pending)
        return []

    @staticmethod
    def _reply(endpoint, packet_type, token, body, flags=0):
        return Reply(endpoint, packet_type, flags, token, body)

    def fragment_admitted(self, fragment, endpoint):
        if not self.endpoint_admitted(endpoint):
            return False
        client = self.clients.get(fragment.token)
        return client is not None and client["endpoint"] == endpoint

    def endpoint_admitted(self, endpoint):
        address = ipaddress.ip_address(endpoint[0])
        return not any(ban["kind"] == "ip" and
                       address in ipaddress.ip_network(ban["value"])
                       for ban in self.bans)

    def client_id_admitted(self, client_id):
        value = str(uuid.UUID(bytes=client_id))
        return not any(ban["kind"] == "client_id" and ban["value"] == value
                       for ban in self.bans)

    def _error(self, client, code, request_type, context=bytes(16)):
        body = struct.pack("<IB3x16s", code, request_type, context)
        return self._reply(client["endpoint"], PKT_ERROR, client["token"], body)

    def _disconnect(self, client):
        scope, reason = client["disconnect"]
        return self._reply(client["endpoint"], PKT_DISCONNECT, client["token"],
                           struct.pack("<16sI4s", scope, reason, bytes(4)))

    def _fresh_token(self):
        for _ in range(8):
            token = self.token_factory()
            if len(token) == 16 and token not in (bytes(16), ADMISSION_MARKER) and token not in self.clients and token not in self.pending_by_token:
                return token
        return None

    def _room_list_body(self, match):
        entries = []
        for room_id, room in sorted(self.rooms.items()):
            if room["match"] == match and len(room["members"]) + 1 < room["max_nodes"]:
                entries.append(room_id + room["network"] + room["host_node"])
        return struct.pack("<QB7s", self.list_version, len(entries), bytes(7)) + b"".join(entries)

    def _room_list_reply(self, client):
        return self._reply(client["endpoint"], PKT_ROOM_LIST, client["token"], self._room_list_body(client["match"]))

    def _room_list_replies(self):
        return [self._room_list_reply(client) for client in self.clients.values()
                if client["state"] in ("idle", "retired") and
                client.get("disconnect") is None]

    def _bump_list_version(self):
        if self.list_version == MAX_U64:
            return False
        self.list_version += 1
        return True

    def _reset_connections(self):
        self.pending.clear()
        self.pending_by_token.clear()
        self.clients.clear()
        self.rooms.clear()
        self.challenges.clear()
        self.rtt_probes.clear()
        self.list_version = 1

    def _retire_role(self, client, reason=0, now=None):
        now = self.now if now is None else now
        replies = []
        changed = client.get("role") in ("host", "guest")
        if changed and self.list_version == MAX_U64:
            self._reset_connections()
            return replies
        if client.get("role") == "host":
            room = self.rooms.pop(client["scope"], None)
            if room is not None:
                self._bump_list_version()
                for token in list(room["members"]):
                    guest = self.clients.get(token)
                    if guest is not None:
                        guest["disconnect"] = (guest["scope"], reason)
                        guest["retire_type"] = PKT_LEAVE
                        guest["state"] = "retired"
                        guest["role"] = None
                        replies.append(self._disconnect(guest))
        elif client.get("role") == "guest":
            room = self.rooms.get(client.get("room_id"))
            if room is not None and room["members"].pop(client["token"], None) is not None:
                if room["roster"] == MAX_U32:
                    host = self.clients.get(room["host_token"])
                    if host is not None:
                        replies.extend(self._retire_role(host, 1, now))
                else:
                    room["roster"] += 1
                    self._bump_list_version()
                    replies.extend(self._peer_map_replies(room, now))
        client["role"] = None
        client["state"] = "retired"
        if changed:
            replies.extend(self._room_list_replies())
        return replies

    def admin_status(self, now):
        clients = []
        for client in sorted(self.clients.values(), key=lambda item: item["client_id"]):
            role = client.get("role")
            node = 1 if role == "host" else client.get("node") if role == "guest" else None
            room_id = client["scope"] if role == "host" else client.get("room_id")
            room = self.rooms.get(room_id) if role in ("host", "guest") else None
            clients.append({
                "client_id": str(uuid.UUID(bytes=client["client_id"])),
                "endpoint": {"ip": client["endpoint"][0], "port": client["endpoint"][1]},
                **_scope_fields(client["match"]),
                "state": client["state"],
                "role": role,
                "node": node,
                "phase": self._room_phase(room) if room is not None else "Idle",
                "rtt_ms": (client["rtt_ms"] if client["rtt_at"] is not None and
                           now - client["rtt_at"] <= RTT_STALE_AFTER else None),
                "country": client["country"],
                "room_id": ((client["scope"] if role == "host" else client["room_id"]).hex()
                            if role in ("host", "guest") else None),
                "last_seen_ago": max(0, now - client["last_seen"]),
            })
        rooms = []
        for room in sorted(self.rooms.values(), key=lambda item: item["room_id"]):
            host = self.clients[room["host_token"]]
            members = [self.clients[token] for token in room["members"]
                       if token in self.clients]
            players = 1 + len(room["members"])
            rooms.append({
                "room_id": room["room_id"].hex(),
                **_scope_fields(room["match"]),
                "host_client_id": str(uuid.UUID(bytes=host["client_id"])),
                "member_client_ids": sorted(str(uuid.UUID(bytes=item["client_id"]))
                                            for item in members),
                "players": players,
                "max_nodes": room["max_nodes"],
                "joinable": players < room["max_nodes"],
                "phase": self._room_phase(room),
                "created_ago": max(0, now - room["created"]),
            })
        return {"uptime": max(0, now - self.started),
                "pin_rate_limited": self.pin_rate_limited,
                "clients": clients, "rooms": rooms}

    def admin_disconnect(self, client_id, reason=2):
        for token, client in list(self.clients.items()):
            if client["client_id"] != client_id:
                continue
            scope = client["scope"]
            replies = [reply for reply in self._retire_role(client, reason)
                       if reply.token != token and reply.token in self.clients]
            replies.insert(0, self._reply(
                client["endpoint"], PKT_DISCONNECT, token,
                struct.pack("<16sI4s", scope, reason, bytes(4))))
            self.clients.pop(token, None)
            self.challenges.pop(token, None)
            self.rtt_probes.pop(token, None)
            return replies
        return None

    def admin_add_ban(self, ban):
        self.bans.append(ban)
        replies = []
        for pending in list(self.pending.values()):
            if ((ban["kind"] == "client_id" and
                 str(uuid.UUID(bytes=pending["client_id"])) == ban["value"]) or
                    (ban["kind"] == "ip" and
                     ipaddress.ip_address(pending["endpoint"][0]) in
                     ipaddress.ip_network(ban["value"]))):
                self._drop_pending(pending)
        for client in list(self.clients.values()):
            if ((ban["kind"] == "client_id" and
                 str(uuid.UUID(bytes=client["client_id"])) == ban["value"]) or
                    (ban["kind"] == "ip" and
                     ipaddress.ip_address(client["endpoint"][0]) in
                     ipaddress.ip_network(ban["value"]))):
                replies.extend(self.admin_disconnect(client["client_id"]) or [])
        return replies

    def admin_delete_ban(self, ban_id):
        for index, ban in enumerate(self.bans):
            if ban["id"] == ban_id:
                self.bans.pop(index)
                return True
        return False

    def sweep(self, now=None):
        now = time.monotonic() if now is None else now
        self.now = now
        replies = []
        for token, client in list(self.clients.items()):
            if now - client["last_seen"] >= CONNECTION_TIMEOUT:
                replies.extend(self._retire_role(client, 1, now))
                self.clients.pop(token, None)
                self.challenges.pop(token, None)
                self.rtt_probes.pop(token, None)
        for token, pending in list(self.rtt_probes.items()):
            if now - pending["sent"] > RTT_PROBE_TIMEOUT:
                self.rtt_probes.pop(token, None)
        self.pending = {key: value for key, value in self.pending.items()
                        if now - value["created"] <= 20.0}
        self.pending_by_token = {value["token"]: value for value in self.pending.values()}
        for client in self.clients.values():
            if client.get("role") in ("host", "guest"):
                room_id = client["scope"] if client["role"] == "host" else client["room_id"]
                room = self.rooms.get(room_id)
                if room is not None:
                    replies.extend(self._peer_map_retry(room, client, now))
            token = client["token"]
            if token not in self.rtt_probes and now >= client["rtt_next"]:
                challenge = self.challenge_factory()
                client["rtt_next"] = now + RTT_PROBE_INTERVAL
                if len(challenge) == 16 and challenge != bytes(16):
                    self.rtt_probes[token] = {
                        "endpoint": client["endpoint"], "challenge": challenge, "sent": now}
                    replies.append(self._reply(client["endpoint"], PKT_PATH_CHALLENGE,
                                               token, challenge))
        return [reply for reply in replies if reply.token in self.clients]

    def _retire_ack(self, client, end_type, epoch, scope):
        body = struct.pack("<B7xQ16s", end_type, epoch, scope)
        return self._reply(client["endpoint"], PKT_RETIRE_ACK, client["token"], body)

    def _peer_map_body(self, room, recipient):
        entries = [(1, 1, room["host_node"])]
        entries.extend((member["node"], member["generation"], member["node_info"])
                       for member in room["members"].values())
        entries.sort()
        scope = room["room_id"] if recipient["role"] == "host" else recipient["scope"]
        local = 1 if recipient["role"] == "host" else recipient["node"]
        fixed = struct.pack("<16s16sHBBI", room["room_id"], scope, local,
                            len(entries), 0, room["roster"])
        return fixed + b"".join(struct.pack("<HHI40s", node, 0, generation, info)
                                for node, generation, info in entries)

    def _peer_map_replies(self, room, now=None, recipients=None):
        now = self.now if now is None else now
        if recipients is None:
            recipients = [self.clients.get(room["host_token"])]
            recipients.extend(self.clients.get(token) for token in room["members"])
        replies = []
        for client in recipients:
            if client is None or client.get("roster_ack", 0) >= room["roster"]:
                continue
            replies.append(self._reply(client["endpoint"], PKT_PEER_MAP,
                                       client["token"],
                                       self._peer_map_body(room, client)))
            client["map_retry_attempt"] = 0
            client["map_next_send"] = now + MAP_RETRY_DELAYS[0]
        return replies

    def _peer_map_retry(self, room, client, now):
        if client.get("roster_ack", 0) >= room["roster"]:
            client["map_retry_attempt"] = 0
            client["map_next_send"] = 0.0
            return []
        if now < client.get("map_next_send", 0.0):
            return []
        attempt = client.get("map_retry_attempt", 0)
        client["map_retry_attempt"] = attempt + 1
        client["map_next_send"] = now + MAP_RETRY_DELAYS[min(attempt + 1, 2)]
        return [self._reply(client["endpoint"], PKT_PEER_MAP, client["token"],
                            self._peer_map_body(room, client))]

    def _saved_outcome(self, client):
        kind, value = client["outcome"]
        if kind == "created":
            return [self._reply(client["endpoint"], PKT_ROOM_CREATED,
                                client["token"], value)]
        if kind == "joined":
            room = self.rooms.get(client["room_id"])
            return self._peer_map_replies(room) if room is not None else []
        return [self._error(client, value, client["acquire_type"], client["scope"])]

    def _acquire_gate(self, client, packet_type, body, epoch, scope):
        latest = client["epoch"]
        if epoch < latest:
            return [self._error(client, ERR_STALE_ROLE_EPOCH, packet_type, scope)], False, []
        if epoch == latest:
            if client["state"] == "retired":
                return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False, []
            if client.get("acquire_type") != packet_type or client.get("acquire_body") != body:
                return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False, []
            return self._saved_outcome(client), True, []
        notices = self._retire_role(client)
        if self.clients.get(client["token"]) is not client:
            return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False, []
        client.update(epoch=epoch, scope=scope, acquire_type=packet_type,
                      acquire_body=body, state="pending", outcome=None,
                      retire_type=None, disconnect=None, roster_ack=0,
                      map_retry_attempt=0, map_next_send=0.0)
        return None, True, notices

    def _handle_register(self, body, endpoint, now):
        if len(body) != 0x30:
            return []
        client_id, nonce, title_id, _caps, reserved = struct.unpack("<16s16sQII", body)
        if client_id == bytes(16) or nonce == bytes(16) or title_id != BASE_TITLE_ID or reserved != 0:
            return []
        if not self.client_id_admitted(client_id):
            return []
        mode, namespace = body[0x28], struct.unpack_from("<H", body, 0x2a)[0]
        if not ((mode == 0 and namespace <= 4) or (mode == 1 and 1 <= namespace <= 9999)):
            return self._registration_error(endpoint, ERR_INVALID_NAMESPACE, nonce, now)
        if mode == 1 and not self._private_pin_admitted(endpoint[0], namespace, now):
            return []
        match = (mode, namespace)
        key = (client_id, nonce, endpoint, match)
        pending = self.pending.get(key)
        if pending is None:
            replacing = any(client["client_id"] == client_id
                            for client in self.clients.values())
            if len(self.pending) >= MAX_PENDING or (len(self.clients) >= MAX_CLIENTS and not replacing):
                return self._registration_error(endpoint, ERR_SERVER_FULL, nonce, now)
            token = self._fresh_token()
            if token is None:
                return []
            if not self._preauth_take(16, now):
                return []
            pending = {"client_id": client_id, "nonce": nonce, "endpoint": endpoint,
                       "token": token, "created": now, "match": match}
            self.pending[key] = pending
            self.pending_by_token[token] = pending
        elif not self._preauth_take(16, now):
            return []
        return [self._reply(endpoint, PKT_REGISTER_ACK, pending["token"], nonce)]

    def _confirm_pending(self, token, endpoint, now):
        pending = self.pending_by_token.get(token)
        if pending is None or pending["endpoint"] != endpoint:
            return None, []
        replacing = sum(client["client_id"] == pending["client_id"]
                        for client in self.clients.values())
        if now - pending["created"] >= CONNECTION_TIMEOUT or len(self.clients) - replacing >= MAX_CLIENTS:
            self._drop_pending(pending)
            return None, []
        notices = []
        for old_token, old in list(self.clients.items()):
            if old["client_id"] == pending["client_id"]:
                notices.extend(self._retire_role(old, 1, now))
                self.clients.pop(old_token, None)
                self.challenges.pop(old_token, None)
                self.rtt_probes.pop(old_token, None)
        client = {"client_id": pending["client_id"], "endpoint": endpoint, "token": token,
                  "match": pending["match"],
                  "last_seen": now, "epoch": 0, "state": "idle", "role": None,
                  "rtt_ms": None, "rtt_at": None, "rtt_next": now + RTT_PROBE_INTERVAL,
                  "country": self._country(endpoint[0]),
                  "scope": bytes(16), "roster_ack": 0,
                  "map_retry_attempt": 0, "map_next_send": 0.0}
        self.clients[token] = client
        self._drop_pending(pending)
        return client, notices

    def _handle_heartbeat(self, token, body, endpoint, now):
        if len(body) != 0x18:
            return []
        scope, roster_ack, reserved = struct.unpack("<16sII", body)
        if reserved != 0:
            return []
        client = self.clients.get(token)
        if client is None:
            client, notices = ((self._confirm_pending(token, endpoint, now)
                                if scope == bytes(16) else (None, [])))
            if client is None:
                return []
        else:
            notices = []
        if client["endpoint"] != endpoint:
            pending = self.challenges.get(token)
            if pending is None or pending["endpoint"] != endpoint or now - pending["created"] > 5.0:
                challenge = self.challenge_factory()
                if len(challenge) != 16 or challenge == bytes(16):
                    return []
                pending = {"endpoint": endpoint, "challenge": challenge, "created": now}
                self.challenges[token] = pending
            return [self._reply(endpoint, PKT_PATH_CHALLENGE, token, pending["challenge"])]
        if client["state"] == "retired" and scope == bytes(16):
            client["last_seen"] = now
            client["roster_ack"] = 0
            return notices + [self._room_list_reply(client)]
        if scope != client.get("scope", bytes(16)):
            return notices
        room = None
        if client.get("role") in ("host", "guest"):
            room_id = client["scope"] if client["role"] == "host" else client["room_id"]
            room = self.rooms.get(room_id)
            if room is not None and roster_ack > room["roster"]:
                return notices
        client["last_seen"] = now
        client["roster_ack"] = max(client.get("roster_ack", 0), roster_ack)
        if client.get("disconnect") is not None:
            return notices + [self._disconnect(client)]
        if client.get("role") in ("host", "guest"):
            if room is None:
                return notices
            retries = self._peer_map_retry(room, client, now)
            return notices + (retries or [self._reply(
                client["endpoint"], PKT_HEARTBEAT, client["token"], body)])
        return notices + [self._room_list_reply(client)]

    def _handle_path_response(self, token, body, endpoint, now):
        client = self.clients.get(token)
        probe = self.rtt_probes.get(token)
        if (client is not None and probe is not None and endpoint == client["endpoint"] and
                endpoint == probe["endpoint"] and now - probe["sent"] <= RTT_PROBE_TIMEOUT and
                body == probe["challenge"]):
            client["rtt_ms"] = round((now - probe["sent"]) * 1000)
            client["rtt_at"] = now
            client["rtt_next"] = now + RTT_PROBE_INTERVAL
            self.rtt_probes.pop(token, None)
            return []
        pending = self.challenges.get(token)
        if (client is None or pending is None or pending["endpoint"] != endpoint or
                now - pending["created"] > 5.0 or body != pending["challenge"]):
            return []
        old_address = client["endpoint"][0]
        client["endpoint"] = endpoint
        client["last_seen"] = now
        self.challenges.pop(token, None)
        self.rtt_probes.pop(token, None)
        client.update(rtt_ms=None, rtt_at=None, rtt_next=now + RTT_PROBE_INTERVAL)
        if endpoint[0] != old_address:
            client["country"] = self._country(endpoint[0])
        return [self._room_list_reply(client)] if client.get("role") is None else []

    def _handle_room_create(self, client, body):
        epoch, room_id = struct.unpack_from("<Q16s", body)
        gated, accepted, notices = self._acquire_gate(
            client, PKT_ROOM_CREATE, body, epoch, room_id)
        if gated is not None:
            return notices + gated, accepted
        if (room_id == bytes(16) or room_id in self.rooms or
                any(member["membership"] == room_id
                    for item in self.rooms.values()
                    for member in item["members"].values())):
            client.update(state="rejected", outcome=("error", ERR_ID_CONFLICT))
            return notices + self._saved_outcome(client), accepted
        if (len(self.rooms) >= MAX_ROOMS or
                sum(room["match"] == client["match"] for room in self.rooms.values()) >= 4):
            client.update(state="rejected", outcome=("error", ERR_ROOM_LIMIT))
            return notices + self._saved_outcome(client), accepted
        if self.list_version == MAX_U64:
            client.update(state="rejected", outcome=("error", ERR_INVALID_STATE))
            return notices + self._saved_outcome(client), accepted
        network, host_node = body[0x18:0x120], body[0x120:0x148]
        max_nodes = network[0x1D]
        if not 2 <= max_nodes <= 16:
            client.update(state="rejected", outcome=("error", ERR_INVALID_STATE))
            return notices + self._saved_outcome(client), accepted
        room = {"room_id": room_id, "host_token": client["token"], "network": network,
                "match": client["match"],
                "host_node": host_node, "max_nodes": max_nodes, "members": {}, "roster": 1,
                "created": self.now}
        self.rooms[room_id] = room
        self._bump_list_version()
        client.update(state="active", role="host", room_id=room_id,
                      outcome=("created", struct.pack("<Q16s", epoch, room_id)))
        return notices + self._saved_outcome(client) + self._room_list_replies(), accepted

    def _handle_join(self, client, body):
        epoch, room_id, membership_id = struct.unpack_from("<Q16s16s", body)
        room = self.rooms.get(room_id)
        if (epoch > client["epoch"] and room is not None and
                room["match"] != client["match"]):
            return [self._error(client, ERR_ROOM_NOT_FOUND, PKT_JOIN, membership_id)], False
        gated, accepted, notices = self._acquire_gate(
            client, PKT_JOIN, body, epoch, membership_id)
        if gated is not None:
            return notices + gated, accepted
        client["room_id"] = room_id
        room = self.rooms.get(room_id)
        if room is None or room["match"] != client["match"]:
            client.update(state="rejected", outcome=("error", ERR_ROOM_NOT_FOUND))
            return notices + self._saved_outcome(client), accepted
        if self.list_version == MAX_U64 or room["roster"] == MAX_U32:
            host = self.clients.get(room["host_token"])
            if room["roster"] == MAX_U32 and host is not None:
                notices.extend(self._retire_role(host, 1))
            client.update(state="rejected", outcome=("error", ERR_INVALID_STATE))
            return notices + self._saved_outcome(client), accepted
        if (membership_id == bytes(16) or membership_id in self.rooms or
                any(member["membership"] == membership_id
                    for item in self.rooms.values()
                    for member in item["members"].values())):
            client.update(state="rejected", outcome=("error", ERR_ID_CONFLICT))
            return notices + self._saved_outcome(client), accepted
        used = {member["node"] for member in room["members"].values()}
        nodes = [node for node in range(2, room["max_nodes"] + 1) if node not in used]
        if not nodes:
            client.update(state="rejected", outcome=("error", ERR_ROOM_FULL))
            return notices + self._saved_outcome(client), accepted
        room["roster"] += 1
        node_info = bytearray(body[0x28:0x50])
        struct.pack_into("<H", node_info, 0x20, nodes[0])
        member = {"membership": membership_id, "node": nodes[0],
                  "generation": room["roster"], "node_info": bytes(node_info)}
        room["members"][client["token"]] = member
        self._bump_list_version()
        client.update(state="active", role="guest", scope=membership_id, node=nodes[0],
                      generation=member["generation"], outcome=("joined", None))
        return (notices + self._peer_map_replies(room) +
                self._room_list_replies()), accepted

    def _handle_retire(self, client, packet_type, body):
        epoch, scope, reason = struct.unpack_from("<Q16sB", body)
        if client.get("role") in ("host", "guest") and self.list_version == MAX_U64:
            return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False
        if epoch > client["epoch"]:
            notices = self._retire_role(client, reason)
            client.update(epoch=epoch, scope=scope, state="retired", acquire_type=None,
                          acquire_body=None, outcome=None, retire_type=packet_type)
            return [self._retire_ack(client, packet_type, epoch, scope)] + notices, True
        if epoch < client["epoch"]:
            return [self._retire_ack(client, packet_type, epoch, scope)], False
        if client.get("scope") != scope:
            return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False
        if client["state"] == "retired":
            if client.get("retire_type") == packet_type:
                return [self._retire_ack(client, packet_type, epoch, scope)], True
            return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False
        expected = (PKT_ROOM_CLOSE if client.get("acquire_type") == PKT_ROOM_CREATE
                    else PKT_LEAVE if client.get("acquire_type") == PKT_JOIN else None)
        if packet_type != expected:
            return [self._error(client, ERR_INVALID_STATE, packet_type, scope)], False
        notices = self._retire_role(client, reason)
        client["retire_type"] = packet_type
        replies = [self._retire_ack(client, packet_type, epoch, scope)]
        replies.extend(notices)
        return replies, True

    def _handle_uds_data(self, client, flags, body):
        try:
            data = decode_body(PKT_UDS_DATA, flags, body)
        except ValueError:
            return None
        if client.get("state") != "active" or client.get("scope") != data["scope"]:
            return None
        if client["role"] == "host":
            room = self.rooms.get(client["scope"])
            valid_source = data["src_node"] == 1 and data["source_generation"] == 1
        else:
            room = self.rooms.get(client["room_id"])
            valid_source = (data["src_node"] == client["node"] and
                            data["source_generation"] == client["generation"])
        if room is None or not valid_source:
            return None
        recipients = [(1, self.clients[room["host_token"]])]
        recipients.extend((member["node"], self.clients[token])
                          for token, member in room["members"].items())
        if (client["role"] == "host" and data["dst_node"] == 0xFFFF and
                data["channel"] == 1):
            recipients.extend((0, idle) for idle in self.clients.values()
                              if idle["state"] in ("idle", "retired") and
                              idle.get("disconnect") is None and
                              idle["match"] == room["match"])
        if data["dst_node"] != 0xFFFF and data["dst_node"] not in {node for node, _ in recipients}:
            return None
        replies = []
        for node, recipient in recipients:
            if recipient["token"] == client["token"]:
                continue
            if data["dst_node"] != 0xFFFF and data["dst_node"] != node:
                continue
            scope = (room["room_id"] if recipient["role"] in ("host", None)
                     else recipient["scope"])
            routed = UDS_DATA.pack(scope, data["src_node"], data["dst_node"], data["channel"],
                                   0, len(data["payload"]), fnv1a32(data["payload"]),
                                   data["source_generation"]) + data["payload"]
            replies.append(self._reply(recipient["endpoint"], PKT_UDS_DATA,
                                       recipient["token"], routed, flags))
        return replies

    def handle(self, packet_type, flags, token, body, endpoint, now=None):
        now = time.monotonic() if now is None else now
        self.now = now
        if not self.endpoint_admitted(endpoint):
            return []
        try:
            decode_body(packet_type, flags, body)
        except ValueError:
            return []
        if packet_type in (PKT_REGISTER, PKT_PROBE, PKT_STATUS_QUERY):
            if token != ADMISSION_MARKER:
                return []
            if packet_type == PKT_REGISTER:
                return self._handle_register(body, endpoint, now)
            if not self._preauth_take(len(body), now):
                return []
            if packet_type == PKT_PROBE:
                return [self._reply(endpoint, PKT_PROBE_ACK, token, body)]
            return [self._reply(endpoint, PKT_STATUS_REPLY, token, self._status_body(body[:8], now))]
        if packet_type == PKT_UNREGISTER:
            return self._unregister(token, endpoint, now)
        if packet_type == PKT_HEARTBEAT and flags == 0:
            return self._handle_heartbeat(token, body, endpoint, now)
        if packet_type == PKT_PATH_RESPONSE and flags == 0:
            if token in self.clients:
                return self._handle_path_response(token, body, endpoint, now)
        client = self.clients.get(token)
        if client is None:
            return []
        if client["endpoint"] != endpoint:
            return []
        if packet_type == PKT_UDS_DATA:
            replies = self._handle_uds_data(client, flags, body)
            if replies is None:
                return []
            client["last_seen"] = now
            return replies
        if packet_type not in (PKT_ROOM_CREATE, PKT_JOIN, PKT_ROOM_CLOSE, PKT_LEAVE):
            return []
        if packet_type == PKT_ROOM_CREATE and flags == 0 and len(body) == 0x148:
            replies, accepted = self._handle_room_create(client, body)
        elif packet_type == PKT_JOIN and flags == 0 and len(body) == 0x50:
            replies, accepted = self._handle_join(client, body)
        elif packet_type in (PKT_ROOM_CLOSE, PKT_LEAVE) and flags == 0 and len(body) == 0x20:
            replies, accepted = self._handle_retire(client, packet_type, body)
        else:
            return []
        if accepted:
            client["last_seen"] = now
        return replies
