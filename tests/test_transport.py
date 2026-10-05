import bbp_relay.transport as v4

def _pair():
    client = v4.Client(private_key=bytes(range(1, 33)))
    server = v4.Server(
        cookie_key=b"cookie" * 8 + b"!!",
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: 0x0102030405060708,
    )
    endpoint = ("192.0.2.10", 40000)
    return v4, client, server, endpoint


def _handshake(client, server, endpoint, now=20.0):
    hello = client.start()
    cookie, plaintext, connection_id = server.receive(hello, endpoint, now)
    assert plaintext is None and connection_id is None
    retry, plaintext = client.receive(cookie)
    assert plaintext is None
    server_hello, plaintext, connection_id = server.receive(retry, endpoint, now)
    assert plaintext is None and connection_id is None
    outbound, plaintext = client.receive(server_hello)
    assert outbound is None and plaintext is None and client.ready


def _error_code(v4, packet):
    assert len(packet) == 12
    magic, version, kind, reserved, code = v4.COMMON.unpack_from(packet) + (
        int.from_bytes(packet[8:], "little"),)
    assert (magic, version, kind, reserved) == (
        v4.MAGIC, v4.VERSION, v4.ERROR, 0)
    return code


def _activate(client, server, endpoint, now=0.0):
    _handshake(client, server, endpoint, now)
    _, plaintext, connection_id = server.receive(client.wrap(b"ok"), endpoint, now)
    assert plaintext == b"ok"
    server.note_valid(connection_id, now)


def test_cookie_is_stateless_and_bound_to_endpoint_and_client_key():
    v4, client, server, endpoint = _pair()
    cookie, plaintext, connection_id = server.receive(client.start(), endpoint, 20.0)

    assert plaintext is None and connection_id is None
    assert not server.sessions and not server.pending

    retry, _ = client.receive(cookie)
    assert server.receive(retry, (endpoint[0], endpoint[1] + 1), 20.0) == (None, None, None)
    assert not server.sessions and not server.pending

    damaged = bytearray(retry)
    damaged[-1] ^= 1
    assert server.receive(bytes(damaged), endpoint, 20.0) == (None, None, None)
    assert not server.sessions and not server.pending

    response, _, _ = server.receive(retry, endpoint, 20.0)
    assert response is not None
    assert len(server.pending) == 1 and len(server.sessions) == 1


def test_noise_nn_encrypts_both_directions_and_rejects_tamper_and_replay():
    _v4, client, server, endpoint = _pair()
    _handshake(client, server, endpoint)
    inner = b"UDSP" + bytes(range(96))

    packet = client.wrap(inner)
    assert inner not in packet
    reply, plaintext, connection_id = server.receive(packet, endpoint, 21.0)
    assert reply is None and plaintext == inner
    assert connection_id == client.connection_id
    server.note_valid(connection_id, 21.0)

    encrypted_reply, destination = server.wrap(connection_id, b"reply")
    assert destination == endpoint
    outbound, plaintext = client.receive(encrypted_reply)
    assert outbound is None and plaintext == b"reply"

    assert server.receive(packet, endpoint, 21.1) == (None, None, None)
    original = client.wrap(b"next")
    tampered = bytearray(original)
    tampered[-1] ^= 1
    assert server.receive(bytes(tampered), endpoint, 21.2) == (None, None, None)
    assert server.receive(original, endpoint, 21.3)[1] == b"next"


def test_replay_window_accepts_out_of_order_once_and_rejects_old_packets():
    _v4, client, server, endpoint = _pair()
    _handshake(client, server, endpoint)
    packets = [client.wrap(bytes([i])) for i in range(70)]

    assert server.receive(packets[2], endpoint, 21.0)[1] == b"\x02"
    assert server.receive(packets[0], endpoint, 21.0)[1] == b"\x00"
    assert server.receive(packets[0], endpoint, 21.0) == (None, None, None)
    assert server.receive(packets[-1], endpoint, 21.0)[1] == b"E"
    assert server.receive(packets[1], endpoint, 21.0) == (None, None, None)


def test_plain_v3_and_expired_cookie_are_silent():
    v4, client, server, endpoint = _pair()
    assert server.receive(b"UDSP" + bytes(28), endpoint, 0.0) == (None, None, None)

    cookie, _, _ = server.receive(client.start(), endpoint, 20.0)
    retry, _ = client.receive(cookie)
    assert server.receive(retry, endpoint, 41.0) == (None, None, None)
    assert not server.sessions


def test_handshake_reply_and_established_session_rate_limits_are_silent():
    endpoint = ("192.0.2.10", 40000)
    client = v4.Client(private_key=bytes(range(1, 33)))
    server = v4.Server(
        cookie_key=b"K" * 32,
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: 1,
        preauth_rate=32,
        preauth_burst=64,
        ip_rate=32,
        ip_burst=64,
        session_packet_rate=1,
        session_packet_burst=1,
        session_byte_rate=4096,
        session_byte_burst=4096,
    )

    cookie, _, _ = server.receive(client.start(), endpoint, 0.0)
    assert cookie is not None
    assert server.receive(client.start(), endpoint, 0.0)[0] is not None
    assert server.receive(client.start(), endpoint, 0.0) == (None, None, None)
    retry, _ = client.receive(cookie)
    server_hello, _, _ = server.receive(retry, endpoint, 2.0)
    assert server_hello is not None
    client.receive(server_hello)

    first = client.wrap(b"one")
    second = client.wrap(b"two")
    assert server.receive(first, endpoint, 2.0)[1] == b"one"
    assert server.receive(second, endpoint, 2.0) == (None, None, None)
    third = client.wrap(b"three")
    assert server.receive(third, endpoint, 3.0)[1] == b"three"


def test_pending_handshakes_are_limited_per_source_ip_and_expire():
    ids = iter(range(1, 10))
    server = v4.Server(
        cookie_key=b"K" * 32,
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: next(ids),
    )

    for index in range(v4.MAX_PENDING_PER_IP + 1):
        client = v4.Client(private_key=bytes([index + 1]) * 32)
        endpoint = ("192.0.2.10", 40000 + index)
        cookie, _, _ = server.receive(client.start(), endpoint, 0.0)
        retry, _ = client.receive(cookie)
        response, _, _ = server.receive(retry, endpoint, 0.0)
        if index < v4.MAX_PENDING_PER_IP:
            assert response is not None
        else:
            assert _error_code(v4, response) == v4.SOURCE_LIMIT

    assert len(server.pending) == v4.MAX_PENDING_PER_IP
    server.sweep(v4.PENDING_SECONDS)
    assert not server.pending and not server.sessions


def test_source_ip_allows_thirty_sessions_then_reports_limit_and_recovers_after_expiry():
    ids = iter(range(1, 40))
    server = v4.Server(
        cookie_key=b"K" * 32,
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: next(ids),
        preauth_rate=10**9,
        preauth_burst=10**9,
        ip_rate=10**9,
        ip_burst=10**9,
    )
    for index in range(30):
        _activate(v4.Client(private_key=bytes([index + 1]) * 32), server,
                  ("192.0.2.10", 40000 + index))

    assert len(server.sessions) == 30

    blocked = v4.Client(private_key=b"Z" * 32)
    endpoint = ("192.0.2.10", 50000)
    cookie = server.receive(blocked.start(), endpoint, 0.0)[0]
    retry = blocked.receive(cookie)[0]
    response = server.receive(retry, endpoint, 0.0)[0]
    assert _error_code(v4, response) == v4.SOURCE_LIMIT
    outbound, plaintext = blocked.receive(response)
    assert outbound is None and plaintext is None
    assert blocked.error_code == v4.SOURCE_LIMIT and not blocked.ready

    server.sweep(v4.SESSION_SECONDS)
    cookie = server.receive(blocked.start(), endpoint, v4.SESSION_SECONDS)[0]
    retry = blocked.receive(cookie)[0]
    assert server.receive(retry, endpoint, v4.SESSION_SECONDS)[0][6] == v4.SERVER_HELLO


def test_client_accepts_only_known_exact_error_in_retry_phase():
    v4, client, server, endpoint = _pair()
    cookie = server.receive(client.start(), endpoint, 20.0)[0]
    client.receive(cookie)
    error = v4.COMMON.pack(v4.MAGIC, v4.VERSION, v4.ERROR, 0) + \
        v4.ERROR_CODE.pack(v4.SERVER_BUSY)

    assert client.receive(error) == (None, None)
    assert client.error_code == v4.SERVER_BUSY and not client.ready

    for damaged in (error[:-1], error + b"\0", error[:8] + v4.ERROR_CODE.pack(99)):
        other = v4.Client(private_key=b"Q" * 32)
        other.phase = "retry"
        assert other.receive(damaged) == (None, None)
        assert other.error_code is None and not other.ready
    early = v4.Client(private_key=b"R" * 32)
    early.start()
    assert early.receive(error) == (None, None)
    assert early.error_code is None


def test_cached_server_hello_precedes_source_limits():
    ids = iter(range(1, 10))
    server = v4.Server(
        cookie_key=b"K" * 32,
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: next(ids),
    )
    cached_retry = cached_hello = None
    for index in range(v4.MAX_PENDING_PER_IP):
        client = v4.Client(private_key=bytes([index + 1]) * 32)
        endpoint = ("192.0.2.10", 40000 + index)
        cookie = server.receive(client.start(), endpoint, 0.0)[0]
        retry = client.receive(cookie)[0]
        response = server.receive(retry, endpoint, 0.0)[0]
        if index == 0:
            cached_retry, cached_hello = retry, response

    assert server.receive(cached_retry, ("192.0.2.10", 40000), 0.0)[0] == cached_hello


def test_limit_error_is_silent_when_preauth_send_budget_is_empty():
    ids = iter(range(1, 10))
    server = v4.Server(
        cookie_key=b"K" * 32,
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: next(ids),
    )
    for index in range(v4.MAX_PENDING_PER_IP):
        client = v4.Client(private_key=bytes([index + 1]) * 32)
        endpoint = ("192.0.2.10", 40000 + index)
        cookie = server.receive(client.start(), endpoint, 0.0)[0]
        retry = client.receive(cookie)[0]
        assert server.receive(retry, endpoint, 0.0)[0] is not None
    blocked = v4.Client(private_key=b"Z" * 32)
    endpoint = ("192.0.2.10", 50000)
    cookie = server.receive(blocked.start(), endpoint, 0.0)[0]
    retry = blocked.receive(cookie)[0]
    server.preauth.tokens = 0
    server.ip_buckets[endpoint[0]].tokens = 0
    assert server.receive(retry, endpoint, 0.0) == (None, None, None)


def test_valid_rebind_before_activation_does_not_expire_as_pending():
    _v4, client, server, endpoint = _pair()
    _handshake(client, server, endpoint)
    rebound = (endpoint[0], endpoint[1] + 1)
    _, plaintext, connection_id = server.receive(client.wrap(b"valid"), rebound, 21.0)
    assert plaintext == b"valid"
    server.note_valid(connection_id, 21.0)

    server.sweep(27.0)
    assert connection_id in server.sessions
    assert not server.pending


def test_session_allows_port_rebind_but_not_source_ip_change():
    _v4, client, server, endpoint = _pair()
    _handshake(client, server, endpoint)
    packet = client.wrap(b"valid")

    assert server.receive(packet, ("198.51.100.20", endpoint[1]), 21.0) == (
        None, None, None)
    rebound = (endpoint[0], endpoint[1] + 1)
    assert server.receive(packet, rebound, 21.0)[1] == b"valid"


def test_source_bucket_map_is_bounded():
    server = v4.Server(
        cookie_key=b"K" * 32,
        preauth_rate=10**9,
        preauth_burst=10**9,
        ip_rate=10**9,
        ip_burst=10**9,
    )
    for index in range(v4.MAX_SOURCE_BUCKETS + 20):
        endpoint = (f"198.51.{index // 250}.{index % 250 + 1}", 40000)
        client = v4.Client(private_key=bytes([index % 250 + 1]) * 32)
        assert server.receive(client.start(), endpoint, 0.0)[0] is not None
    assert len(server.ip_buckets) == v4.MAX_SOURCE_BUCKETS


def test_total_secure_sessions_are_bounded():
    ids = iter(range(1, v4.MAX_SESSIONS + 2))
    server = v4.Server(
        cookie_key=b"K" * 32,
        private_key_factory=lambda: bytes(range(33, 65)),
        connection_id_factory=lambda: next(ids),
        preauth_rate=10**9,
        preauth_burst=10**9,
        ip_rate=10**9,
        ip_burst=10**9,
    )
    for index in range(v4.MAX_SESSIONS + 1):
        client = v4.Client(private_key=bytes([index + 1]) * 32)
        endpoint = (f"198.51.100.{index + 1}", 40000)
        cookie = server.receive(client.start(), endpoint, 0.0)[0]
        retry = client.receive(cookie)[0]
        response = server.receive(retry, endpoint, 0.0)[0]
        if index < v4.MAX_SESSIONS:
            assert response is not None
            client.receive(response)
            _, plaintext, connection_id = server.receive(client.wrap(b"ok"), endpoint, 0.0)
            assert plaintext == b"ok"
            server.note_valid(connection_id, 0.0)
        else:
            assert _error_code(v4, response) == v4.SERVER_BUSY
    assert len(server.sessions) == v4.MAX_SESSIONS
