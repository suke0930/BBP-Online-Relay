# BBP Online Relay Protocol Specification

[English](protocol.md) | [日本語](protocol_ja.md)

Communication consists of two distinct layers: an outer encrypted v4 transport packet and an inner v3 datagram. All multi-byte integers in headers and structs are little-endian unless specified otherwise. This convention does not apply to opaque game payloads.

Reference implementations are in [`bbp_relay/transport.py`](../bbp_relay/transport.py) (v4 transport) and [`bbp_relay/protocol.py`](../bbp_relay/protocol.py) (v3 protocol).

---

## Outer Layer: v4 Encrypted Transport

The v4 layer establishes session state using the Noise NN handshake pattern and encrypts all subsequent datagrams with ChaCha20-Poly1305. All inner v3 datagrams—including registration, regular multiplayer data, probe requests, and status queries—must be wrapped in v4. Plaintext v3 packets are silently dropped.

### Common Header and Packet Types

Every v4 datagram begins with an 8-byte common header:

| Offset | Length | Field | Value / Description |
|---:|---:|---|---|
| 0 | 4 | `magic` | `0x50534455` (`UDSP` in ASCII) |
| 4 | 2 | `version` | `4` |
| 6 | 1 | `type` | Packet type (1..6) |
| 7 | 1 | `reserved` | `0` |

All packet lengths below include the 8-byte common header:

| `type` | Packet Name | Payload After Common Header | Total Length |
|---:|---|---|---:|
| 1 | `CLIENT_HELLO` | Client ephemeral X25519 public key (32 bytes) | 40 bytes |
| 2 | `COOKIE` | Epoch bucket (8 bytes), cookie (16 bytes) | 32 bytes |
| 3 | `CLIENT_RETRY` | Client public key (32 bytes), epoch bucket (8 bytes), cookie (16 bytes) | 64 bytes |
| 4 | `SERVER_HELLO` | Server ephemeral X25519 public key (32 bytes), encrypted `connection_id` (24 bytes) | 64 bytes |
| 5 | `DATA` | `connection_id` (8 bytes), `packet_number` (8 bytes), ciphertext (1..1200 bytes), AEAD tag (16 bytes) | 41..1240 bytes |
| 6 | `ERROR` | Error code (`u32`): `1=SERVER_BUSY`, `2=SOURCE_LIMIT` | 12 bytes |

The inner v3 datagram is at most 1200 bytes, resulting in outer UDP datagrams of at most 1240 bytes. Datagrams with unknown types, invalid lengths or reserved fields, mismatched versions, or plaintext v3 headers are silently discarded without reply.

### Stateless Cookie Handshake

Cookies are calculated as the first 16 bytes of an HMAC-BLAKE2b keyed by a 32-byte secret generated at server boot. The input concatenates:
1. Source IPv4 address (4 bytes binary)
2. Source UDP port (2 bytes little-endian)
3. Client ephemeral public key (32 bytes)
4. Time interval bucket index (8 bytes little-endian, incrementing every 10 seconds)

The server accepts cookies from the current and immediately preceding 10-second bucket.

Receipt of `CLIENT_HELLO` allocates no session state and executes no X25519 operations. The server creates pending handshake state only upon validating a legitimate `CLIENT_RETRY`. Retransmitted `CLIENT_RETRY` packets matching an existing pending session return the cached `SERVER_HELLO` without counting against source limits.

The handshake pattern is `Noise_NN_25519_ChaChaPoly_BLAKE2b`:

```text
-> e
<- e, ee, encrypted(connection_id)
```

Both parties generate fresh ephemeral keys per connection. `connection_id` is a non-zero 64-bit integer. Following handshake split, independent directional keys are derived for client-to-server and server-to-client transmission.

In `DATA` packets, the 24-byte unencrypted prefix acts as Associated Data (AAD) for ChaCha20-Poly1305. The nonce is `00000000 || packet_number_le64`. The `packet_number` starts at 0 and increments strictly monotonically per direction. A 64-packet anti-replay window rejects duplicate or outdated packets.

Sessions bind to the client's verified source IP. `DATA` packets originating from an unexpected IP are dropped. Packets with valid AEAD authentication tags update the recorded peer UDP port to support NAT rebinding.

### Limits and Timeouts

| Scope / Target | Limit or Timeout |
|---|---:|
| Total session table (`transport.sessions`) | 64 sessions (including pending handshakes) |
| Pending handshake sessions | 64 total, max 4 per source IP, 5.0 s timeout |
| Active connection idle timeout | 20.0 s without valid inner application datagrams |
| Established sessions per source IP | Max 30 sessions |
| Pre-authentication response rate | Global: 1024 B/s (burst 4096 B); Per-IP: 256 B/s (burst 1024 B) |
| Per-session receive rate | 256 packets/s (burst 512); 256 KiB/s (burst 512 KiB) |
| Tracked pre-authentication IP records | Max 256 unique sources |

If session capacity is exhausted, a valid `CLIENT_RETRY` receives `SERVER_BUSY`. If per-IP pending (4) or session (30) limits are reached, `SOURCE_LIMIT` is returned. Both error responses consume pre-authentication rate budget; if exhausted, the server drops the packet silently. Unauthenticated paths never emit a response larger than the incoming request.

Regular `DATA` datagrams are protected with ChaCha20-Poly1305 to prevent passive eavesdropping and detect tampering. The anti-replay window rejects duplicate datagrams. `ERROR` packets are not encrypted or authenticated. Because Noise NN does not perform server authentication, it does not prevent active adversary man-in-the-middle (MITM) attacks.

Client-side cryptography is implemented in [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online). The relay server relies on `cryptography==50.0.1`.

---

## Inner Layer: v3 Protocol

The v3 protocol conveys application commands inside decrypted v4 `DATA` payloads. All datagrams use a 32-byte header.

| Constant | Value |
|---|---:|
| `MAX_DATAGRAM` | 1200 bytes |
| `MAX_LOGICAL_BODY` | 1510 bytes |
| `MAX_FRAGMENTS` | 2 |
| `MAX_REASSEMBLIES` | 8 per (source IP, UDP port, token) tuple |
| `MAX_TOTAL_REASSEMBLIES` | 512 total across server |
| `REASSEMBLY_TIMEOUT` | 1.0 s |
| `CONNECTION_TIMEOUT` | 20.0 s |

### 32-Byte Header Format

The header layout corresponds to Python `struct.Struct("<I H B B 16s I B B H")`:

| Offset | Length | Field | Description |
|---:|---:|---|---|
| 0 | 4 | `magic` | `0x50534455` (`UDSP`) |
| 4 | 2 | `version` | `3` |
| 6 | 1 | `type` | Packet type code (0x01..0x15) |
| 7 | 1 | `flags` | `0x01=UNICAST`, `0x02=BROADCAST` |
| 8 | 16 | `token` | Client session admission token |
| 24 | 4 | `fragment_id` | Fragmentation identifier (0 if unfragmented) |
| 28 | 1 | `fragment_index` | 0-indexed fragment number |
| 29 | 1 | `fragment_count` | Total number of fragments (1 or 2) |
| 30 | 2 | `logical_body_length` | Total reassembled body length |

Payloads up to 1168 bytes (`MAX_FRAGMENT_BODY = 1200 - 32`) require only a single fragment (`fragment_count=1`, `fragment_id=0`). Larger payloads split across two fragments with non-zero `fragment_id`.

### Packet Types

| `type` | Name | `type` | Name |
|---:|---|---:|---|
| `0x01` | `REGISTER` | `0x0C` | `DISCONNECT` |
| `0x02` | `REGISTER_ACK` | `0x0D` | `ERROR` |
| `0x03` | `HEARTBEAT` | `0x0E` | `RETIRE_ACK` |
| `0x04` | `ROOM_CREATE` | `0x0F` | `PATH_CHALLENGE` |
| `0x05` | `ROOM_CREATED` | `0x10` | `PATH_RESPONSE` |
| `0x06` | `ROOM_LIST` | `0x11` | `PROBE` |
| `0x07` | `ROOM_CLOSE` | `0x12` | `PROBE_ACK` |
| `0x08` | `JOIN` | `0x13` | `STATUS_QUERY` |
| `0x09` | `PEER_MAP` | `0x14` | `STATUS_REPLY` |
| `0x0A` | `UDS_DATA` | `0x15` | `UNREGISTER` |
| `0x0B` | `LEAVE` | | |

`REGISTER`, `PROBE`, and `STATUS_QUERY` supply the public admission string `BBP_PROXY_ACCESS` in `token`.

The `REGISTER` (`0x01`) body is 48 bytes formatted as `<16s16sQBBHI`:

| Offset | Length | Field | Description |
|---:|---:|---|---|
| 0 | 16 | `client_id` | Client UUID |
| 16 | 16 | `nonce` | Random connection nonce |
| 32 | 8 | `title_id` | `0x00040000000A0B00` (BBP Title ID) |
| 40 | 1 | `mode` | Matchmaking mode: `0=Channel`, `1=PIN` |
| 41 | 1 | `reserved` | `0` |
| 42 | 2 | `namespace` | Match namespace (`mode=0`: Channel 0..4; `mode=1`: PIN 1..9999) |
| 44 | 4 | `reserved` | `0` |

`REGISTER_ACK` responds with a unique non-zero 128-bit session token in the header and reflects the client's 16-byte `nonce` in the body. Subsequent packets authenticate using this session token.

The `STATUS_QUERY` (`0x13`) carries an 8-byte nonce followed by 12 reserved zero bytes. The `STATUS_REPLY` (`0x14`) body is 20 bytes formatted as `<8sHH5s3x`:

| Offset | Length | Field | Description |
|---:|---:|---|---|
| 0 | 8 | `nonce` | Reflected nonce from `STATUS_QUERY` |
| 8 | 2 | `online` | Total connected clients count (`u16`) |
| 10 | 2 | `in_game` | Clients currently in active rooms (`u16`) |
| 12 | 5 | `recruiting` | Recruiting rooms for Channel 1–5 (`u8` each) |
| 17 | 3 | `reserved` | `0` |

`ERROR` bodies are 24 bytes formatted as `<IB3x16s` (`code:u32`, `request_type:u8`, 3 reserved bytes, and 16-byte request `context`). Error codes: `1=REGISTER_REQUIRED`, `2=SERVER_FULL`, `3=ROOM_LIMIT`, `4=ROOM_NOT_FOUND`, `5=ROOM_FULL`, `6=STALE_ROLE_EPOCH`, `7=INVALID_STATE`, `8=ID_CONFLICT`, `9=INVALID_NAMESPACE`.

### UDS_DATA Packet

The `UDS_DATA` body header is 32 bytes (`<16s H H B B H I I`) followed by the game payload:

| Offset | Length | Field | Description |
|---:|---:|---|---|
| 0 | 16 | `scope` | `room_id` for host; `membership_id` for guest |
| 16 | 2 | `src_node` | Source node ID (1..16) |
| 18 | 2 | `dst_node` | Destination node ID (1..16, or `0xFFFF` for broadcast) |
| 20 | 1 | `channel` | UDS logical communication channel (e.g. 1; distinct from matchmaking Channel 1–5) |
| 21 | 1 | `reserved` | `0` |
| 22 | 2 | `payload_len` | Payload length (max `0x5C6`) |
| 24 | 4 | `checksum` | 32-bit FNV-1a hash over game payload |
| 28 | 4 | `source_generation` | Non-zero session generation number |

`dst_node == 0xFFFF` requires `FLAG_BROADCAST`; individual destinations require `FLAG_UNICAST`. The relay translates `scope` based on each recipient's assigned role (`room_id` for host, `membership_id` for guests) while relaying the inner game payload verbatim. The relay does not modify `src_node`, `dst_node`, `channel`, `source_generation`, or the payload bytes. `reserved` is set to 0, and `payload_len` and `checksum` are recomputed from the payload.

---

## Related Documentation

- Outer transport implementation: [`bbp_relay/transport.py`](../bbp_relay/transport.py)
- Inner protocol implementation: [`bbp_relay/protocol.py`](../bbp_relay/protocol.py)
- Operation Guide: [`usage.md`](usage.md)
- README: [`README.md`](../README.md)
