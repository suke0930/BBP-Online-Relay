#!/usr/bin/env python3
"""Read-only capture of decrypted BBP v3 datagrams."""

import argparse
import errno
import hashlib
import os
import socket
import stat
import struct
import sys
import time


RECORD_MAGIC = b"BBPC"
RECORD_VERSION = 1
INBOUND = 1
OUTBOUND = 2
MAX_PAYLOAD = 1200
RECORD_HEADER = struct.Struct("<4sBBHQQQ4sHH")
MAX_U64 = (1 << 64) - 1
RELAY_ADDRESS = "192.0.2.254"
RELAY_PORT = 24873


def _u64(value, name):
    if not isinstance(value, int) or not 0 <= value <= MAX_U64:
        raise ValueError(f"invalid {name}")
    return value


def _endpoint(endpoint):
    try:
        host, port = endpoint
        packed = socket.inet_pton(socket.AF_INET, host)
    except (OSError, TypeError, ValueError):
        raise ValueError("invalid IPv4 endpoint") from None
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("invalid UDP port")
    return packed, port


def encode_record(direction, sequence, timestamp_ns, connection_id, endpoint,
                  payload):
    if direction not in (INBOUND, OUTBOUND):
        raise ValueError("invalid direction")
    if not isinstance(payload, bytes) or not 0 < len(payload) <= MAX_PAYLOAD:
        raise ValueError("invalid payload")
    packed_ip, port = _endpoint(endpoint)
    return RECORD_HEADER.pack(
        RECORD_MAGIC,
        RECORD_VERSION,
        direction,
        0,
        _u64(sequence, "sequence"),
        _u64(timestamp_ns, "timestamp"),
        _u64(connection_id, "connection ID"),
        packed_ip,
        port,
        len(payload),
    ) + payload


def decode_record(raw):
    if not isinstance(raw, bytes) or len(raw) < RECORD_HEADER.size:
        raise ValueError("truncated capture record")
    (magic, version, direction, reserved, sequence, timestamp_ns,
     connection_id, packed_ip, port, payload_length) = RECORD_HEADER.unpack_from(raw)
    if (magic != RECORD_MAGIC or version != RECORD_VERSION or reserved != 0 or
            direction not in (INBOUND, OUTBOUND) or payload_length == 0 or
            payload_length > MAX_PAYLOAD or
            len(raw) != RECORD_HEADER.size + payload_length):
        raise ValueError("invalid capture record")
    return {
        "direction": direction,
        "sequence": sequence,
        "timestamp_ns": timestamp_ns,
        "connection_id": connection_id,
        "endpoint": (socket.inet_ntop(socket.AF_INET, packed_ip), port),
        "payload": raw[RECORD_HEADER.size:],
    }


def ipv4_checksum(header):
    if len(header) % 2:
        header += b"\0"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def synthetic_packet(record):
    client_ip, client_port = record["endpoint"]
    if record["direction"] == INBOUND:
        source_ip, destination_ip = client_ip, RELAY_ADDRESS
        source_port, destination_port = client_port, RELAY_PORT
    elif record["direction"] == OUTBOUND:
        source_ip, destination_ip = RELAY_ADDRESS, client_ip
        source_port, destination_port = RELAY_PORT, client_port
    else:
        raise ValueError("invalid direction")
    payload = record["payload"]
    udp = struct.pack("!HHHH", source_port, destination_port,
                      8 + len(payload), 0) + payload
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(udp), record["sequence"] & 0xffff, 0,
        64, socket.IPPROTO_UDP, 0,
        socket.inet_pton(socket.AF_INET, source_ip),
        socket.inet_pton(socket.AF_INET, destination_ip),
    )
    checksum = ipv4_checksum(header)
    return header[:10] + struct.pack("!H", checksum) + header[12:] + udp


def _pad4(value):
    return value + b"\0" * (-len(value) % 4)


def _option(code, value):
    return struct.pack("<HH", code, len(value)) + _pad4(value)


def _block(block_type, body):
    body = _pad4(body)
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


class PcapngWriter:
    def __init__(self, output):
        self.output = output
        self.size = 0
        self._hash = hashlib.sha256()
        self._emit(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        options = (
            _option(2, b"bbp-v3-decrypted") +
            _option(3, b"BBP relay decrypted synthetic capture; "
                       b"UDP payload is byte-exact inner v3") +
            _option(9, b"\x09") +
            struct.pack("<HH", 0, 0)
        )
        self._emit(_block(1, struct.pack("<HHI", 101, 0, 65535) + options))

    def _emit(self, raw):
        self.output.write(raw)
        self._hash.update(raw)
        self.size += len(raw)

    def write(self, record):
        packet = synthetic_packet(record)
        timestamp = record["timestamp_ns"]
        direction = "in" if record["direction"] == INBOUND else "out"
        comment = (f"direction={direction} sequence={record['sequence']} "
                   f"connection={record['connection_id']:016x}").encode("ascii")
        body = (
            struct.pack("<IIIII", 0, timestamp >> 32, timestamp & 0xffffffff,
                        len(packet), len(packet)) +
            _pad4(packet) + _option(1, comment) + struct.pack("<HH", 0, 0)
        )
        self._emit(_block(6, body))
        self.output.flush()

    @property
    def sha256(self):
        return self._hash.hexdigest()


class CaptureMirror:
    def __init__(self, path=None, clock=time.time_ns):
        self.path = path
        self.clock = clock
        self.sequence = 0
        self.sent = 0
        self.dropped = 0
        self.active = False
        self._socket = None
        if path:
            self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._socket.setblocking(False)

    def emit(self, direction, connection_id, endpoint, payload):
        if self._socket is None:
            return
        sequence = self.sequence
        self.sequence += 1
        try:
            record = encode_record(direction, sequence, self.clock(), connection_id,
                                   endpoint, payload)
            self._socket.sendto(record, self.path)
        except BlockingIOError:
            self.dropped += 1
        except OSError as error:
            if self.active or error.errno not in (errno.ENOENT, errno.ECONNREFUSED):
                self.dropped += 1
            self.active = False
        except (TypeError, ValueError):
            self.dropped += 1
        else:
            self.active = True
            self.sent += 1

    def status(self):
        return {"active": self.active, "sent": self.sent, "dropped": self.dropped}


def _collector_socket(path):
    if os.path.lexists(path):
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            raise ValueError(f"capture socket path is not a socket: {path}")
        raise OSError(errno.EADDRINUSE, "capture socket already exists", path)
    receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        receiver.bind(path)
        os.chmod(path, 0o600)
    except Exception:
        receiver.close()
        raise
    return receiver


def _output(path):
    if path == "-":
        return sys.stdout.buffer, False
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"capture output is not a regular file: {path}")
        os.fchmod(descriptor, 0o600)
        os.ftruncate(descriptor, 0)
    except Exception:
        os.close(descriptor)
        raise
    return os.fdopen(descriptor, "wb"), True


def collect(socket_path, output_path):
    receiver = _collector_socket(socket_path)
    owned_socket = os.lstat(socket_path)
    output = None
    close_output = False
    packets = gaps = invalid = 0
    last_sequence = None
    try:
        output, close_output = _output(output_path)
        writer = PcapngWriter(output)
        try:
            while True:
                try:
                    record = decode_record(receiver.recv(65535))
                except ValueError:
                    invalid += 1
                    continue
                sequence = record["sequence"]
                if last_sequence is not None and sequence > last_sequence + 1:
                    gaps += sequence - last_sequence - 1
                last_sequence = sequence
                writer.write(record)
                packets += 1
        except KeyboardInterrupt:
            pass
        return packets, gaps, invalid, writer.size, writer.sha256
    finally:
        receiver.close()
        try:
            current = os.lstat(socket_path)
            if ((current.st_dev, current.st_ino) ==
                    (owned_socket.st_dev, owned_socket.st_ino)):
                os.unlink(socket_path)
        except FileNotFoundError:
            pass
        if output is not None:
            output.flush()
            if close_output:
                output.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", default="/tmp/bbp-relay-capture.sock")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    packets, gaps, invalid, size, digest = collect(args.socket, args.output)
    print(f"packets={packets} gaps={gaps} invalid={invalid} bytes={size} "
          f"sha256={digest}", file=sys.stderr)


if __name__ == "__main__":
    main()
