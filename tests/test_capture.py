import hashlib
import io
import signal
import stat
import struct
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bbp_relay.capture as capture


ROOT = Path(__file__).resolve().parents[1]


def test_capture_record_round_trip_and_validation():
    payload = b"UDSP" + bytes(range(64))
    raw = capture.encode_record(
        capture.INBOUND,
        7,
        123456789,
        0x0102030405060708,
        ("192.0.2.10", 40000),
        payload,
    )
    assert capture.decode_record(raw) == {
        "direction": capture.INBOUND,
        "sequence": 7,
        "timestamp_ns": 123456789,
        "connection_id": 0x0102030405060708,
        "endpoint": ("192.0.2.10", 40000),
        "payload": payload,
    }

    damaged = (
        raw[:-1],
        b"BAD!" + raw[4:],
        raw[:6] + b"\x01\x00" + raw[8:],
    )
    for value in damaged:
        try:
            capture.decode_record(value)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid capture record accepted")

    invalid = (
        (0, 1, 1, 1, ("192.0.2.10", 1), b"x"),
        (capture.INBOUND, -1, 1, 1, ("192.0.2.10", 1), b"x"),
        (capture.INBOUND, 1, 1, 1, ("::1", 1), b"x"),
        (capture.INBOUND, 1, 1, 1, ("192.0.2.10", -1), b"x"),
        (capture.INBOUND, 1, 1, 1, ("192.0.2.10", 65536), b"x"),
        (capture.INBOUND, 1, 1, 1, ("192.0.2.10", 1), b""),
        (capture.INBOUND, 1, 1, 1, ("192.0.2.10", 1), b"x" * 1201),
    )
    for args in invalid:
        try:
            capture.encode_record(*args)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid capture field accepted")


def test_capture_mirror_is_optional_nonblocking_and_reports_drops():
    temporary = tempfile.TemporaryDirectory()
    path = Path(temporary.name) / "capture.sock"
    mirror = capture.CaptureMirror(str(path), clock=lambda: 123456789)

    mirror.emit(capture.INBOUND, 1, ("192.0.2.10", 40000), b"one")
    assert mirror.status() == {"active": False, "sent": 0, "dropped": 0}

    receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        receiver.bind(str(path))
        mirror.emit(capture.OUTBOUND, 1, ("192.0.2.10", 40000), b"two")
        record = capture.decode_record(receiver.recv(2048))
        assert record["payload"] == b"two"
        assert record["sequence"] == 1
        assert mirror.status() == {"active": True, "sent": 1, "dropped": 0}
    finally:
        receiver.close()

    class BlockedSocket:
        def sendto(self, _data, _path):
            raise BlockingIOError

    mirror._socket = BlockedSocket()
    mirror.emit(capture.INBOUND, 1, ("192.0.2.10", 40000), b"three")
    assert mirror.status() == {"active": True, "sent": 1, "dropped": 1}
    temporary.cleanup()


def test_synthetic_packet_preserves_payload_and_direction():
    base = {
        "sequence": 7,
        "timestamp_ns": 123456789,
        "connection_id": 0x0102030405060708,
        "endpoint": ("198.51.100.10", 40000),
        "payload": b"inner-v3",
    }
    for direction, addresses, ports in (
        (capture.INBOUND,
         ("198.51.100.10", "192.0.2.254"), (40000, 24873)),
        (capture.OUTBOUND,
         ("192.0.2.254", "198.51.100.10"), (24873, 40000)),
    ):
        packet = capture.synthetic_packet({**base, "direction": direction})
        assert packet[0] == 0x45 and packet[9] == 17
        assert struct.unpack_from("!H", packet, 2)[0] == len(packet)
        assert socket.inet_ntoa(packet[12:16]) == addresses[0]
        assert socket.inet_ntoa(packet[16:20]) == addresses[1]
        assert struct.unpack_from("!HH", packet, 20) == ports
        assert struct.unpack_from("!H", packet, 24)[0] == 8 + len(base["payload"])
        assert packet[28:] == base["payload"]
        assert capture.ipv4_checksum(packet[:20]) == 0


def test_pcapng_writer_emits_aligned_valid_blocks_and_comment():
    output = io.BytesIO()
    writer = capture.PcapngWriter(output)
    record = {
        "direction": capture.INBOUND,
        "sequence": 7,
        "timestamp_ns": 123456789,
        "connection_id": 0x0102030405060708,
        "endpoint": ("198.51.100.10", 40000),
        "payload": b"inner-v3",
    }
    packet = capture.synthetic_packet(record)
    writer.write(record)
    raw = output.getvalue()

    blocks = []
    offset = 0
    while offset < len(raw):
        block_type, block_length = struct.unpack_from("<II", raw, offset)
        assert block_length % 4 == 0
        assert struct.unpack_from("<I", raw, offset + block_length - 4)[0] == block_length
        blocks.append((block_type, raw[offset:offset + block_length]))
        offset += block_length
    assert offset == len(raw)
    assert [item[0] for item in blocks] == [0x0A0D0D0A, 1, 6]
    assert struct.unpack_from("<I", blocks[0][1], 8)[0] == 0x1A2B3C4D
    assert struct.unpack_from("<H", blocks[1][1], 8)[0] == 101
    assert struct.unpack_from("<I", blocks[1][1], 12)[0] == 65535
    assert b"bbp-v3-decrypted" in blocks[1][1]
    assert b"BBP relay decrypted synthetic capture" in blocks[1][1]

    epb = blocks[2][1]
    captured, original = struct.unpack_from("<II", epb, 20)
    assert captured == original == len(packet)
    packet_offset = 28
    assert epb[packet_offset:packet_offset + captured] == packet
    assert b"direction=in sequence=7 connection=0102030405060708" in epb
    assert writer.size == len(raw)


def _wait_for(path, predicate=lambda _path: True):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if path.exists() and predicate(path):
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {path}")


def _run(*arguments):
    return subprocess.Popen(
        [sys.executable, "-m", "bbp_relay.capture", *arguments],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def test_collector_cli_counts_gaps_secures_output_and_keeps_stdout_binary():
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        socket_path = directory / "capture.sock"
        output_path = directory / "capture.pcapng"
        process = _run("--socket", str(socket_path), "--output", str(output_path))
        _wait_for(socket_path)
        assert stat.S_IMODE(socket_path.stat().st_mode) == 0o600
        sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            for sequence in (7, 9):
                sender.sendto(capture.encode_record(
                    capture.INBOUND, sequence, 123456789 + sequence, 1,
                    ("198.51.100.10", 40000), b"inner-v3"), str(socket_path))
            sender.sendto(b"invalid", str(socket_path))
            _wait_for(output_path, lambda path: path.stat().st_size > 400)
        finally:
            sender.close()
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=3)
        assert process.returncode == 0 and stdout == b""
        raw = output_path.read_bytes()
        assert stat.S_IMODE(output_path.stat().st_mode) == 0o600
        assert stderr.decode().strip() == (
            f"packets=2 gaps=1 invalid=1 bytes={len(raw)} "
            f"sha256={hashlib.sha256(raw).hexdigest()}"
        )
        assert not socket_path.exists()

        stream_socket = directory / "stream.sock"
        process = _run("--socket", str(stream_socket), "--output", "-")
        _wait_for(stream_socket)
        sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sender.sendto(capture.encode_record(
                capture.OUTBOUND, 1, 123456789, 1,
                ("198.51.100.10", 40000), b"inner-v3"), str(stream_socket))
            time.sleep(0.05)
        finally:
            sender.close()
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=3)
        assert process.returncode == 0
        assert stdout.startswith(struct.pack("<I", 0x0A0D0D0A))
        assert b"packets=" not in stdout
        assert stderr.startswith(b"packets=1 gaps=0 invalid=0 bytes=")


def test_collector_refuses_owned_socket_and_output_symlink():
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        socket_path = directory / "capture.sock"
        owner = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        owner.bind(str(socket_path))
        try:
            try:
                capture._collector_socket(str(socket_path))
            except OSError:
                pass
            else:
                raise AssertionError("existing collector socket was replaced")
            sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                sender.sendto(b"still-owned", str(socket_path))
                assert owner.recv(64) == b"still-owned"
            finally:
                sender.close()
        finally:
            owner.close()

        target = directory / "target"
        target.write_bytes(b"keep-me")
        output_link = directory / "capture.pcapng"
        output_link.symlink_to(target)
        try:
            capture._output(str(output_link))
        except OSError:
            pass
        else:
            raise AssertionError("output symlink accepted")
        assert target.read_bytes() == b"keep-me"


def test_capture_cli_help_exits_cleanly():
    process = subprocess.run(
        [sys.executable, "-m", "bbp_relay.capture", "--help"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.returncode == 0
    text = process.stdout.decode()
    assert "usage" in text and "--socket" in text and "--output" in text
