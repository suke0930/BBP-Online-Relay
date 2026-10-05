import gzip
import io
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import tools.update_geoip as updater


ROOT = Path(__file__).resolve().parents[1]


class Reader:
    def close(self):
        pass


def test_download_uses_named_user_agent_required_by_db_ip():
    original = updater.urllib.request.urlopen

    def fake(request, timeout):
        assert request.get_header("User-agent") == "bbp-relay-geoip/1.0"
        assert timeout == 60
        return io.BytesIO()

    updater.urllib.request.urlopen = fake
    try:
        updater.download("https://download.db-ip.com/example")
    finally:
        updater.urllib.request.urlopen = original


def test_update_downloads_current_month_and_atomically_replaces_database():
    requested = []
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb") as archive:
        archive.write(b"new mmdb")

    def opener(url):
        requested.append(url)
        return io.BytesIO(compressed.getvalue())

    def verify(path):
        assert Path(path).read_bytes() == b"new mmdb"
        return Reader()

    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory) / "dbip-country-lite.mmdb"
        destination.write_bytes(b"old mmdb")
        updater.update_database(destination, opener=opener, open_database=verify,
                                now=datetime(2026, 9, 14, tzinfo=timezone.utc))
        assert destination.read_bytes() == b"new mmdb"
    assert requested == [
        "https://download.db-ip.com/free/dbip-country-lite-2026-09.mmdb.gz"]


def test_failed_mmdb_verification_preserves_previous_database():
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb") as archive:
        archive.write(b"broken")

    def broken(_path):
        raise ValueError("not an MMDB")

    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory) / "dbip-country-lite.mmdb"
        destination.write_bytes(b"last good")
        try:
            updater.update_database(destination,
                                    opener=lambda _url: io.BytesIO(compressed.getvalue()),
                                    open_database=broken,
                                    now=datetime(2026, 9, 14, tzinfo=timezone.utc))
        except ValueError:
            pass
        else:
            raise AssertionError("invalid database was accepted")
        assert destination.read_bytes() == b"last good"


def test_geoip_cli_help_exits_cleanly():
    process = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "update_geoip.py"), "--help"],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.returncode == 0
    text = process.stdout.decode()
    assert "usage" in text and "--destination" in text
