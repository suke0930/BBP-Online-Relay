"""Deployment configuration behavior for compose.yaml.

These tests exercise real `docker compose config` interpolation, not string
layout: what host interface the UDP port publishes to, what gets mounted, and
how rate/token environment values reach the container.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
DUMMY_HASH = "sha256:" + "00" * 16 + ":" + "00" * 32
CONTROLLED = (
    "BBP_RELAY_BIND_IP",
    "BBP_RELAY_ADMIN_USER",
    "BBP_RELAY_ADMIN_TOKEN_HASH",
    "BBP_RELAY_PREAUTH_RATE_BPS",
    "BBP_RELAY_PREAUTH_BURST_BYTES",
    "BBP_RELAY_GEOIP_DIR",
)

pytestmark = pytest.mark.skipif(
    shutil.which("docker") is None, reason="docker compose not available")


def _run_config(*, overrides, empty_file, token_hash=None):
    environment = {key: value for key, value in os.environ.items()}
    for name in CONTROLLED:
        environment.pop(name, None)
    if token_hash is not None:
        environment["BBP_RELAY_ADMIN_TOKEN_HASH"] = token_hash
    for name, value in overrides.items():
        environment[name] = value
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "--env-file", str(empty_file),
         "config", "--format", "json"],
        cwd=str(ROOT), env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)


@pytest.fixture
def empty_env_file(tmp_path):
    path = tmp_path / "empty.env"
    path.write_text("")
    return path


def _service(*, overrides=None, token_hash=DUMMY_HASH, empty_file):
    result = _run_config(overrides=overrides or {}, empty_file=empty_file,
                         token_hash=token_hash)
    assert result.returncode == 0, result.stderr.decode()
    return json.loads(result.stdout)["services"]["relay"]


def test_default_publishes_loopback_only_and_keeps_data_in_named_volume(empty_env_file):
    service = _service(empty_file=empty_env_file)
    ports = {port["protocol"]: port for port in service["ports"]}
    assert ports["udp"]["host_ip"] == "127.0.0.1"
    assert ports["udp"]["target"] == 24873
    assert ports["tcp"]["host_ip"] == "127.0.0.1"
    assert ports["tcp"]["target"] == 24874

    assert service["image"] == "bbp-online-relay:local"
    assert Path(service["build"]["context"]).resolve() == ROOT
    assert service["build"]["dockerfile"] == "Dockerfile"
    assert service["environment"]["BBP_RELAY_PREAUTH_RATE_BPS"] == "1024"
    assert service["environment"]["BBP_RELAY_PREAUTH_BURST_BYTES"] == "4096"
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["tmpfs"] == ["/tmp"]
    assert "container_name" not in service
    assert "network_mode" not in service
    assert "--ban-file" in service["command"] and "/data/bans.json" in service["command"]

    binds = [volume for volume in service["volumes"] if volume["type"] == "bind"]
    assert [volume["target"] for volume in binds] == ["/geoip"]
    assert binds[0]["read_only"] is True
    data = [volume for volume in service["volumes"] if volume["target"] == "/data"]
    assert data == [{"type": "volume", "source": "relay-data", "target": "/data",
                     "volume": {}}]


def test_bind_ip_override_changes_published_udp_bind(empty_env_file):
    service = _service(overrides={"BBP_RELAY_BIND_IP": "0.0.0.0"},
                       empty_file=empty_env_file)
    udp = next(port for port in service["ports"] if port["protocol"] == "udp")
    assert udp["host_ip"] == "0.0.0.0"
    listener = service["command"][service["command"].index("--public-listener") + 1]
    assert listener == "0.0.0.0:24873"


def test_explicitly_empty_rate_is_not_replaced_by_default(empty_env_file):
    service = _service(overrides={"BBP_RELAY_PREAUTH_RATE_BPS": ""},
                       empty_file=empty_env_file)
    assert service["environment"]["BBP_RELAY_PREAUTH_RATE_BPS"] == ""
    assert service["environment"]["BBP_RELAY_PREAUTH_BURST_BYTES"] == "4096"


def test_missing_admin_token_hash_fails_to_configure(empty_env_file):
    result = _run_config(overrides={}, empty_file=empty_env_file, token_hash=None)
    assert result.returncode != 0
    assert b"BBP_RELAY_ADMIN_TOKEN_HASH" in result.stderr
