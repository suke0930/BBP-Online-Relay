# Relay Server Operations Guide

[English](usage.md) | [日本語](usage_ja.md)

This guide explains how to set up and operate a custom `bbp-relay` server. For 3DS client setup and controls, refer to [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online).

## Getting Started

### Running with Python

Python 3.12 or newer is required.

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

Generate a random token and derive its hash for admin dashboard authentication:

```sh
python -c 'import secrets; print(secrets.token_urlsafe(32))'
bbp-relay --hash-admin-token
```

Set the generated hash in your environment and launch the server:

```sh
export BBP_RELAY_ADMIN_USER=admin
export BBP_RELAY_ADMIN_TOKEN_HASH='<generated-hash>'
mkdir -p data
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 --ban-file data/bans.json
```

### Running with Docker Compose

```sh
# Build local image
docker compose build

# Prepare configuration
cp .env.example .env

# Generate token and admin hash
docker run --rm bbp-online-relay:local python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
```

Set the generated hash in `BBP_RELAY_ADMIN_TOKEN_HASH` in `.env`. To accept traffic from your LAN or the internet, set `BBP_RELAY_BIND_IP` in `.env` to `0.0.0.0` or your desired interface address.

```sh
docker compose up -d
docker compose logs -f relay
```

To stop the service, run `docker compose stop relay`.

## Networking and Admin Dashboard

- **Relay UDP Port**: Binds to port `24873` by default. Configure router port forwarding and host firewall rules as needed.
- **Admin Dashboard**: Accessible locally at `http://127.0.0.1:24874` by default.
  - Username: `BBP_RELAY_ADMIN_USER` (defaults to `admin`)
  - Password: The generated plain token
  - The admin interface uses unencrypted HTTP. Do not expose it directly to the public internet. When managing a remote server, access it securely via a VPN, reverse proxy, or SSH port forwarding.

## Data and Backups

- Active rooms and player sessions reside solely in memory and reset whenever the server restarts.
- The ban list persists in the file specified by `--ban-file` (or `/data/bans.json` inside the Docker volume).

Backups and restores can be performed by copying the ban file while the server is stopped or without write contention:

```sh
# Python
cp data/bans.json data/bans-backup.json
cp data/bans-backup.json data/bans.json

# Docker Compose
docker compose cp relay:/data/bans.json ./bans-backup.json
docker compose cp ./bans-backup.json relay:/data/bans.json
```

## Optional Features

### GeoIP Country Display

To display country flags for connected clients on the admin dashboard, download an MMDB database such as [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite).

- Python: Run `python tools/update_geoip.py --destination geoip/dbip-country-lite.mmdb` and pass `--country-db geoip/dbip-country-lite.mmdb` when starting `bbp-relay`.
- Docker Compose: Place the file at `./geoip/dbip-country-lite.mmdb` on the host; the container loads it automatically.

### Edge Forwarder

A lightweight UDP forwarder that can sit in front of the central relay to forward encrypted packets without modifying payloads:

```sh
bbp-relay-edge --listen 0.0.0.0:24873 --relay relay.example:24873
```

### Packet Capture (Debugging)

For protocol analysis and troubleshooting, `bbp-relay-capture` can record decrypted packets in PCAPNG format:

```sh
# Python (launch bbp-relay with --capture-socket /tmp/bbp-relay-capture.sock)
.venv/bin/bbp-relay-capture --socket /tmp/bbp-relay-capture.sock --output capture.pcapng

# Docker Compose
docker compose exec -T relay bbp-relay-capture --socket /tmp/bbp-relay-capture.sock --output - > capture.pcapng
```

Captures contain decrypted gameplay traffic; handle them with care. The resulting `.pcapng` file can be analyzed directly with Wireshark.
