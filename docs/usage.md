# Relay Server Operation Guide

[English](usage.md) | [日本語](usage_ja.md)

This guide is for administrators hosting their own relay server. For 3DS installation and Rosalina menu usage, see [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online). Participating 3DS consoles must configure the same relay server IPv4 address and UDP port.

## Python Deployment

Python 3.12 or newer is required. Clone the repository and install it into a virtual environment under an unprivileged user:

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

Generate a random token for admin Basic authentication. Store the displayed plain token securely (e.g., in a password manager):

```sh
python -c 'import secrets; print(secrets.token_urlsafe(32))'
bbp-relay --hash-admin-token
```

The second command interactively prompts for the token and prints its salted SHA-256 hash. Input is hidden in standard terminals. Avoid piping input in non-terminal environments to prevent credentials from being echoed. Always store the salted hash in environment variables—never the plain token.

Replace `BBP_RELAY_ADMIN_TOKEN_HASH` with the printed hash value. Below is an example of running the server directly in the foreground (press Ctrl-C to stop). For permanent deployments, running under a service manager such as systemd or a container is recommended:

```sh
export BBP_RELAY_ADMIN_USER=admin
export BBP_RELAY_ADMIN_TOKEN_HASH='sha256:<salt-hex>:<digest-hex>'
mkdir -p data
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 \
  --ban-file data/bans.json
```

When run under Python, the application does not automatically load `.env` files. Set environment variables in the launching shell. `BBP_RELAY_ADMIN_USER` defaults to `admin` if omitted. `BBP_RELAY_ADMIN_TOKEN_HASH` is required.

## Networking and Admin Dashboard

The relay server receives UDP traffic from 3DS consoles on port `24873` (`--bind` defaults to `0.0.0.0:24873`). For local LAN play, point 3DS consoles to the server's LAN IPv4 address. For internet play, configure the server's publicly reachable IPv4 address on the 3DS.

If the server is behind a NAT router, configure UDP port forwarding on port `24873` to the server's local IP, and ensure the port is open in your host firewall or cloud security groups. Binding to `0.0.0.0` is standard; the server interface does not require the public IPv4 address to be assigned locally. You can also specify `--public-listener <public-ip>:24873` to show your external address on the admin dashboard.

The admin HTTP interface binds to `127.0.0.1:24874` by default. **Never expose the unencrypted admin HTTP port directly to the internet.** Access it locally on the host machine, or use a secure channel (such as an SSH tunnel, VPN, or a TLS reverse proxy) when managing a remote server.

For example, to access a remote host via SSH port forwarding:

```sh
ssh -N -L 24874:127.0.0.1:24874 remote-user@relay.example
```

Open `http://127.0.0.1:24874` in your browser. The username is `BBP_RELAY_ADMIN_USER`, and the password is the generated plain token. `Relay RTT` measures the round-trip latency between the 3DS and the relay server. `client.id` is a user-configurable identifier on the 3DS and is not used for authentication. You can ban malicious clients by `client.id` or IPv4 address/CIDR from the dashboard.

## Lifecycle, Updates, and Data Persistence

To update, pull the latest code and reinstall into the virtual environment:

```sh
git pull
. .venv/bin/activate
python -m pip install .
```

Active rooms and player sessions reside solely in memory and reset on restart. The ban list persists in the JSON file specified by `--ban-file` (defaults to `bbp-relay-bans.json` in Python, or `/data/bans.json` in Docker). To maintain file integrity, perform backups and restores while avoiding concurrent writes.

### Backup and Restore Example (Python)

Below is an example of creating an atomic backup of `data/bans.json`:

```sh
umask 077
mkdir -p data
if [ -e data/bans.json ] || [ -L data/bans.json ]; then
  cat data/bans.json
else
  printf '[]\n'
fi > data/bans-backup.tmp.json &&
  mv data/bans-backup.tmp.json data/bans-backup.json
```

To restore, stop the server, validate the backup file format, and replace atomically:

```sh
. .venv/bin/activate
umask 077
cat data/bans-backup.json > data/bans-restore.tmp.json &&
  python -c 'from bbp_relay.admin import load_bans; load_bans("data/bans-restore.tmp.json")' &&
  mv data/bans-restore.tmp.json data/bans.json
```

Restart the server using your usual startup method.

---

## Docker Compose

If Docker Engine and Docker Compose are installed, you can run the relay via Compose. Compose automatically loads `.env`. Build the local image first:

```sh
docker build -t bbp-online-relay:local .
```

Create `.env` with restricted permissions:

```sh
umask 077
cp .env.example .env
```

Generate an admin token and its hash using the container:

```sh
docker run --rm bbp-online-relay:local python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
```

Set the generated hash in `BBP_RELAY_ADMIN_TOKEN_HASH` in `.env`. Do not store the plain token in `.env`.

`BBP_RELAY_BIND_IP` specifies the host IPv4 interface for UDP port publishing. The default `127.0.0.1` restricts access to localhost. Use `0.0.0.0` to listen on all interfaces. The admin dashboard is published strictly to host loopback `127.0.0.1:24874`.

Start the service and view logs:

```sh
docker compose up -d
docker compose logs -f relay
```

Pressing Ctrl-C detaches from logs while the service keeps running. Use `docker compose stop relay` to stop. Access the admin dashboard locally or through your preferred secure remote connection.

To update:

```sh
git pull
docker compose up -d --build
```

The ban list is stored inside the named volume `bbp-online-relay-data` at `/data/bans.json`.

### Backup and Restore Example (Docker Compose)

Backup the ban list to host storage:

```sh
umask 077
mkdir -p data
docker compose exec -T relay sh -c '
  if [ -e /data/bans.json ] || [ -L /data/bans.json ]; then
    cat /data/bans.json
  else
    printf "[]\\n"
  fi
' > data/bans-backup.tmp.json &&
  mv data/bans-backup.tmp.json data/bans-backup.json
```

To restore, stop the service, validate format in a temporary container, and restart:

```sh
docker compose stop relay &&
docker compose run --rm -T --no-deps --entrypoint sh relay \
  -c 'umask 077; cat > /data/bans-restore.tmp.json && python3 -c "from bbp_relay.admin import load_bans; load_bans(\"/data/bans-restore.tmp.json\")" && mv /data/bans-restore.tmp.json /data/bans.json' \
  < data/bans-backup.json &&
docker compose start relay
```

---

## Optional Features

### GeoIP Country Display

GeoIP databases are not bundled. Refer to the terms and attribution requirements of [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite).

Under Python, download the current database using the included script and pass `--country-db`:

```sh
. .venv/bin/activate
python tools/update_geoip.py --destination geoip/dbip-country-lite.mmdb
```

```sh
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 \
  --ban-file data/bans.json --country-db geoip/dbip-country-lite.mmdb
```

Under Docker Compose, place the `.mmdb` file on the host directory specified by `BBP_RELAY_GEOIP_DIR` (defaults to `./geoip`). The container mounts this directory read-only to `/geoip` and loads `/geoip/dbip-country-lite.mmdb`. After updating the file, restart the container:

```sh
docker compose restart relay
```

### Edge Forwarder

`bbp-relay-edge` is an optional lightweight UDP forwarder that can sit between 3DS consoles and the central relay. It forwards encrypted UDP datagrams without inspecting or modifying payloads:

```sh
bbp-relay-edge --listen 0.0.0.0:24873 --relay relay.example:24873
```

### Decrypted Traffic Capture (Sensitive)

Traffic captures contain decrypted application data and should be handled with extreme care. Under Python, supply `--capture-socket /tmp/bbp-relay-capture.sock` when launching `bbp-relay`. Run the collector in a separate terminal:

```sh
umask 077
.venv/bin/bbp-relay-capture --socket /tmp/bbp-relay-capture.sock \
  --output private-capture.pcapng
```

Under Docker Compose, the capture socket is enabled by default. Stream capture output to host storage:

```sh
umask 077
docker compose exec -T relay bbp-relay-capture \
  --socket /tmp/bbp-relay-capture.sock --output - > private-capture.pcapng
```

If the capture tool reports `gaps` or the relay status indicates `dropped` packets, some datagrams may have been missed during recording. Captures may contain player names, PIN codes, and in-game packet data. Store capture files only in secure storage (`0600`) and never commit them to version control.

---

## Security and Privacy Model

- **Encrypted Transport**: Traffic between the 3DS and the relay is encrypted using Noise NN (`ChaCha20-Poly1305` / `BLAKE2b`).
- **Relay Decryption**: The relay server decrypts all inner datagrams to route packets between peers. Noise NN does not authenticate server identity. Connect only to operators you trust.
- **Data Minimization**: Room states and player sessions exist only in memory and vanish on restart. Only administrative ban records and optional GeoIP/captures persist to disk.
