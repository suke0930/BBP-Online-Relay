# BBP Online Relay

[English](README.md) | [日本語](README_ja.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)

A standalone relay server that enables retail copies of *Daigassou! Band Brothers P* to play local wireless multiplayer ("Play with nearby people") over the internet between Nintendo 3DS consoles running [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online).

```text
3DS A (BBP) ⇄ nwm::UDS ⇄ Luma3DS-BBP-Online ⇄ Encrypted UDP v4 ─┐
                                                             ├─ bbp-relay
3DS B (BBP) ⇄ nwm::UDS ⇄ Luma3DS-BBP-Online ⇄ Encrypted UDP v4 ─┘
```

Participating 3DS consoles connect to the same relay server. Luma3DS-BBP-Online passes the console's local UDS traffic over UDP, and `bbp-relay` in this repository decrypts the traffic and forwards the multiplayer packets to peer consoles. The relay server does not interpret or store gameplay contents, nor does it host or distribute sound fonts or music data.

This project is intended strictly for local wireless multiplayer of retail copies of BBP. It does not revive official Nintendo Network services, nor does it support Download Play, Azahar, or automated bots.

---

## Relay Servers

- **Official Server (Default Preset)**
  - Luma3DS-BBP-Online comes preconfigured with the default preset pointing to `bbprelay.f5.si:24873`. Players can connect and play immediately without setting up their own server.
- **Custom / Self-Hosted Relay**
  - If you want to host your own relay or maintain a private community server, you can run this repository on your own machine or VPS.
  - Players can register your server's address (`IPv4:port`) under Custom 1–3 in the Rosalina "BBP Online" menu on their 3DS.

## Prerequisites

### For Players (3DS)
Each participating 3DS console requires custom firmware with Luma3DS-BBP-Online installed, and a retail copy of *Daigassou! Band Brothers P* updated to [Ver. 2.1](https://www.nintendo.co.jp/3ds/anej/update/index.html).

For installation instructions and Rosalina menu usage, see [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online).

### For Server Hosts
- Python 3.12+ or Docker / Docker Compose
- A network environment reachable over UDP (default port: `24873`)

---

## Quick Start (Hosting)

For detailed deployment options, admin dashboard usage, and backup/restore procedures, see the [Operation Guide](docs/usage.md).

### Using Docker Compose

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay

# Prepare configuration
umask 077
cp .env.example .env

# Generate admin token hash (paste into BBP_RELAY_ADMIN_TOKEN_HASH in .env)
docker compose run --rm -it relay bbp-relay --hash-admin-token

# Start the service
docker compose up -d
docker compose logs -f relay
```

### Using Python directly

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay

python3 -m venv .venv
. .venv/bin/activate
pip install .

# Generate admin token hash
bbp-relay --hash-admin-token

# Set environment variable and run
export BBP_RELAY_ADMIN_TOKEN_HASH='<generated_hash>'
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874
```

---

## Development

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
python -m build
```

---

## Documentation

- [Operation Guide](docs/usage.md)
- [Protocol Specification](docs/protocol.md)
- [License](LICENSE)

---

## Copyright

- This software lets people who purchased and own the game continue playing together after the official online services ended.
- This project is an unofficial, fan-made open-source project and is not affiliated with Nintendo Co., Ltd.
- This repository does not contain or distribute Nintendo's copyrighted materials, such as game ROMs, update data, assets or official binaries.

## Licensing

This software is licensed under the MIT License. See [`LICENSE`](LICENSE) for details.

## Special Thanks

AI tools including GPT and DeepSeek were used in the development of this project.

- **[Nintendo](https://www.nintendo.com/)**: Nintendo and the developers of *Daigassou! Band Brothers P*.
- **[Luma3DS](https://github.com/LumaTeam/Luma3DS)**: The Luma3DS developers and contributors for the custom firmware base.
- **[DDNS Now (f5.si)](https://ddns.kuku.lu/)**: For providing the free dynamic DNS domain used in the default preset.
