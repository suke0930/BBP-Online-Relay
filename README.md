# BBP Online Relay

[English](README.md) | [日本語](README_ja.md)

Relay server for *Daigassou! Band Brothers P* local multiplayer over the internet, used with [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online).

The default preset `bbprelay.f5.si:24873` is ready to use. Run this only if you want your own relay, then add `IPv4:port` under Custom 1–3 in Rosalina "BBP Online".

## Run

Docker Compose:

```sh
docker compose build
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
cp .env.example .env   # set BBP_RELAY_ADMIN_TOKEN_HASH, and BBP_RELAY_BIND_IP=0.0.0.0 to accept remote clients
docker compose up -d
```

Python 3.12+:

```sh
pip install .
export BBP_RELAY_ADMIN_TOKEN_HASH="$(bbp-relay --hash-admin-token)"
bbp-relay
```

- Relay: UDP `24873`
- Admin: `http://127.0.0.1:24874` (user `admin`, password = your token). Plain HTTP; do not expose it.

## Development

```sh
pip install -e '.[dev]'
pytest
```

## Docs

- [Protocol](docs/protocol.md)

## Notice

Unofficial fan project, not affiliated with Nintendo. Contains no Nintendo copyrighted material. [MIT](LICENSE).
