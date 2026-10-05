# BBP Online Relay

[English](README.md) | [日本語](README_ja.md)

『大合奏！バンドブラザーズP』のローカル合奏をインターネット経由で中継するサーバーです。[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online) と組み合わせて使います。

既定プリセット `bbprelay.f5.si:24873` はそのまま使えます。自前で運用する場合のみ本リポジトリを使い、Rosalina「BBP Online」の Custom 1〜3 に `IPv4:ポート` を登録してください。

## 起動

Docker Compose:

```sh
docker compose build
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
cp .env.example .env   # BBP_RELAY_ADMIN_TOKEN_HASH を設定。外部から受けるなら BBP_RELAY_BIND_IP=0.0.0.0
docker compose up -d
```

Python 3.12+:

```sh
pip install .
export BBP_RELAY_ADMIN_TOKEN_HASH="$(bbp-relay --hash-admin-token)"
bbp-relay
```

- 中継: UDP `24873`
- 管理画面: `http://127.0.0.1:24874`（ユーザー `admin`、パスワードはトークン）。平文HTTPなので公開しないこと。

## 開発

```sh
pip install -e '.[dev]'
pytest
```

## ドキュメント

- [通信仕様](docs/protocol_ja.md)

## 注意

非公式のファンプロジェクトで、任天堂とは無関係です。任天堂の著作物は含みません。[MIT](LICENSE)。
