# 中継サーバーの運用

[English](usage.md) | [日本語](usage_ja.md)

自前で中継サーバー（`bbp-relay`）を立ち上げて運用する手順です。3DS側の導入や操作は [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online) を参照してください。

## 起動方法

### Python で起動する場合

Python 3.12 以上が必要です。

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

管理画面の認証に使うトークンとハッシュを生成します。

```sh
python -c 'import secrets; print(secrets.token_urlsafe(32))'
bbp-relay --hash-admin-token
```

生成したハッシュを環境変数に設定して起動します。

```sh
export BBP_RELAY_ADMIN_USER=admin
export BBP_RELAY_ADMIN_TOKEN_HASH='<生成したハッシュ>'
mkdir -p data
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 --ban-file data/bans.json
```

### Docker Compose で起動する場合

```sh
# イメージのビルド
docker compose build

# 設定ファイルの準備
cp .env.example .env

# トークンとハッシュの生成
docker run --rm bbp-online-relay:local python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
```

生成したハッシュを `.env` の `BBP_RELAY_ADMIN_TOKEN_HASH` に設定します。LANや外部から接続を受ける場合は、`.env` の `BBP_RELAY_BIND_IP` を `0.0.0.0` など適切なアドレスに変更してください。

```sh
docker compose up -d
docker compose logs -f relay
```

サービスを停止する場合は `docker compose stop relay` を実行します。

## ネットワークと管理画面

- **中継用 UDP ポート**: 既定では `24873` を使用します。必要に応じてルーターのポート開放やファイアウォールの許可を行ってください。
- **管理画面**: 既定では `http://127.0.0.1:24874`（ローカルホスト限定）で待ち受けます。
  - ユーザー名: `BBP_RELAY_ADMIN_USER`（既定: `admin`）
  - パスワード: 生成した平文トークン
  - 平文HTTP通信のため外部インターネットへ直接公開しないでください。リモートサーバーの場合はVPNやリバースプロキシ、SSHポートフォワーディング等の安全な経路経由でアクセスしてください。

## データとバックアップ

- 部屋情報やセッションはメモリ上にのみ保持され、サーバー再起動時にリセットされます。
- 接続禁止リスト（BANリスト）のみ `--ban-file`（Docker ではボリューム内の `/data/bans.json`）に保存されます。

バックアップおよび復元は、サーバー停止時または競合のない状態でファイルをコピーします。

```sh
# Python版
cp data/bans.json data/bans-backup.json
cp data/bans-backup.json data/bans.json

# Docker版
docker compose cp relay:/data/bans.json ./bans-backup.json
docker compose cp ./bans-backup.json relay:/data/bans.json
```

## オプション機能

### GeoIP（国名表示）

管理画面で接続元IPの国名を表示するには、[DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) などの MMDB データベースを取得して指定します。

- Python版: `python tools/update_geoip.py --destination geoip/dbip-country-lite.mmdb` を実行し、起動引数に `--country-db geoip/dbip-country-lite.mmdb` を指定します。
- Docker版: ホスト側の `./geoip/dbip-country-lite.mmdb` に配置すると、コンテナ起動時に自動で読み込まれます。

### Edge 中継

中継サーバーの手前に配置できる軽量な UDP 転送プログラムです。暗号化パケットをそのまま中継サーバーへ転送します。

```sh
bbp-relay-edge --listen 0.0.0.0:24873 --relay relay.example:24873
```

### パケットキャプチャ（デバッグ用）

プロトコル解析やトラブルシューティング用に、サーバーが復号したパケットを PCAPNG 形式で記録できます。

```sh
# Python版（起動時に --capture-socket /tmp/bbp-relay-capture.sock を指定）
.venv/bin/bbp-relay-capture --socket /tmp/bbp-relay-capture.sock --output capture.pcapng

# Docker Compose版
docker compose exec -T relay bbp-relay-capture --socket /tmp/bbp-relay-capture.sock --output - > capture.pcapng
```

キャプチャファイルには復号後の通信内容が含まれるため、取り扱いには注意してください。保存した `.pcapng` は Wireshark で解析できます。
