# 中継サーバーの運用

[English](usage.md) | [日本語](usage_ja.md)

このガイドは、自分で中継サーバーを用意して運営する人向けです。3DS側の導入やRosalinaメニューの操作は[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online)を参照してください。参加する各3DSで同じ中継サーバーのIPv4アドレスとUDPポートを設定します。

## Pythonでの導入

Python 3.12以上が必要です。リポジトリを取得し、通常ユーザーの権限で仮想環境へインストールして、その環境から起動します。

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

管理画面のBasic認証に使うトークンを生成します。表示されたトークンはパスワード管理ツールなどに安全に保管してください。

```sh
python -c 'import secrets; print(secrets.token_urlsafe(32))'
bbp-relay --hash-admin-token
```

2つ目のコマンドがトークンを対話入力で受け取り、ソルト付きSHA-256ハッシュを表示します。入力は通常、端末に表示されません。端末がない環境では入力が表示される場合があるため、パイプから渡さないでください。環境変数にはハッシュを設定し、平文トークンは保存しないでください。

次の例では、`BBP_RELAY_ADMIN_TOKEN_HASH`の値全体を表示されたハッシュへ置き換えます。以下はフォアグラウンドで直接実行する場合の例です（停止は Ctrl-C）。常時稼働させる本番環境では、systemd などのサービス管理ツールでの常駐化も推奨されます。

```sh
export BBP_RELAY_ADMIN_USER=admin
export BBP_RELAY_ADMIN_TOKEN_HASH='sha256:<salt-hex>:<digest-hex>'
mkdir -p data
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 \
  --ban-file data/bans.json
```

Pythonから起動する場合、アプリケーションは`.env`を読み込みません。起動するシェルに環境変数を設定してください。`BBP_RELAY_ADMIN_USER`は省略時に`admin`です。`BBP_RELAY_ADMIN_TOKEN_HASH`は必須です。

## 通信先と管理画面

中継サーバーはUDPポート`24873`で3DSからの通信を受け付けます。`--bind`の既定値は`0.0.0.0:24873`です。同じLAN内では3DSにサーバーのLAN側IPv4アドレスを設定します。インターネット越しでは、3DSから到達できるサーバーのIPv4アドレスを設定してください。

サーバーがNATルーターの内側にある場合は、ルーターでUDPポート`24873`をサーバーのLANアドレスへ転送します。ホストのファイアウォールやクラウド側の受信ルールでも同ポートを許可してください。サーバーの`--bind`には通常`0.0.0.0`を指定し、外部から接続するときも公開IPv4アドレス自体をサーバーのインターフェースへ割り当てる必要はありません。管理画面の表示用に外部アドレスを指定したい場合は `--public-listener <外部公開IP>:24873` も使用できます。

管理HTTPは`--admin-bind`の既定値どおり`127.0.0.1:24874`で受け付けます。平文HTTPのため、**外部インターネットへ直接公開しないでください**。ローカル環境から直接開くか、リモートサーバーを運用する場合はSSHトンネル、VPN、TLSリバースプロキシ等の安全な経路経由でアクセスしてください。

リモートサーバーへSSHトンネルを使って接続する場合の例:

```sh
ssh -N -L 24874:127.0.0.1:24874 remote-user@relay.example
```

ブラウザーで`http://127.0.0.1:24874`へ接続します。ユーザー名は`BBP_RELAY_ADMIN_USER`、パスワードは生成した平文トークンです。`Relay RTT`は3DSと中継サーバー間の往復時間です。`client.id`は3DS側で変更できる識別子で、認証には使いません。管理画面では`client.id`またはIPv4アドレス・CIDRを接続禁止リストに登録できます。

## 停止、更新、保存データ

更新時は最新コードを取得し、仮想環境へ再インストールして再起動します。

```sh
git pull
. .venv/bin/activate
python -m pip install .
```

部屋と接続状態はプロセス内に保持するため、再起動すると消えます。接続禁止リストは`--ban-file`で指定したJSONファイル（Python版既定: `bbp-relay-bans.json`、Docker版: `/data/bans.json`）に保存されます。データの破損を防ぐため、稼働中の競合書き込みを避け整合性を保ってバックアップ・復元を行ってください。

### 手動バックアップと復元の例（Python版）

以下は`data/bans.json`をアトミックに退避する例です。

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

復元時はサーバーを停止し、一時ファイルへ読み込んで形式を検査した上で安全に置き換えます。

```sh
. .venv/bin/activate
umask 077
cat data/bans-backup.json > data/bans-restore.tmp.json &&
  python -c 'from bbp_relay.admin import load_bans; load_bans("data/bans-restore.tmp.json")' &&
  mv data/bans-restore.tmp.json data/bans.json
```

置き換え後、通常の手順でサーバーを再開します。

## Docker Compose

Docker EngineとDocker Composeが利用できる場合は、Python版の代わりにComposeで起動できます。Composeは`.env`を読み込みます。先にイメージを作ると、イメージ内のコマンドでトークン生成とハッシュ作成を行えます。

```sh
docker build -t bbp-online-relay:local .
```

`.env`を作成し、権限を制限します。

```sh
umask 077
cp .env.example .env
```

次のコマンドでトークンを生成し、保管します。

```sh
docker run --rm bbp-online-relay:local python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

続いて端末からトークンを入力し、ハッシュを作成します。端末がない環境では入力が表示される場合があるため、パイプから渡さないでください。

```sh
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
```

出力されたハッシュを`.env`の`BBP_RELAY_ADMIN_TOKEN_HASH`へ設定します。平文トークンは`.env`に書かないでください。

`BBP_RELAY_BIND_IP`はホスト側でUDPポートを公開するIPv4アドレスです。既定値の`127.0.0.1`ではホスト外から接続できません。LANから接続を受ける場合はホストのLANアドレス、全インターフェースで受ける場合は`0.0.0.0`を指定します。

インターネット越しに使う場合は、ルーターのUDPポート`24873`をホストへ転送し、ホストのファイアウォールやクラウド側の受信ルールでも許可してください。3DSには外部から到達できるIPv4アドレスを設定します。管理HTTPをホスト外へ公開しないでください。Composeはホストの`127.0.0.1:24874`だけで受け付けます。

設定後に起動し、ログを確認します。

```sh
docker compose up -d
docker compose logs -f relay
```

ログ表示をCtrl-Cで終了してもサービスは動き続けます。停止には`docker compose stop relay`を使います。管理画面にはローカル環境から直接接続するか、適切な安全なリモート接続経由でアクセスしてください。

更新時はコードを取得してイメージを作り直します。Composeの名前付きボリュームはそのまま使われます。

```sh
git pull
docker compose up -d --build
```

Docker版でも部屋と接続状態は再起動で消えます。接続禁止リストは名前付きボリューム`bbp-online-relay-data`の`/data/bans.json`に保存されます。

### 手動バックアップと復元の例（Docker版）

以下はホストの`data/`へバックアップを退避する例です。リストが存在しない場合は空の`[]`を出力します。読み込みや転送に失敗した場合は一時ファイルを置き換えず、前回のバックアップを残します。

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

復元前にサービスを停止します。一時コンテナでバックアップの形式を検査し、読み込みが成功した場合だけボリューム内のリストを置き換えます。その後、サービスを起動します。読み込みや検査に失敗した場合、サービスは停止したままです。

```sh
docker compose stop relay &&
docker compose run --rm -T --no-deps --entrypoint sh relay \
  -c 'umask 077; cat > /data/bans-restore.tmp.json && python3 -c "from bbp_relay.admin import load_bans; load_bans(\"/data/bans-restore.tmp.json\")" && mv /data/bans-restore.tmp.json /data/bans.json' \
  < data/bans-backup.json &&
docker compose start relay
```

## 任意機能

### GeoIPの国表示

GeoIPデータベースは同梱しません。[DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite)の利用条件と帰属表示を確認してください。Python版では、仮想環境を有効にして次のコマンドで更新し、起動時に`--country-db`を指定します。更新に失敗した場合は既存データベースを置き換えません。

```sh
. .venv/bin/activate
python tools/update_geoip.py --destination geoip/dbip-country-lite.mmdb
```

```sh
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 \
  --ban-file data/bans.json --country-db geoip/dbip-country-lite.mmdb
```

Docker Composeでは、ホスト上のMMDBを`.env`の`BBP_RELAY_GEOIP_DIR`で指定したディレクトリに置きます。既定のディレクトリは`./geoip`です。コンテナは`/geoip`へ読み取り専用でマウントし、`/geoip/dbip-country-lite.mmdb`を読み込みます。同じ場所のDBを更新した後は`docker compose restart relay`で再読込します。マウント元を変更した場合は`docker compose up -d --force-recreate relay`でコンテナを作り直してください。

### Edge中継

Edgeは、3DSと中継サーバーの間に置く任意のUDP転送プログラムです。中継サーバーとは別の端末またはプロセスで起動します。暗号化されたUDPデータグラムをそのまま転送し、内容の解析や認証はしません。

```sh
bbp-relay-edge --listen 0.0.0.0:24873 --relay relay.example:24873
```

3DSにはEdgeのIPv4アドレスとポート`24873`を設定します。Edgeから中継サーバーのUDPポート`24873`へ到達できるようにし、Edge側のファイアウォールやNAT転送も設定してください。

### 復号後の通信記録

通信記録は機微情報を含むため、必要な場合だけ使ってください。Python版では中継サーバーの起動コマンドに`--capture-socket /tmp/bbp-relay-capture.sock`を追加します。起動後に別の端末で収集ツールを実行します。

```sh
umask 077
.venv/bin/bbp-relay-capture --socket /tmp/bbp-relay-capture.sock \
  --output private-capture.pcapng
```

収集はCtrl-Cで止めます。記録ファイルのアクセス権は`0600`です。PCAPNGのIP・UDPヘッダーは解析用に生成した値で、UDPペイロードには復号後の内側データグラムが入ります。

`gaps` や中継サーバー側の `dropped` が記録されている場合、パケットの欠落が生じている可能性があります。記録にはPINやゲームデータが含まれる場合があるため、共有せずリポジトリにも追加しないでください。

Docker Composeではcapture socketが起動時に設定されています。次のコマンドは記録を標準出力へ送り、ホスト側へ保存します。

```sh
umask 077
docker compose exec -T relay bbp-relay-capture \
  --socket /tmp/bbp-relay-capture.sock --output - > private-capture.pcapng
```

## 通信とデータの扱い

3DSとリレー間の通信には暗号化を使います。中継サーバーは通信を復号します。Noise NNでは接続先サーバーの身元を認証しません。信頼できる運営者を選んでください。

部屋や接続状態はメモリー上にあり、再起動すると消えます。接続禁止リストはJSONファイルに保存します。GeoIPを使うときはデータベースを別途配置します。captureを有効にすると、復号後のデータもファイルへ保存します。
