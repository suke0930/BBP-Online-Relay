# BBP Online Relay

製品版「大合奏！バンドブラザーズP」（base title `00040000000A0B00`）の実機間 `nwm::UDS` 通信を中継する
Central Relay。3DS側のfirmwareモジュールはLuma3DS companion
[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online) で配布する。3DS側は製品版BBPを
update v5へ更新しておくこと。

対象は製品版BBPのオンライン募集・対戦のみ。Download Play子タイトル、Azahar、botは対象外。Relayは
v4暗号transportを終端し、roomとconnectionはprocess内memory、banだけをJSON fileへ永続化する。

## 構成

```text
3DS (Luma3DS-BBP-Online) -- UDP v4 / 24873 --> Central Relay
```

複数の3DSを中継する場合やLAN/VPN配下から届く場合は、任意でLinux Edgeを挟める。Edgeは
downstream endpointごとに独立した上流socketを使い、UDP datagramをbyte-exactで転送するだけで、
packetの解析・認証・書換えはしない。

## Quickstart

以下はリポジトリのルートディレクトリで操作する。Dockerを実行できる通常ユーザーを前提とし、
systemdの導入などOSへ書き込む手順だけ `sudo` を付ける。このリポジトリを手元へclone済み、または
このディレクトリで作業している前提（clone先の公開URLは未定。例として
`git clone <このリポジトリのURL> bbp-online-relay`）。

### 1. 設定ファイルを用意する

```sh
umask 077
cp .env.example .env
```

`.env` は公開しない。`.env.example` の `BBP_RELAY_BIND_IP` は既定で `127.0.0.1`（無意識のWAN公開を
避ける）。remote運用時だけ `0.0.0.0` またはrelay hostの公開IPv4へ変更する。

### 2. imageをbuildする

`docker compose` は管理token hashが未設定だと起動しないため、初回はplain buildを使う。

```sh
docker build -t bbp-online-relay:local .
```

### 3. 管理tokenを作る

256-bitの平文tokenを生成し、password managerへ保存する。

```sh
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

`--hash-admin-token` は対話入力だけを受け付ける（pipe入力は不可）。プロンプトへtokenを貼り、
出力されたsalt付きhashを控える。

```sh
docker run --rm -it bbp-online-relay:local bbp-relay --hash-admin-token
```

`.env` を開き、hashだけを設定する。

```
BBP_RELAY_BIND_IP=0.0.0.0
BBP_RELAY_ADMIN_USER=admin
BBP_RELAY_ADMIN_TOKEN_HASH=sha256:...
```

### 4. 起動する

```sh
docker compose up -d
docker compose logs -f relay
```

3DS側はLumaのBBP Proxy設定で、Relay接続先をCentral Relayのnumeric IPv4とUDP `24873` へ向ける。
LumaのCustom設定への登録を含む3DS側の詳しい導入手順は
[companion](https://github.com/suke0930/Luma3DS-BBP-Online) を参照。

## 管理dashboard

管理HTTPはhostの `127.0.0.1:24874` だけへpublishされる。SSH tunnel経由で開く。

```sh
ssh -N -L 24874:127.0.0.1:24874 remote-user@relay.example
```

別terminalで `http://127.0.0.1:24874` を開く。Basic認証のuserは `.env` の `BBP_RELAY_ADMIN_USER`、
password欄は手順3で生成した平文token。

dashboardは状態、player、募集room、banを1秒ごとに更新する。表示する `Relay RTT` は3DSとrelayの
往復時間で、player間RTTではない。`client.id` はSD上で変更できる識別子で、本体の認証ではない。
ban対象は `client.id` またはIPv4／CIDR。

dashboard/APIを外部公開する場合は、loopbackへ接続するTLS reverse proxyでdashboardと `/api/` の
両方のpathを保護する。Docker／Podman socketはcontainerへmountしない。

## 更新と再起動

```sh
git pull
docker compose up -d --build
```

再起動でroomとsessionは消える。banはnamed volume `bbp-online-relay-data` の `/data/bans.json` へ
残る。

## banのbackupとrestore

`bans.json` はnamed volume内にある。未作成ならrelayは空list `[]` として起動し、作成済みならそれを
読む。backupはhost側のgitignore済み `data/`（例 `data/bans-backup.json`。`*ban*.json` は
gitignore対象）へ置く。

```sh
mkdir -p data
docker compose exec -T relay sh -c 'cat /data/bans.json 2>/dev/null || echo "[]"' \
  > data/bans-backup.json
```

restoreはrelayを停止してからvolumeへ書き戻し、起動する。稼働中に上書きすると最後の書込みが競合
するため行わない。

```sh
docker compose stop relay
docker compose run --rm --no-deps --entrypoint sh relay \
  -c 'cat > /data/bans.json' < data/bans-backup.json
docker compose start relay
```

`/data` のfileはcontainer userのUID/GID `65532` が所有する。host側で直接編集する場合は所有権に
留意する。

## GeoIP country表示（任意）

Country表示はDB-IP Country Lite MMDBをlocal lookupする。DBはこのリポジトリへ同梱しない。DBが無い、
読めない、該当しない場合は `—` を表示し、relayは継続する。hostのDB directoryを `.env` の
`BBP_RELAY_GEOIP_DIR` へ設定し、relayへ `/geoip` としてread-only mountする（既定 `./geoip`）。

`tools/update_geoip.py` は当月のDBをdownloadし、MMDBとしてopenできた場合だけatomic replaceする。
更新に失敗した場合は直前のDBを残す。同じmount先のDBを更新した後は `docker compose restart relay` で
読み込む。

systemdで定期更新する場合、`/opt/bbp-relay-geoip` へ `tools/update_geoip.py` を配置し、同directoryの
venvへ `maxminddb==3.1.1` をinstallする。`systemd/` のunitをinstallしてtimerをenableする。

```sh
sudo install -d /opt/bbp-relay-geoip
sudo cp tools/update_geoip.py /opt/bbp-relay-geoip/
sudo python3 -m venv /opt/bbp-relay-geoip/venv
sudo /opt/bbp-relay-geoip/venv/bin/pip install maxminddb==3.1.1
sudo cp systemd/bbp-relay-geoip.service systemd/bbp-relay-geoip.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bbp-relay-geoip.timer
sudo systemctl start bbp-relay-geoip.service
```

serviceは `StateDirectory=bbp-relay-geoip` により `/var/lib/bbp-relay-geoip` を作成し、そこへMMDBを
書く。`.env` の `BBP_RELAY_GEOIP_DIR` を変えるとmount元が変わるため、変更後はrelayを作成し直す。

```
BBP_RELAY_GEOIP_DIR=/var/lib/bbp-relay-geoip
```

```sh
docker compose up -d --force-recreate relay
```

DB-IP Country Liteの配布条件と帰属要件は
[DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) を確認する。

## 復号後capture（任意・取扱注意）

relayは認証・復号済みの内側v3 datagramを `/tmp/bbp-relay-capture.sock` へnonblockingでmirrorする。
collector不在は正常で、relayを再起動せずに開始・停止できる。container内のcollectorをexecで起動し、
PCAPNGをhostへ取り出す。

```sh
umask 077
docker compose exec -T relay bbp-relay-capture \
  --socket /tmp/bbp-relay-capture.sock --output - > private-capture.pcapng
```

`docker compose exec` のstderrはpipeへ入らないため、終了summaryだけがterminalへ出る。PCAPNGの
IP/UDP headerは解析用のsyntheticで、`udp.payload` だけが内側v3とbyte-exact。summaryの `gaps` または
dashboard statusのcapture `dropped` が0でなければ、その区間のpacket不在を断定しない。

captureにはPIN、game payload、名前候補が含まれ得る。mode `0600` のprivate storageだけへ保存し、
commitしない。

## bare process / Edge

Composeを使わずbare processで動かす場合も、Python 3.12のvenvへinstallしてから起動する。`.env` を
自動で読むのはComposeだけなので、bare processでは環境変数をexportする。

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install .
export BBP_RELAY_ADMIN_USER=admin
export BBP_RELAY_ADMIN_TOKEN_HASH='sha256:...'
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874 \
  --ban-file bbp-relay-bans.json
```

Edgeを使うsiteでは、Central Relayとは別に起動する。Edge配下の3DSはLumaのCustom設定をEdgeの
numeric IPv4へ向ける。

```sh
bbp-relay-edge --listen 0.0.0.0:24873 --relay relay.example:24873
```

## 開発

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
python -m build
```

本リポジトリは初期移植版であり、新リポジトリでの実機互換の最終確認は未実施。

## ライセンス

MIT License（[`LICENSE`](LICENSE)）。
