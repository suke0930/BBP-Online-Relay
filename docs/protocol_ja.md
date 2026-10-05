# BBP Online Relay 通信仕様

[English](protocol.md) | [日本語](protocol_ja.md)

通信は外側のv4暗号化パケットと、その中に格納するv3データグラムの二層です。以下に示すヘッダーと`struct`内の整数値はリトルエンディアンです。この規則はゲーム由来の不透明なペイロードには適用しません。実装コードはv4が[`bbp_relay/transport.py`](../bbp_relay/transport.py)、v3が[`bbp_relay/protocol.py`](../bbp_relay/protocol.py)です。

## v4暗号化通信

v4はNoise NNで確立した接続状態を使い、ChaCha20-Poly1305で保護します。`REGISTER`、通常のデータ転送、`PROBE`、`STATUS`を含むすべてのv3データグラムを暗号化し、平文v3は受け付けません。

### 共通ヘッダーとパケット種別

全パケットの先頭に8バイトの共通ヘッダーを置きます。

| 位置 | 長さ | 項目 |
|---:|---:|---|
| 0 | 4 | `magic` `0x50534455` (`UDSP`) |
| 4 | 2 | `version` `4` |
| 6 | 1 | `type` |
| 7 | 1 | `reserved` `0` |

次の長さには共通ヘッダーを含みます。

| `type` | パケット名 | 共通ヘッダーの後に続く内容 | 全長 |
|---:|---|---|---:|
| 1 | `CLIENT_HELLO` | クライアントの一時X25519公開鍵 (32バイト) | 40バイト |
| 2 | `COOKIE` | 10秒の時間区間 (8バイト)、`cookie` (16バイト) | 32バイト |
| 3 | `CLIENT_RETRY` | クライアント公開鍵 (32バイト)、時間区間 (8バイト)、`cookie` (16バイト) | 64バイト |
| 4 | `SERVER_HELLO` | サーバーの一時X25519公開鍵 (32バイト)、暗号化した`connection_id` (24バイト) | 64バイト |
| 5 | `DATA` | `connection_id` (8バイト)、`packet_number` (8バイト)、暗号文 (1..1200バイト)、認証タグ (16バイト) | 41..1240バイト |
| 6 | `ERROR` | エラーコード (`u32`): `1=SERVER_BUSY`、`2=SOURCE_LIMIT` | 12バイト |

内側のv3データグラムは最大1200バイト、外側のUDPデータグラムは最大1240バイトです。未知の`type`、不正な長さや`reserved`、異なる`version`、平文v3は応答せず破棄します。

### クッキーを使った接続確立

クッキー値は起動時に生成する32バイトのサーバー秘密値を鍵にしたHMAC-BLAKE2bの先頭16バイトです。計算には、送信元IPアドレスのバイナリ表現、送信元UDPポートの2バイトlittle-endian表現、クライアント公開鍵の32バイト、10秒ごとの区間番号の8バイトlittle-endian表現をこの順に連結して使います。現在と直前の区間番号を受け付けます。

`CLIENT_HELLO`を受けても接続状態は作らず、X25519演算も行いません。有効な`CLIENT_RETRY`を受け取ってからハンドシェイク待ちの接続状態を作ります。同じ送信元IP・UDPポートとクライアント公開鍵から再送された場合は、上限判定より先に保存済みの`SERVER_HELLO`を返します。

ハンドシェイク名は`Noise_NN_25519_ChaChaPoly_BLAKE2b`です。メッセージ順は次のとおりです。

```text
-> e
<- e, ee, encrypted(connection_id)
```

両側は接続確立ごとに一時秘密鍵を生成します。`connection_id`には0以外の64-bit値を使います。鍵の分割後はクライアントからサーバー、サーバーからクライアントの方向ごとに異なる鍵を使います。

`DATA`の24バイトのヘッダーは暗号化されず、認証付き暗号のAADに使います。`nonce`は`00000000 || packet_number_le64`です。`packet_number`は方向ごとに0から増加します。64パケット分の再送拒否窓で重複パケットと窓より古いパケットを拒否します。

接続状態は接続確立時の送信元IPに結び付きます。異なるIPから届いた`DATA`は破棄します。同じIPから届いたパケットは認証タグを検証し、成功した場合だけ新しいUDPポートを接続先情報へ反映します。

### 上限と期限

| 対象 | 上限・期限 |
|---|---:|
| 接続管理表 `transport.sessions` | ハンドシェイク待ちを含め全体64件 |
| ハンドシェイク待ち | 全体64件（上の接続管理表に含む）、送信元IPごとに4件、5秒で失効 |
| 確立済み接続の無通信時間 | 有効なアプリケーションデータグラムを受理してから20秒 |
| 送信元IPごとの接続状態 | ハンドシェイク待ちを含め30件 |
| 認証前の応答量 | 全体1024バイト/秒、バースト4096バイト。IPごとに256バイト/秒、バースト1024バイト |
| 接続ごとの受信量 | 256パケット/秒、バースト512パケット。外側のUDPデータグラムで256 KiB/秒、バースト512 KiB |
| 認証前の送信元IP記録 | 最大256件 |

クッキーを検証した`CLIENT_RETRY`でも、接続管理表が64件に達していれば`SERVER_BUSY`を返します。送信元IPごとのハンドシェイク待ちが4件、または接続状態が30件に達していれば`SOURCE_LIMIT`を返します。どちらのエラー応答も認証前の送信量制限を使い、制限を超える場合は応答しません。不正なクッキー・形式・種別、接続禁止対象、送信量制限超過にも応答しません。40バイトの`CLIENT_HELLO`には32バイトの`COOKIE`、64バイトの`CLIENT_RETRY`には64バイトの`SERVER_HELLO`または12バイトの`ERROR`を返します。未認証経路で要求より大きい応答は送りません。

通常の`DATA`はChaCha20-Poly1305で受動的な盗み見を防ぎ、改ざんを検出します。再送拒否窓は重複データグラムを拒否します。`ERROR`は暗号化・認証されません。Noise NNはサーバー認証を行わないため、能動的中間者攻撃は防げません。

3DS側の暗号実装は[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online)にあります。本リポジトリには含めません。Relayは`cryptography==50.0.1`を使います。

## v3内側プロトコル

v3はv4 `DATA`を復号した後の内容です。平文v3は受け付けません。32バイト固定ヘッダーを使います。

| 定数 | 値 |
|---|---:|
| `MAX_DATAGRAM` | 1200バイト |
| `MAX_LOGICAL_BODY` | 1510バイト |
| `MAX_FRAGMENTS` | 2 |
| `MAX_REASSEMBLIES` | 送信元IP・UDPポートと`token`の組ごとに8 |
| `MAX_TOTAL_REASSEMBLIES` | 512 |
| `REASSEMBLY_TIMEOUT` | 1.0秒 |
| `CONNECTION_TIMEOUT` | 20.0秒 |

### 32バイトヘッダー

`protocol.HEADER`のstruct形式は`<I H B B 16s I B B H`です。

| 位置 | 長さ | 項目 |
|---:|---:|---|
| 0 | 4 | `magic` `0x50534455` (`UDSP`) |
| 4 | 2 | `version` `3` |
| 6 | 1 | `type` |
| 7 | 1 | `flags`: `0x01=UNICAST`、`0x02=BROADCAST` |
| 8 | 16 | `token` |
| 24 | 4 | `fragment_id` |
| 28 | 1 | `fragment_index` |
| 29 | 1 | `fragment_count` |
| 30 | 2 | `logical_body_length` |

本文が`MAX_FRAGMENT_BODY`（1200 - 32 = 1168バイト）以下なら、分割片は1つで、`fragment_count`は1、`fragment_id`は0です。それを超える本文は2つに分割し、`fragment_id`には0以外を使います。2つに分ける場合、先頭の分割片は1168バイト、2つ目は残りの長さです。`logical_body_length`は結合後の本文長です。

### パケット種別

| `type` | 名称 | `type` | 名称 |
|---:|---|---:|---|
| `0x01` | `REGISTER` | `0x0C` | `DISCONNECT` |
| `0x02` | `REGISTER_ACK` | `0x0D` | `ERROR` |
| `0x03` | `HEARTBEAT` | `0x0E` | `RETIRE_ACK` |
| `0x04` | `ROOM_CREATE` | `0x0F` | `PATH_CHALLENGE` |
| `0x05` | `ROOM_CREATED` | `0x10` | `PATH_RESPONSE` |
| `0x06` | `ROOM_LIST` | `0x11` | `PROBE` |
| `0x07` | `ROOM_CLOSE` | `0x12` | `PROBE_ACK` |
| `0x08` | `JOIN` | `0x13` | `STATUS_QUERY` |
| `0x09` | `PEER_MAP` | `0x14` | `STATUS_REPLY` |
| `0x0A` | `UDS_DATA` | `0x15` | `UNREGISTER` |
| `0x0B` | `LEAVE` | | |

`REGISTER`、`PROBE`、`STATUS_QUERY`では、`token`に16-byte ASCIIの公開識別文字列`BBP_PROXY_ACCESS`を使います。

`REGISTER` (`0x01`) の本文は48バイトで、`struct`形式 `<16s16sQBBHI` です:

| 位置 | 長さ | 項目 | 説明 |
|---:|---:|---|---|
| 0 | 16 | `client_id` | クライアント固有UUID |
| 16 | 16 | `nonce` | ランダムな接続用ノンス |
| 32 | 8 | `title_id` | `0x00040000000A0B00` (BBPタイトルID) |
| 40 | 1 | `mode` | マッチメイキング方式: `0=Channel`, `1=PIN` |
| 41 | 1 | `reserved` | `0` |
| 42 | 2 | `namespace` | 参加対象 (`mode=0`時はChannel 0..4、`mode=1`時はPIN 1..9999) |
| 44 | 4 | `reserved` | `0` |

`REGISTER_ACK`はヘッダーに新しい0以外の128-bit接続用トークンを格納し、本文にクライアントの16バイト `nonce` をそのまま返します。以後のパケットはこのトークンで照合します。

`STATUS_QUERY` (`0x13`) は8バイトのノンスと12バイトのゼロ予約領域で構成されます。`STATUS_REPLY` (`0x14`) の本文は20バイトで、`struct`形式 `<8sHH5s3x` です:

| 位置 | 長さ | 項目 | 説明 |
|---:|---:|---|---|
| 0 | 8 | `nonce` | `STATUS_QUERY` から反射されたノンス |
| 8 | 2 | `online` | 接続中クライアント総数 (`u16`) |
| 10 | 2 | `in_game` | 演奏中（部屋所属）クライアント数 (`u16`) |
| 12 | 5 | `recruiting` | Channel 1〜5 の募集中部屋数 (各 `u8`) |
| 17 | 3 | `reserved` | `0` |

`ERROR`の本文は24バイトです。`struct`形式`<IB3x16s`の順に`code:u32`、`request_type:u8`、`reserved` 3バイト、要求に関する`context` 16バイトを並べます。エラーコードは`1=REGISTER_REQUIRED`、`2=SERVER_FULL`、`3=ROOM_LIMIT`、`4=ROOM_NOT_FOUND`、`5=ROOM_FULL`、`6=STALE_ROLE_EPOCH`、`7=INVALID_STATE`、`8=ID_CONFLICT`、`9=INVALID_NAMESPACE`です。

### UDS_DATA

`protocol.UDS_DATA`の`struct`形式は`<16s H H B B H I I`です。32バイトのヘッダーの後ろにペイロードが続きます。

| 位置 | 長さ | 項目 |
|---:|---:|---|
| 0 | 16 | `scope`。`host`は`room_id`、`guest`は`membership_id`。16バイト全体が0の値は禁止 |
| 16 | 2 | `src_node`。1..16 |
| 18 | 2 | `dst_node`。1..16。`0xFFFF`は全員宛て |
| 20 | 1 | `channel`。0以外（UDS論理通信チャネル番号。マッチメイキングChannel 1〜5とは異なります） |
| 21 | 1 | `reserved`。0 |
| 22 | 2 | `payload_len`。最大`0x5C6` |
| 24 | 4 | `checksum`。ペイロードを対象にしたFNV-1a 32-bit値 |
| 28 | 4 | `source_generation`。0以外 |

`dst_node == 0xFFFF`では`FLAG_BROADCAST`、それ以外では`FLAG_UNICAST`が必要です。受信した`scope`が送信元クライアントの`scope`と一致しなければ破棄します。`host`の`scope`は`room_id`、`guest`の`scope`は`membership_id`です。Relayは保存済みの`role`と部屋の所属情報から宛先を決め、相手ごとに`scope`を設定し直します。`host`と`role`未確定の宛先には`room_id`、`guest`にはその`membership_id`を入れます。

Relayは`src_node`、`dst_node`、`channel`、`source_generation`、ペイロードを変更しません。`reserved`は0にし、`payload_len`と`checksum`はペイロードから計算し直します。ペイロードは同じバイト列のまま中継します。

## 関連

- v4の実装: [`bbp_relay/transport.py`](../bbp_relay/transport.py)
- v3の実装: [`bbp_relay/protocol.py`](../bbp_relay/protocol.py)
- 運用ガイド: [`usage_ja.md`](usage_ja.md)
- README: [`README_ja.md`](../README_ja.md)
