# BBP Proxy wireプロトコル

現行wireは二層構造である。内側は既存のbyte-exactなv3 datagramで、そのままv4暗号transportへ
格納する。正本はv4が[`bbp_relay/transport.py`](../bbp_relay/transport.py)、v3が
[`bbp_relay/protocol.py`](../bbp_relay/protocol.py)とする。数値はすべてlittle-endianである。

## v4暗号transport

v4は、既存のbyte-exactなv3 datagramをNoise NNで確立したChaCha20-Poly1305 sessionへ格納する。
REGISTER、通常data、PROBE、STATUSを含む全v3 packetを暗号化し、平文v3は受理しない。

### 共通headerとpacket

全packetは次の8-byte headerで始まる。

| offset | size | field |
|---:|---:|---|
| 0 | 4 | magic `0x50534455` (`UDSP`) |
| 4 | 2 | version `4` |
| 6 | 1 | type |
| 7 | 1 | reserved `0` |

| type | packet | 共通header後の内容 | 全長 |
|---:|---|---|---:|
| 1 | CLIENT_HELLO | client ephemeral X25519 public key (32) | 40 |
| 2 | COOKIE | 10秒time bucket (8), cookie (16) | 32 |
| 3 | CLIENT_RETRY | client public key (32), bucket (8), cookie (16) | 64 |
| 4 | SERVER_HELLO | server ephemeral public key (32), encrypted connection ID (24) | 64 |
| 5 | DATA | connection ID (8), packet number (8), ciphertext (1..1200), tag (16) | 41..1240 |
| 6 | ERROR | error code (`u32`): `1=SERVER_BUSY`, `2=SOURCE_LIMIT` | 12 |

内側v3 datagramは最大1200 bytes、外側UDP datagramは最大1240 bytesとする。未知type、不正長、
不正reserved、version違い、平文v3は応答せず破棄する。

### cookie

cookieはserverだけが保持する起動時random secretをkeyとしたHMAC-BLAKE2bの先頭16 bytesである。
入力は`source IP || source UDP port || client public key || 10秒bucket`。現在または直前bucketだけを
受理する。CLIENT_HELLOではstateやX25519演算を作らず、有効なCLIENT_RETRYの後だけpending sessionを作る。
同じendpointとclient public keyによるpending handshake再送は、上限判定より先にcached SERVER_HELLOを返す。

### Noise NN

handshake名は`Noise_NN_25519_ChaChaPoly_BLAKE2b`。patternは次のとおり。

```text
-> e
<- e, ee, encrypted(connection_id)
```

両側のephemeral private keyはhandshakeごとに生成する。Noise handshake payloadは非zero 64-bit
connection IDである。Split後、client→serverとserver→clientに別keyを使う。DATAのnonceは
`00000000 || packet_number_le64`、AADは暗号化されない24-byte DATA headerとする。方向ごとのpacket
numberは0から単調増加し、64-packet sliding windowで重複と古すぎるpacketを破棄する。送信元IPは
handshake時のIPへ固定し、tag検証に成功した同一IP内のUDP port変更だけを反映する。tag検証に成功する
までendpoint更新やapplication処理を行わない。

### resource境界

- pending handshake: 全体64、送信元IPごと4、5秒で失効
- secure session: 全体64、applicationで有効packetを受理してから無通信20秒で失効
- 送信元IP単位: pendingを含めて30 session
- pre-auth応答: 全体1024 B/s（burst 4096）、IPごと256 B/s（burst 1024）
- session受信: 256 packet/s（burst 512）、256 KiB/s（burst 512 KiB）
- pre-auth送信元bucket: 最大256件

cookie検証済みの新規CLIENT_RETRYが全体pending/session上限へ達した場合は`SERVER_BUSY`、送信元IPの
pending 4またはpendingを含むsession 30へ達した場合は`SOURCE_LIMIT`を返す。ERRORもpre-auth送信budgetを消費し、
budget不足なら無応答にする。不正cookie、不正形式、未知type、ban対象、rate limit超過は従来どおり
無応答である。COOKIEは要求40 bytesに対して32 bytes、SERVER_HELLOは要求64 bytesに対して64 bytes、
ERRORは要求64 bytesに対して12 bytesなので、未認証経路で入力を超える増幅を行わない。

ERRORは利用者向け診断に限る。cookie検証後にserverが生成するが、ERROR自体は暗号化・認証されず、
Noise NNもserver認証を提供しないため、認証済みserverからの確定応答として扱ってはならない。

3DS側暗号実装はcompanion（[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online)）側の
依存であり、本repoには同梱しない。Relay側はcontainer内の`cryptography==50.0.1`を使う。

### security境界

v4が提供するのは、ERRORを除くv3 payload（Channel/PINを含む）のpassive盗聴への機密性、通信中の
改ざん検出、replay拒否、無差別probeとstate／応答増幅への有界化である。NNにはserver認証がないため、
能動的MITM、偽Relay、DNS・設定の改ざんは防がない。account、beta参加者、本体、`client.id`の真正性も
検証しない。これらが必要になった時点で、server公開鍵のpinningまたは認証済みNoise patternを別version
として導入する。

## v3 inner protocol

v3はv4 DATAのplaintext部分として届く。平文v3は受理しない。32-byte固定headerで始まり、
`MAX_DATAGRAM=1200`、`MAX_LOGICAL_BODY=1510`、`MAX_FRAGMENTS=2`、`MAX_REASSEMBLIES=8`、
`MAX_TOTAL_REASSEMBLIES=512`、`REASSEMBLY_TIMEOUT=1.0s`、`CONNECTION_TIMEOUT=20.0s`を境界とする。

### 32-byte envelope

`protocol.HEADER`は`<I H B B 16s I B B H`。

| offset | size | field |
|---:|---:|---|
| 0 | 4 | magic `0x50534455` (`UDSP`) |
| 4 | 2 | version `3` |
| 6 | 1 | type |
| 7 | 1 | flags（`0x01=UNICAST`, `0x02=BROADCAST`） |
| 8 | 16 | token |
| 24 | 4 | fragment ID |
| 28 | 1 | fragment index |
| 29 | 1 | fragment count |
| 30 | 2 | logical body length |

body長が`MAX_FRAGMENT_BODY`（1200-32=1168）以下なら単一fragment（count 1、fragment ID 0）。
それを超える場合だけcount 2となり、`logical_body_length`は結合後body長を示す。

### type

| type | 名称 | type | 名称 |
|---:|---|---:|---|
| `0x01` | REGISTER | `0x0C` | DISCONNECT |
| `0x02` | REGISTER_ACK | `0x0D` | ERROR |
| `0x03` | HEARTBEAT | `0x0E` | RETIRE_ACK |
| `0x04` | ROOM_CREATE | `0x0F` | PATH_CHALLENGE |
| `0x05` | ROOM_CREATED | `0x10` | PATH_RESPONSE |
| `0x06` | ROOM_LIST | `0x11` | PROBE |
| `0x07` | ROOM_CLOSE | `0x12` | PROBE_ACK |
| `0x08` | JOIN | `0x13` | STATUS_QUERY |
| `0x09` | PEER_MAP | `0x14` | STATUS_REPLY |
| `0x0A` | UDS_DATA | `0x15` | UNREGISTER |
| `0x0B` | LEAVE | | |

REGISTER、PROBE、STATUS_QUERYのtokenは16-byte ASCIIの公開marker `BBP_PROXY_ACCESS`である。
REGISTER_ACKは新しい非zero 128-bit session tokenを返し、以降のsession packetはそのtokenで
照合する。marker一致や送信元検証だけの応答を認証済み接続とは呼ばない。

`ERROR` bodyは24 bytesで、`code:u32`、`request_type:u8`、reserved 3 bytes、request context 16 bytesの
順に並ぶ（`<IB3x16s`）。codeは `1=REGISTER_REQUIRED`、`2=SERVER_FULL`、`3=ROOM_LIMIT`、
`4=ROOM_NOT_FOUND`、`5=ROOM_FULL`、`6=STALE_ROLE_EPOCH`、`7=INVALID_STATE`、`8=ID_CONFLICT`、
`9=INVALID_NAMESPACE`である。

### UDS_DATA

`protocol.UDS_DATA`は`<16s H H B B H I I`。payloadはこのstructの後ろに続く。

| offset | size | field |
|---:|---:|---|
| 0 | 16 | scope（送信元clientのscope。hostはroom_id、guestはmembership_id。非zero 16 bytes） |
| 16 | 2 | src node（1..16） |
| 18 | 2 | dst node（1..16、`0xFFFF`はbroadcast） |
| 20 | 1 | channel（非zero） |
| 21 | 1 | reserved `0` |
| 22 | 2 | payload length（最大`0x5C6`） |
| 24 | 4 | FNV-1a 32-bit checksum（payload対象） |
| 28 | 4 | source generation（非zero） |

`dst=0xFFFF`は`FLAG_BROADCAST`、それ以外は`FLAG_UNICAST`を要求する。受信packetのscopeは送信元
clientのscopeと一致する必要があり、Relayは保存済みのclient roleとroom関係からroomを決める。hostの
scopeはroom_id、guestのscopeはmembership_idである。宛先ごとにscopeを詰め直し、hostとrole未確定の
宛先へはroom_id、guestへはそのmembership_idを入れる。src node、dst node、channel、source
generationは受信値を保ち、reservedは0、payload lengthとchecksumはpayloadから再計算する。payloadは
byte-exactのまま中継する。

## 関連

- v4 transport実装: [`bbp_relay/transport.py`](../bbp_relay/transport.py)
- v3 protocol実装: [`bbp_relay/protocol.py`](../bbp_relay/protocol.py)
- 起動・設定・運用: [`README.md`](../README.md)
