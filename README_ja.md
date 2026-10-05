# BBP Online Relay

[English](README.md) | [日本語](README_ja.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)

[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online) を導入した3DS同士で、製品版『大合奏！バンドブラザーズP』のローカル無線合奏（UDS /「近くの人と合奏」）をインターネット経由で中継するサーバーです。

```text
3DS A (BBP) ⇄ nwm::UDS ⇄ Luma3DS-BBP-Online ⇄ UDP v4 暗号化 ─┐
                                                       ├─ bbp-relay
3DS B (BBP) ⇄ nwm::UDS ⇄ Luma3DS-BBP-Online ⇄ UDP v4 暗号化 ─┘
```

参加する各3DSは同じ中継サーバーへ接続します。Luma3DS-BBP-Online が本体の UDS 通信を UDP へ渡し、本リポジトリの `bbp-relay` が暗号化通信を復号して合奏データを相手へ転送します。リレーサーバーはゲーム内容を解釈・保存せず、音源や楽曲データの配信も行いません。

対象は製品版BBPのローカル無線通信を使う合奏です。任天堂の公式オンラインサービスや楽曲配信を再開するものではなく、ゲーム内の通常のオンライン機能も対象外です。ダウンロードプレイ、Azahar、botには対応していません。

---

## 接続先サーバーについて

- **Official サーバー（初期設定）**
  - Luma3DS-BBP-Online の既定プリセットとして `bbprelay.f5.si:24873` が設定されています。通常はこちらを利用してそのままプレイ可能です。
- **カスタム中継サーバー**
  - 自分で中継サーバーを運営したい場合やプライベートな環境を用意したい場合は、本リポジトリを用いて自前でサーバーを構築できます。
  - 構築したサーバーの接続先（IPv4:ポート）は、3DSの Rosalina メニュー（Custom 1〜3）に登録して切り替えられます。

## 利用に必要なもの

### プレイヤー側（3DS）
参加する各3DSに、Luma3DS-BBP-Online と製品版BBPが必要です。製品版BBPの[更新データVer.2.1](https://www.nintendo.co.jp/3ds/anej/update/index.html)を適用し、ゲームを起動してバージョンが「2.1」であることを確認してください。

3DS側の導入や Rosalina メニューの操作方法は [Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online) を参照してください。

### サーバー運営側
- Python 3.12 以上、または Docker / Docker Compose 環境
- UDPポート（既定: `24873`）の受信が可能なネットワーク環境

---

## サーバーの起動方法（クイックスタート）

詳細な運用手順や管理画面の使い方、バックアップ手順は [運用ガイド](docs/usage_ja.md) を参照してください。

### Docker Compose を使う場合

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay

# 設定ファイルの準備
umask 077
cp .env.example .env

# 管理用トークンハッシュの生成（.env の BBP_RELAY_ADMIN_TOKEN_HASH へ設定）
docker compose run --rm -it relay bbp-relay --hash-admin-token

# 起動
docker compose up -d
docker compose logs -f relay
```

### Python で直接動かす場合

```sh
git clone https://github.com/suke0930/BBP-Online-Relay.git
cd BBP-Online-Relay

python3 -m venv .venv
. .venv/bin/activate
pip install .

# 管理用トークンハッシュの生成
bbp-relay --hash-admin-token

# 環境変数を設定して起動
export BBP_RELAY_ADMIN_TOKEN_HASH='<生成したハッシュ>'
bbp-relay --bind 0.0.0.0:24873 --admin-bind 127.0.0.1:24874
```

---

## 開発

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
python -m build
```

---

## 関連資料

- [運用ガイド](docs/usage_ja.md)
- [通信プロトコル仕様](docs/protocol_ja.md)
- [ライセンス](LICENSE)

---

## 著作権について

- 製品版を購入・所有している人が、公式サービス終了後も合奏を楽しむためのソフトウェアです。
- 本プロジェクトはファンによる非公式のオープンソース活動です。任天堂株式会社とは関係ありません。
- 本リポジトリには、任天堂の著作物（ゲームROM、更新データ、アセット、公式バイナリ等）を含めておらず、配布も行いません。

## ライセンス

本ソフトウェアは MIT License の下で公開されています。詳細は [`LICENSE`](LICENSE) を参照してください。

## 謝辞

本プロジェクトの開発には、GPTやDeepSeekなどのAIを使用しています。

- [任天堂株式会社](https://www.nintendo.co.jp/)と「大合奏！バンドブラザーズP」の開発関係者の皆様。
- [Luma3DS](https://github.com/LumaTeam/Luma3DS)の開発と保守を行うLumaTeamと貢献者の皆様。
- [DDNS Now (f5.si)](https://ddns.kuku.lu/)。初期接続先に使っている無料DDNSサービスです。
