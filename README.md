# BBP Online Relay

Luma3DS-BBP-Onlineを導入した3DS同士で、製品版『大合奏！バンドブラザーズP』のローカル合奏通信をネットワーク経由で中継するサーバーです。

```text
3DS A (BBP) ⇄ nwm::UDS ⇄ Luma3DS-BBP-Online ⇄ UDP v4 暗号化 ─┐
                                                       ├─ bbp-relay
3DS B (BBP) ⇄ nwm::UDS ⇄ Luma3DS-BBP-Online ⇄ UDP v4 暗号化 ─┘
```

参加する3DSは同じ中継サーバーへ接続します。Luma3DS-BBP-OnlineがUDS通信をUDPへ渡し、このリポジトリの`bbp-relay`が暗号化通信を復号して合奏データを相手へ転送します。リレーはゲーム内容を解釈せず、音源や楽曲も配信しません。

対象は製品版BBPのローカル無線通信を使う合奏です。任天堂のオンラインサービスや楽曲配信を再開するものではなく、ゲーム内の通常のオンライン機能も対象外です。ダウンロードプレイ、Azahar、botには対応していません。

## 利用に必要なもの

参加する各3DSに、Luma3DS-BBP-Online（Luma3DSのフォーク）と製品版BBPが必要です。製品版BBPの[更新データVer.2.1](https://www.nintendo.co.jp/3ds/anej/update/index.html)を適用し、ゲームを起動してバージョンが「2.1」であることを確認してください。

3DS側の導入と接続設定は[Luma3DS-BBP-Online](https://github.com/suke0930/Luma3DS-BBP-Online)を参照してください。このリポジトリが配布するのは中継サーバー側のPython実装です。

## 使い始める

3DS側だけを導入する場合は、上記のリンク先を参照してください。既存の中継サーバーを使う場合は、運営者から案内された接続先を3DS側で設定します。

中継サーバーを自分で運営する場合は、[運用ガイド](docs/usage.md)を参照してください。Python 3.12以上で動かせます。Docker Composeも使えます。

この中継サーバー実装と3DS実機を接続した検証は未実施です。

## 開発

運用ガイドで作成した仮想環境を有効にして実行します。

```sh
python -m pip install -e '.[dev]'
pytest
python -m build
```

## 関連資料

- [通信仕様](docs/protocol.md)
- [ライセンス](LICENSE)
