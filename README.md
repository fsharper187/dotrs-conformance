# dotrs-conformance

`dotrs` と `.NET 11` 標準ライブラリの同名機能における入出力の同一性を検証するための適合テスト（Conformance Test Suite）です。

## 検証対象とアーキテクチャ

`.NET 11` の実行結果・仕様を正（Original）とし、`dotrs`（`#![no_std]` + `alloc` / 外部クレート依存ゼロ）の同名機能が以下の全 3 環境で同一の振る舞いとなることを、標準入出力パイプ専有・オンメモリ 16 並列バイナリ RPC 基盤で一括検証します。

* **Original（正）:** `.NET 11` (`net11.0`) バイナリ API サーバー
* **Windows（比較 1）:** Win32 API 直結 (`x86_64-pc-windows-msvc`)
* **Linux `glibc`（比較 2）:** WSL `dotrs-debian` (`x86_64-unknown-linux-gnu`)
* **Linux `musl`（比較 3）:** WSL `dotrs-alpine` (`x86_64-unknown-linux-musl`)

（※テストケースは [dotrs-doc](https://github.com/fsharper187/dotrs-doc) の公開 API リファレンスおよび意図的な Rust 向け仕様差分定義に基づいて構築します。）

## ディレクトリ構成

```text
dotrs-conformance/
├── .cargo/
│   └── config.toml          # cargo conformance エイリアス・警告ゼロ設定
├── .vscode/
│   └── settings.json        # rust-analyzer.linkedProjects 設定
├── results/                 # テスト完了後に一括生成されるレポート出力先
└── src/
    ├── csharp/              # 【正】.NET 11 (net11.0) バイナリ RPC サーバー
    ├── dotrs-shared/        # バイナリ RPC プロトコル定義・3 環境共通サーバー基盤
    ├── dotrs-win/           # 【比較 1】Windows 用サーバーバイナリ
    ├── dotrs-glibc/         # 【比較 2】WSL dotrs-debian (glibc) 用サーバーバイナリ
    ├── dotrs-musl/          # 【比較 3】WSL dotrs-alpine (musl) 用サーバーバイナリ
    └── runner/              # 【司令塔】dotrs 製 16 並列テスト実行ランナー
```

## 実行方法と CLI オプション

リポジトリルートで以下のコマンドを実行すると、4 環境のサーバーを事前ビルドして常駐起動し、全適合テストを実行後にレポートを一括出力します。

```cmd
cargo conformance
```

主な CLI オプション:

| オプション | 既定値 | 説明 |
| :--- | :--- | :--- |
| `--jobs <N>`, `-j <N>` | `16` | 同時並列テスト実行数を指定します |
| `--output <PATH>`, `-o <PATH>` | `results/conformance-report.md` | 完了後に書き出すレポートファイルパスを指定します |
| `--filter <TEXT>`, `-f <TEXT>` | なし（全件実行） | 名前空間または API 名の部分一致で実行対象を絞り込みます |
| `--skip-build` | オフ | 4 サーバーの事前ビルドを省略し、既存バイナリで即時実行します |
| `--help`, `-h` | — | コマンドラインヘルプを表示します |

## v1.3 適合テスト拡充・最新検証結果

v1.3（Session 1）では、従来の v1.2 まで（全 25 スイート・`4,651` 件：v1.0 `2,744` 件 ＋ v1.1 数学・Numerics `1,012` 件 ＋ v1.2 XML `348` 件 ＋ Compression `547` 件）に加え、**暗号プリミティブ拡張スイート `conf_25_crypto_ext`（`214` 件）**を第 26 スイートとして追加しています。

* **新規追加スイート（`conf_25_crypto_ext`・計 `214` 件 / `System.Security.Cryptography`）：**
  * **SHA-3 / SHAKE / HMAC-SHA3（`93` 件：`OsSpecific` `1` / `Exact` `87` / `Error` `5`）：** ホスト `.NET 11` `IsSupported` 動的判定プローブ（実測全 8 種 `True`）、NIST FIPS 202 公式ベクタ、rate 境界（`71/72/73`, `103/104/105`, `135/136/137`, `167/168/169` B）、分割吸収＋多段 `squeeze`、`squeeze` 後追加入力拒否、HMAC-SHA3 rate 長鍵境界＆改ざん検証拒否
  * **AES-CBC（`69` 件：`Exact` `51` / `Error` `18`）：** NIST SP 800-38A Appendix F.2（128/192/256-bit）、全 3 鍵長 × PKCS#7 境界（`0, 1, 15, 16, 17, 31, 32, 257` B）＆双方向クロス突合、NoPadding（`0, 16, 32, 64` B 暗号化＋`0` B 復号）、不正鍵長・IV 長・非 16B 境界・破損 PKCS#7 パディング 6 種拒否
  * **`.NET 11` 標準外暗号（`52` 件：`Changed` `52`）：** `Keccak256`（Ethereum 公式 `9` 件）、`Blake2b`（RFC 7693・可変長・Keyed MAC `23` 件）、`Argon2id`（RFC 9106 §5.3・PHC 往復・`Argon2Quota` 遮断・非正規 Base64/`=` 拒否 `20` 件）を `dotrs` 3 環境完全一致＋公式 KAT 厳格検証で突合
* **既存 v1.2 統合スイート（`conf_20`〜`conf_24`・計 `895` 件）：**
  * `conf_20_xml_core`（`173` 件）/ `conf_21_xml_xdoc_encoding_security`（`175` 件）/ `conf_22_compression_streams_http`（`448` 件）/ `conf_23_compression_zstd_dict`（`48` 件）/ `conf_24_compression_archives_security`（`51` 件）
* **検証基準（v1.1 数学・Numerics 2 段階 ULP）：**
  1. **第 1 段階：** `dotrs` 3 環境（`dotrs-win` / `dotrs-glibc` / `dotrs-musl`）間で `0 ULP` 完全一致（`NaN` 正規化一致、`±0.0` 符号ビット区別）。
  2. **第 2 段階：** 対 `.NET 11`（`csharp`）精度検証（IEEE 操作・FMA・`Sqrt`・`BitOperations`・`BigInteger` 非対数 `0 ULP`、`MathF` 単一超越 `<= 1 ULP`、`Math` 単一超越 `<= 2 ULP`、`pow` / `log_with_base` / `System.Numerics` / `BigInteger` 対数 `<= 4 ULP`）。
* **最新実機突合サマリ（4 環境フルビルド・16 並列・`results/conformance-report.md`）：**
  * 総合判定：**`PASS（全件適合）`** — 登録総数 **`4,865`** 件（v1.2 まで `4,651` 件 ＋ `conf_25` `214` 件）/ 実行 **`4,865`** 件 / PASS **`4,865`** 件 / **FAIL `0`** 件（`dotrs` 3 環境間 `0 ULP` 不一致 `0 / 974` 件、合計ビルド **`82.273 s`**、実行所要 **`11.125 s`**）
  * 比較モード別：`Exact` `2,439`（全 PASS）/ `Error` `629`（全 PASS）/ `Changed` `375`（全 PASS）/ `DotrsOnly` `679`（全 PASS）/ `OsSpecific` `35`（全 PASS）/ `Ulp` `708`（全 PASS）
  * 仕様差分注記（`Changed` 計 `375` 件）：
    * 既存 v1.0 / v1.1（`290` 件）：`.NET 11` 側 `ExpM1` / `LogP1` 微小引数桁落ち・`-0.0 → +0.0` 化に対する IEEE 754 高精度維持 `11` 件等。
    * XML 厳格準拠・ゼロトラスト防御（`14` 件）：XXE 外部実体・パラメータ実体拒否 `5` 件、要素接頭辞 `xmlns` 拒否 `1` 件、`XmlWriter` 不正トークン拒否 `6` 件、XSD `double` 正規字句厳格化 `2` 件。
    * Compression RFC 厳格拒否・互換強化・防御（`19` 件）：Deflate/ZLib/GZip 厳格終端・ゴミ検出 `4` 件、HTTP 1B 途中切断厳格検出 `4` 件、Zstandard `WindowLimitExceeded` `1` 件、非 UTF-8 ZIP ファイル名自動復元・`0x7075` フォールバック `5` 件、ZIP/TAR Zip Slip・予約名遮断 `5` 件。
    * Crypto Ext `.NET 11` 標準外アルゴリズム（`52` 件）：`Keccak256`（`9` 件）、`Blake2b`（`23` 件）、`Argon2id`（`20` 件）に対する 3 環境完全一致＋公式 KAT 厳格突合。
  * 詳細は `results/conformance-report.md` を参照してください。

## 関連リポジトリ

* 本体ライブラリ：[dotrs](https://github.com/fsharper187/dotrs)
* 日本語ドキュメント・API リファレンス：[dotrs-doc](https://github.com/fsharper187/dotrs-doc)

## 開発体制（AI 駆動開発について）

本プロジェクトは、オーナー自身によるアーキテクチャ方針・検証基準および実機テストゲートの統制のもと、以下の AI ツールを用いて構築しています。

* **要件整理・仕様策定・テスト設計：** Gemini チャット (Carbon High)
* **テストコード生成・実行基盤実装：** Antigravity (Orchestrator: Gemini 4 Carbon High) および Gemini チャット (Carbon High)

## ライセンスとコントリビューション方針

* **ライセンス：** 本リポジトリのソースコードは [MIT License](./LICENSE) の下で公開しています。
* **Pull Request 非受付：** サプライチェーン安全性の維持および著作権の単一性（オーナー単独での完全な権利保持）を確保するため、**外部からの Pull Request（コード提供）は受け付けておりません**。

## 免責事項・商標について

* 本プロジェクトは個人の独立した研究開発プロジェクトであり、Microsoft Corporation とは一切関係ありません（提携、承認、後援、支援等を受けたものではありません）。記載されている `.NET`、`C#`、`Windows` 等の名称は、米国 Microsoft Corporation の米国およびその他の国における登録商標または商標です。
* 本プロジェクトは Google LLC とも提携・承認等の関係にはありません。記載されている `Gemini` および関連ツール名称は Google LLC の商標です。
