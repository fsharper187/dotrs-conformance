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

## v1.2 適合テスト拡充・最新検証結果

v1.2 では、従来の v1.0（`2,744` 件）および v1.1 数学・Numerics 2 段階 ULP 突合スイート（`conf_18_math_transcendental`, `conf_19_system_numerics`：`1,012` 件）に加え、**`dotrs-xml-conformance`（全 `348` 件）および `dotrs-compression-conformance`（全 `547` 件：初期 `534` 件＋`Suite06.Http` 0B/1B 安全弁 `13` 件）**を **`conf_20`〜`conf_24`（全 25 スイート）**として統合しています。

* **新規統合スイート（`conf_20`〜`conf_24`・計 `895` 件）：**
  * **`conf_20_xml_core`（`173` 件 / `System.Xml`）：** Harness（`45`）、`XmlReader`（`53`）、`Namespaces`（`34`）、`XmlWriterInterop` 双方向（`41`）
  * **`conf_21_xml_xdoc_encoding_security`（`175` 件 / `System.Xml`）：** `XDocument` / XPath（`46`）、`XmlConvert` ＆ 10 文字コード双方向往復（`71`）、DTD / XXE / Billion Laughs / 不正 XML 遮断（`58`）
  * **`conf_22_compression_streams_http`（`448` 件 / `System.IO.Compression`）：** `_Meta`（`221`）、Deflate / ZLib 双方向 ＆ 厳格終端検出（`179`）、GZip 双方向 ＆ 厳格終端検出（`15`）、HTTP `ContentDecoder` ＆ 0B/1B 途中切断安全弁（`33`）
  * **`conf_23_compression_zstd_dict`（`48` 件 / `System.IO.Compression`）：** Zstandard Lv 1〜22 全 8 戦略・Skippable 混在・FastCover 辞書学習 `ZstdDictionary` 3 段クロス検証
  * **`conf_24_compression_archives_security`（`51` 件 / `System.IO.Compression`, `System.Formats.Tar`）：** ZIP / ZIP64 / Method 93 / `LegacyJapaneseDual` / 5 段階文字化け復元 / NFD 3 モード（`25`）、TAR USTAR / PAX / GNU・`.tar.gz` / `.tar.zst`・`ArchiveQuota` / Zip Slip 防御（`26`）
* **検証基準（v1.1 数学・Numerics 2 段階 ULP）：**
  1. **第 1 段階：** `dotrs` 3 環境（`dotrs-win` / `dotrs-glibc` / `dotrs-musl`）間で `0 ULP` 完全一致（`NaN` 正規化一致、`±0.0` 符号ビット区別）。
  2. **第 2 段階：** 対 `.NET 11`（`csharp`）精度検証（IEEE 操作・FMA・`Sqrt`・`BitOperations`・`BigInteger` 非対数 `0 ULP`、`MathF` 単一超越 `<= 1 ULP`、`Math` 単一超越 `<= 2 ULP`、`pow` / `log_with_base` / `System.Numerics` / `BigInteger` 対数 `<= 4 ULP`）。
* **最新実機突合サマリ（4 環境フルビルド・16 並列・`results/conformance-report.md`）：**
  * 総合判定：**`PASS（全件適合）`** — 登録総数 **`4,651`** 件（v1.1 まで `3,756` 件 ＋ XML `348` 件 ＋ Compression `547` 件）/ 実行 **`4,651`** 件 / PASS **`4,651`** 件 / **FAIL `0`** 件（`dotrs` 3 環境間 `0 ULP` 不一致 `0 / 974` 件、実行所要 **`11.154 s`**）
  * 比較モード別：`Exact` `2,301`（全 PASS）/ `Error` `606`（全 PASS）/ `Changed` `323`（全 PASS）/ `DotrsOnly` `679`（全 PASS）/ `OsSpecific` `34`（全 PASS）/ `Ulp` `708`（全 PASS）
  * 仕様差分注記（`Changed` 計 `323` 件）：
    * 既存 v1.0 / v1.1（`290` 件）：`.NET 11` 側 `ExpM1` / `LogP1` 微小引数桁落ち・`-0.0 → +0.0` 化に対する IEEE 754 高精度維持 `11` 件等。
    * XML 厳格準拠・ゼロトラスト防御（`14` 件）：XXE 外部実体・パラメータ実体拒否 `5` 件、要素接頭辞 `xmlns` 拒否 `1` 件、`XmlWriter` 不正トークン拒否 `6` 件、XSD `double` 正規字句厳格化 `2` 件。
    * Compression RFC 厳格拒否・互換強化・防御（`19` 件）：Deflate/ZLib/GZip 厳格終端・ゴミ検出 `4` 件、HTTP 1B 途中切断厳格検出 `4` 件、Zstandard `WindowLimitExceeded` `1` 件、非 UTF-8 ZIP ファイル名自動復元・`0x7075` フォールバック `5` 件、ZIP/TAR Zip Slip・予約名遮断 `5` 件。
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
