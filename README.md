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

v1.3（Session 1〜4）では、従来の v1.2 まで（全 25 スイート・`4,651` 件：v1.0 `2,744` 件 ＋ v1.1 数学・Numerics `1,012` 件 ＋ v1.2 XML `348` 件 ＋ Compression `547` 件）に加え、**暗号プリミティブ拡張スイート `conf_25_crypto_ext`（`214` 件）**を第 26 スイートとして、**RSA 適合スイート `conf_26_rsa`（`266` 件）**を第 27 スイートとして、さらに **耐量子暗号（PQC）適合スイート `conf_27_pqc`（`387` 件）**を第 28 スイートとして追加しています。

* **Session 1 追加スイート（`conf_25_crypto_ext`・計 `214` 件 / `System.Security.Cryptography`）：**
  * **SHA-3 / SHAKE / HMAC-SHA3（`93` 件：`OsSpecific` `1` / `Exact` `87` / `Error` `5`）：** ホスト `.NET 11` `IsSupported` 動的判定プローブ（実測全 8 種 `True`）、NIST FIPS 202 公式ベクタ、rate 境界（`71/72/73`, `103/104/105`, `135/136/137`, `167/168/169` B）、分割吸収＋多段 `squeeze`、`squeeze` 後追加入力拒否、HMAC-SHA3 rate 長鍵境界＆改ざん検証拒否
  * **AES-CBC（`69` 件：`Exact` `51` / `Error` `18`）：** NIST SP 800-38A Appendix F.2（128/192/256-bit）、全 3 鍵長 × PKCS#7 境界（`0, 1, 15, 16, 17, 31, 32, 257` B）＆双方向クロス突合、NoPadding（`0, 16, 32, 64` B 暗号化＋`0` B 復号）、不正鍵長・IV 長・非 16B 境界・破損 PKCS#7 パディング 6 種拒否
  * **`.NET 11` 標準外暗号（`52` 件：`Changed` `52`）：** `Keccak256`（Ethereum 公式 `9` 件）、`Blake2b`（RFC 7693・可変長・Keyed MAC `23` 件）、`Argon2id`（RFC 9106 §5.3・PHC 往復・`Argon2Quota` 遮断・非正規 Base64/`=` 拒否 `20` 件）を `dotrs` 3 環境完全一致＋公式 KAT 厳格検証で突合
* **Session 2 追加スイート（`conf_26_rsa`・計 `266` 件 / `System.Security.Cryptography`）：**
  * **鍵フォーマット・`RSAParameters`・境界検証（`part1_keys_and_params.rs`）：** 2048 / 3072 / 4096-bit 鍵の全 8 形式（PKCS#1 Pub/Priv・SPKI・PKCS#8 × DER/PEM）エクスポート／インポート往復、汎用 `from_pem`（4 ラベル自動判別）、`ExportParameters(false/true)` 8 成分一致、破損 DER・非最短 INTEGER・CRT 不整合・部分欠落・偶数モジュラス・不正指数拒否、1024-bit 脆弱鍵拒否・`d` 単独秘密鍵インポート
  * **署名・検証双方向クロス突合（`part2_signatures.rs`）：** ホスト `.NET 11` `RSA` の SHA-3 対応動的プローブ（実測 `SHA3_256/384/512` が PKCS#1 v1.5 / PSS / OAEP すべて `True`）、PKCS#1 v1.5（SHA-1/256/384/512/SHA-3）および RSA-PSS（`.NET 11` 生成・`dotrs` 決定論生成の双方）の双方向検証、改ざん・別ハッシュ・長さ不一致・$s \ge n$ 拒否、RFC 9688 ABSENT（`dotrs-rsa`）対 Windows CNG `NULL`（`.NET 11`）の相互検証受理
  * **暗号化・復号双方向クロス突合＆ライブ生成（`part3_encryption.rs`）：** 2048 / 3072 / 4096-bit × OAEP（SHA-1/256/384/512/SHA-3）および PKCS#1 v1.5 での 0B・1B・中間長・最大許容ペイロード境界ちょうど（$k - 2h - 2$ / $k - 11$）の双方向復号完全一致、最大長 `+1B` 暗号化拒否、先頭バイト改ざん・ラベル不一致・区切り `0x01` 欠落・$c \ge n$ 等の不正パディングブロック遮断、ライブ 2048-bit 鍵生成＋自己署名検証／暗号化復号スモーク
* **Session 4 追加スイート（`conf_27_pqc`・計 `387` 件 / `System.Security.Cryptography`・全 18 パラメータセット網羅）：**
  * **`MLKem`（FIPS 203 全 3 種：`part1_mlkem.rs` `111` 件：`OsSpecific` `1` / `Exact` `76` / `Error` `34`）：** `Pqc.Capabilities` 動的プローブ、全 9 鍵形式 1B 完全一致＆FIPS 203 KAT、PKCS#8 `seed`/`expandedKey`/`both` 全 3 形式インポート往復、`.NET 11` ⇔ `dotrs` 双方向カプセル化／デカプセル化＆ライブスモーク、暗号文改ざん（先頭・中間・末尾）時の定数時間暗黙拒否 $\bar{K} = \text{Shake256}_{32}(z \parallel c)$ 4 環境完全一致、§7.2 モジュラス違反（`3329` / `4095`）・§7.3 `H(ek)` 破損・`both` 不一致・`NULL` パラメータ DER・異種 OID 拒否
  * **`MLDsa`（FIPS 204 全 3 種：`part2_mldsa.rs` `100` 件＋`part3_mldsa_prehash.rs` `52` 件＋`part3b_mldsa_err.rs` `45` 件 ＝ `197` 件：`Exact` `125` / `Error` `45` / `Changed` `27`）：** 全 9 鍵形式 1B 完全一致＆`.NET 11` KAT、Pure / Context（0B〜255B）双方向クロス検証、`HashML-DSA` カテゴリ強度適合 16 組（`44` 全 8 種 / `65` `>=48B` 5 種 / `87` `64B` 3 種）双方向 `Exact` 32 件・強度未満 8 組スキップなし `Changed` 16 件、ドメイン分離・異種 OID・Context 不一致、`sign_deterministic`/`sign_internal`/外部 `mu`、§7.2 非正規ヒント 4 種・`||z||_\infty` 違反 `false` 一致、`s1/s2`/`t0`/`tr` 破損・`context` 256B・`NULL` パラメータ DER 拒否
  * **`SlhDsa`（FIPS 205 全 12 種：`part4_slhdsa.rs` `79` 件：`Changed` `79`）：** ホスト `.NET 11`（Windows CNG）で `SlhDsa.IsSupported == false` のためスキップせず `PlatformNotSupportedException` 応答確認＋`dotrs` 3 環境完全一致＋NIST ACVP KeyGen `pk` KAT 5 種・IETF RFC 9909 PKCS#8 PEM 完全往復、全 12 セット決定論署名＋5 種改ざん/Context 不一致拒否一括、Fast 系 6 種ライブ Hedged スモーク・`HashSLH-DSA` 全 8 OID・`PK.root` 1bit 破損・`NULL` パラメータ DER・異種 OID 拒否
* **既存 v1.2 統合スイート（`conf_20`〜`conf_24`・計 `895` 件）：**
  * `conf_20_xml_core`（`173` 件）/ `conf_21_xml_xdoc_encoding_security`（`175` 件）/ `conf_22_compression_streams_http`（`448` 件）/ `conf_23_compression_zstd_dict`（`48` 件）/ `conf_24_compression_archives_security`（`51` 件）
* **検証基準（v1.1 数学・Numerics 2 段階 ULP）：**
  1. **第 1 段階：** `dotrs` 3 環境（`dotrs-win` / `dotrs-glibc` / `dotrs-musl`）間で `0 ULP` 完全一致（`NaN` 正規化一致、`±0.0` 符号ビット区別）。
  2. **第 2 段階：** 対 `.NET 11`（`csharp`）精度検証（IEEE 操作・FMA・`Sqrt`・`BitOperations`・`BigInteger` 非対数 `0 ULP`、`MathF` 単一超越 `<= 1 ULP`、`Math` 単一超越 `<= 2 ULP`、`pow` / `log_with_base` / `System.Numerics` / `BigInteger` 対数 `<= 4 ULP`）。
* **最新実機突合サマリ（4 環境フルビルド・16 並列・`results/conformance-report.md`）：**
  * 総合判定：**`PASS（全件適合）`** — 全 28 スイート登録総数 **`5,518`** 件（v1.2 まで `4,651` 件 ＋ `conf_25` `214` 件 ＋ `conf_26` `266` 件 ＋ `conf_27` `387` 件）/ 実行 **`5,518`** 件 / PASS **`5,518`** 件 / **FAIL `0`** 件（`dotrs` 3 環境間 `0 ULP` 不一致 `0 / 974` 件、`System.Security.Cryptography` 累計 **`1,262`** 件、合計ビルド **`4.841 s`**［初回フルコンパイル **`83.433 s`**］、実行所要 **`24.598 s`**）
  * 比較モード別：`Exact` `2,863`（全 PASS）/ `Error` `740`（全 PASS）/ `Changed` `491`（全 PASS）/ `DotrsOnly` `679`（全 PASS）/ `OsSpecific` `37`（全 PASS）/ `Ulp` `708`（全 PASS）
  * 仕様差分注記（`Changed` 計 `491` 件）：
    * 既存 v1.0 / v1.1（`290` 件）：`.NET 11` 側 `ExpM1` / `LogP1` 微小引数桁落ち・`-0.0 → +0.0` 化に対する IEEE 754 高精度維持 `11` 件等。
    * XML 厳格準拠・ゼロトラスト防御（`14` 件）：XXE 外部実体・パラメータ実体拒否 `5` 件、要素接頭辞 `xmlns` 拒否 `1` 件、`XmlWriter` 不正トークン拒否 `6` 件、XSD `double` 正規字句厳格化 `2` 件。
    * Compression RFC 厳格拒否・互換強化・防御（`19` 件）：Deflate/ZLib/GZip 厳格終端・ゴミ検出 `4` 件、HTTP 1B 途中切断厳格検出 `4` 件、Zstandard `WindowLimitExceeded` `1` 件、非 UTF-8 ZIP ファイル名自動復元・`0x7075` フォールバック `5` 件、ZIP/TAR Zip Slip・予約名遮断 `5` 件。
    * Crypto Ext `.NET 11` 標準外アルゴリズム（`52` 件）：`Keccak256`（`9` 件）、`Blake2b`（`23` 件）、`Argon2id`（`20` 件）に対する 3 環境完全一致＋公式 KAT 厳格突合。
    * RSA 厳格検証・RFC 9688 準拠・拡張受理（`10` 件）：1024-bit 脆弱鍵拒否 `1` 件、`d` 単独秘密鍵インポート対応 `1` 件、`ImportParameters` 不正公開鍵パラメータ即時拒否 `4` 件、`VerifyHash` ハッシュ長不一致エラー返却 `1` 件、SHA-3 PKCS#1 v1.5 署名時の RFC 9688 `parameters` ABSENT 対 Windows CNG `NULL` 付与と双方向検証受理 `3` 件。
    * PQC（`conf_27_pqc`・`106` 件）：`MLDsa` 決定論署名・`sign_internal` `9` 件、Windows CNG 未対応の `MLDsa` 外部 `mu`（`SignMu` / `VerifyMu`）`2` 件、`.NET 11` カテゴリ強度下限未満の `HashML-DSA` 8 組（署名・検証）`16` 件、Windows CNG で `SlhDsa.IsSupported == false` のため `PlatformNotSupportedException` 応答確認＋`dotrs` 3 環境完全一致＋KAT 検証とした `SlhDsa` 全 12 セット `79` 件。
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
