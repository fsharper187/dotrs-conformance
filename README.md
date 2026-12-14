# dotrs-conformance

`dotrs` と `.NET 11` 標準ライブラリの同名機能における入出力の同一性を検証するための適合テスト（Conformance Test Suite）です。

## 検証対象とアーキテクチャ

`.NET 11` の実行結果・仕様を正（オラクル）とし、`dotrs`（`#![no_std]` + `alloc` / 外部クレート依存ゼロ）の同名機能が以下の全 3 環境で同一の振る舞いとなることを検証します。

* **Windows**（Win32 API 直結）
* **Linux (`glibc`)**（WSL Debian）
* **Linux (`musl`)**（WSL Alpine）

（※テストケースは [dotrs-doc](https://github.com/fsharper187/dotrs-doc) の公開 API リファレンスおよび意図的な Rust 向け仕様差分定義に基づいて構築します。）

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
