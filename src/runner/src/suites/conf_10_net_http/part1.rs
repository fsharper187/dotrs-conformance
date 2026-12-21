use dotrs_conformance_shared::PayloadWriter;

use super::verifiers;
use crate::engine::{CompareMode, SuiteRegistry};

pub(super) const NS: &str = "System.Net.Http";

fn write_header_ops(w: &mut PayloadWriter, ops: &[(u8, &str, &str)], query: &str) {
    w.write_array(ops, |pw, (op, k, v)| {
        pw.write_u8(*op);
        pw.write_str(k);
        pw.write_str(v);
    });
    w.write_str(query);
}

pub(super) fn write_pairs(w: &mut PayloadWriter, pairs: &[(&str, &str)]) {
    w.write_array(pairs, |pw, (k, v)| {
        pw.write_str(k);
        pw.write_str(v);
    });
}

/// `conf-10` 前半1（HttpHeaders, HttpContent）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // --- 1. HttpHeaders ---
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "複数値追加・大小文字非区別検索",
        CompareMode::Exact,
        "Set-Cookie/set-cookie 複数値追加後 SET-COOKIE 検索",
        |w| {
            write_header_ops(
                w,
                &[
                    (0, "Set-Cookie", "sid=1"),
                    (0, "X-Other", "ignore"),
                    (0, "set-cookie", "theme=dark"),
                ],
                "SET-COOKIE",
            );
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "上書きsetと削除remove・clear",
        CompareMode::Exact,
        "set上書き・remove削除・clear後検索",
        |w| {
            write_header_ops(
                w,
                &[
                    (0, "X-Custom", "a"),
                    (0, "x-custom", "b"),
                    (1, "X-CUSTOM", "final"),
                    (0, "X-Temp", "temp"),
                    (2, "x-temp", ""),
                ],
                "x-custom",
            );
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "不在ヘッダー検索とタブ文字許容",
        CompareMode::Exact,
        "水平タブを含む値追加後・不在キー検索",
        |w| {
            write_header_ops(w, &[(0, "X-Tab", "v1\tv2")], "X-Missing");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "CRLFインジェクション値拒否",
        CompareMode::Error,
        "値に \\r\\n を含むヘッダー追加",
        |w| {
            write_header_ops(w, &[(0, "X-Bad", "ok\r\nEvil: 1")], "X-Bad");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "NUL制御文字と不正ヘッダー名拒否",
        CompareMode::Error,
        "空白入りヘッダー名とNUL文字拒否",
        |w| {
            write_header_ops(w, &[(0, "Bad Name", "val")], "Bad Name");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.OpsAndQuery",
        "空ヘッダー名拒否",
        CompareMode::Error,
        "空文字列ヘッダー名",
        |w| {
            write_header_ops(w, &[(0, "", "val")], "");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        "Basic認証ヘッダー生成",
        CompareMode::Exact,
        "alice:s3cr3t -> Basic YWxpY2U6czNjcjN0",
        |w| {
            w.write_u8(0);
            w.write_str("alice");
            w.write_str("s3cr3t");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        "Bearer認証ヘッダー生成",
        CompareMode::Exact,
        "Bearer jwt-token-01",
        |w| {
            w.write_u8(1);
            w.write_str("jwt-token-01");
            w.write_str("");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpHeaders.BasicAndBearerAuth",
        "BearerトークンCRLF空白拒否",
        CompareMode::Error,
        "空白入り Bearer トークン",
        |w| {
            w.write_u8(1);
            w.write_str("bad token\r\n");
            w.write_str("");
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "挿入順維持・set位置保持・UTF8値・HeaderValues",
        CompareMode::DotrsOnly,
        "with_capacity/is_empty/iter/UTF-8値",
        |w| w.write_u8(0),
        verifiers::verify_headers_dotrs_order_and_utf8,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "ContentLength重複・chunked・KeepAlive・ProxyAuth",
        CompareMode::DotrsOnly,
        "プロトコル解析ヘルパー一式",
        |w| w.write_u8(1),
        verifiers::verify_headers_dotrs_protocol_helpers,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "矛盾ContentLength拒否",
        CompareMode::DotrsOnly,
        "Content-Length: 10, 20",
        |w| w.write_u8(2),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "非数値ContentLength拒否",
        CompareMode::DotrsOnly,
        "Content-Length: abc",
        |w| w.write_u8(3),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "Basic認証ユーザー名コロン拒否",
        CompareMode::DotrsOnly,
        "username=a:b",
        |w| w.write_u8(4),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpHeaders.DotrsFeatures",
        "空Bearerトークン拒否",
        CompareMode::DotrsOnly,
        "token=\"\"",
        |w| w.write_u8(5),
        verifiers::verify_dotrs_expected_error,
    );

    // --- 2. HttpContent ---
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "空コンテンツ構築",
        CompareMode::Exact,
        "empty() -> len=0, ct=None",
        |w| {
            w.write_u8(0);
            w.write_bytes(&[]);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "バイナリコンテンツ構築",
        CompareMode::Exact,
        "bytes([0x00,0xFF,0x80,0x10])",
        |w| {
            w.write_u8(1);
            w.write_bytes(&[0x00, 0xFF, 0x80, 0x10]);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "UTF8テキストコンテンツ構築",
        CompareMode::Exact,
        "text(\"こんにちは dotrs🚀\")",
        |w| {
            w.write_u8(2);
            w.write_bytes("こんにちは dotrs🚀".as_bytes());
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FactoryAndRead",
        "JSONテキストコンテンツ構築",
        CompareMode::Exact,
        "json(\"{\\\"ok\\\":true}\")",
        |w| {
            w.write_u8(3);
            w.write_bytes(br#"{"ok":true}"#);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FormUrlEncoded",
        "フォームURLエンコード空と日本語",
        CompareMode::Exact,
        "空配列および日本語エンコード",
        |w| write_pairs(w, &[("q", "Rust"), ("lang", "日本語")]),
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.FormUrlEncoded",
        "フォームURLエンコード空ペア",
        CompareMode::Exact,
        "空スライス &[]",
        |w| write_pairs(w, &[]),
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.FormUrlEncoded",
        "フォーム空白エンコード差分(+と%20)",
        CompareMode::Changed,
        "msg=hello world & plus=a+b",
        |w| write_pairs(w, &[("msg", "hello world"), ("plus", "a+b")]),
        verifiers::verify_content_form_space_changed,
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.WithContentType",
        "Content-Type上書き正常",
        CompareMode::Exact,
        "application/xml; charset=utf-8",
        |w| {
            w.write_bytes(b"<root/>");
            w.write_str("application/xml; charset=utf-8");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.WithContentType",
        "Content-TypeのCRLF拒否",
        CompareMode::Error,
        "text/plain\\r\\nX-Bad: 1",
        |w| {
            w.write_bytes(b"data");
            w.write_str("text/plain\r\nX-Bad: 1");
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "JsonValue動的構築と解析往復",
        CompareMode::Exact,
        "json_value/parse_json 日本語項目",
        |w| {
            w.write_u8(0);
            w.write_str(r#"{"name":"テスト","count":42,"active":true}"#);
            w.write_i32(0);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "構造体JSONシリアライズ・デシリアライズ",
        CompareMode::Exact,
        "from_json/deserialize_json 境界値",
        |w| {
            w.write_u8(1);
            w.write_str("構造体🚀");
            w.write_i32(-99);
            w.write_bool(true);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "不正JSON構文拒否",
        CompareMode::Error,
        "{bad json",
        |w| {
            w.write_u8(2);
            w.write_str("{bad json");
            w.write_i32(0);
            w.write_bool(false);
        },
    );
    reg.add(
        NS,
        "System.Net.Http.HttpContent.JsonRoundTrip",
        "NaN浮動小数点シリアライズ拒否",
        CompareMode::Error,
        "f64::NAN -> JsonError",
        |w| {
            w.write_u8(3);
            w.write_str("");
            w.write_i32(0);
            w.write_bool(false);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "as_strとinto_string正常UTF8",
        CompareMode::DotrsOnly,
        "こんにちは dotrs🚀",
        |w| w.write_u8(0),
        verifiers::verify_content_dotrs_utf8_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "as_str不正UTF8拒否",
        CompareMode::DotrsOnly,
        "[0xFF, 0xFE, 0x80]",
        |w| w.write_u8(1),
        verifiers::verify_dotrs_expected_error,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "parse_form_urlencoded解析",
        CompareMode::DotrsOnly,
        "msg=hello+world%21&lang=日本語",
        |w| w.write_u8(2),
        verifiers::verify_content_dotrs_form_parse_ok,
    );
    reg.add_with_verifier(
        NS,
        "System.Net.Http.HttpContent.DotrsFeatures",
        "parse_form_urlencoded不正%ZZ拒否",
        CompareMode::DotrsOnly,
        "bad=%ZZ",
        |w| w.write_u8(3),
        verifiers::verify_dotrs_expected_error,
    );
}
