use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter};

use super::part1::{assert_dotrs_3env_equal, expect_err, expect_ok};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Text.Json";

pub fn register(reg: &mut SuiteRegistry) {
    // 10. NumberPrecision
    let num_cases: [(&str, &str, &str); 6] = [
        ("i64_min", "-9223372036854775808", "i64::MIN 精度保持"),
        ("i64_max", "9223372036854775807", "i64::MAX 精度保持"),
        ("u64_max", "18446744073709551615", "u64::MAX 精度保持"),
        ("above_f64_safe_int", "9007199254740993", "2^53+1 精度保持"),
        (
            "above_i64_max",
            "9223372036854775808",
            "i64::MAX+1 (u64のみSome)",
        ),
        ("negative_one", "-1", "-1 (i64のみSome)"),
    ];
    for (name, input, summary) in num_cases {
        let json = String::from(input);
        reg.add(
            NS,
            "System.Text.Json.JsonValue.NumberPrecision",
            name,
            CompareMode::Exact,
            summary,
            move |w| w.write_str(&json),
        );
    }

    // 11. KindClassification
    for (name, input) in [
        ("null", "null"),
        ("number", "42"),
        ("string", r#""abc""#),
        ("array", "[]"),
        ("object", "{}"),
    ] {
        let json = String::from(input);
        reg.add(
            NS,
            "System.Text.Json.JsonValue.KindClassification",
            format!("kind_{name}"),
            CompareMode::Exact,
            format!("JsonValueKind::{name}"),
            move |w| w.write_str(&json),
        );
    }
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.KindClassification",
        "kind_bool_true_changed",
        CompareMode::Changed,
        "true 種別 (.NET=True vs dotrs=Bool)",
        |w| w.write_str("true"),
        verify_kind_true_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.KindClassification",
        "kind_bool_false_changed",
        CompareMode::Changed,
        "false 種別 (.NET=False vs dotrs=Bool)",
        |w| w.write_str("false"),
        verify_kind_false_changed,
    );

    // 12. SafeIndex
    reg.add(
        NS,
        "System.Text.Json.JsonValue.SafeIndex",
        "existing_object_key",
        CompareMode::Exact,
        "存在するオブジェクトキー参照",
        |w| write_index_args(w, r#"{"a":42}"#, 0, "a", "", 0),
    );
    reg.add(
        NS,
        "System.Text.Json.JsonValue.SafeIndex",
        "existing_array_index",
        CompareMode::Exact,
        "存在する配列要素参照",
        |w| write_index_args(w, "[10,20,30]", 1, "", "", 1),
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.SafeIndex",
        "array_out_of_bounds_changed",
        CompareMode::Changed,
        "配列範囲外アクセス (.NET=例外 vs dotrs=Null)",
        |w| write_index_args(w, "[10,20]", 1, "", "", 99),
        verify_safe_index_null_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.SafeIndex",
        "scalar_key_mismatch_changed",
        CompareMode::Changed,
        "スカラーへのキーアクセス (.NET=例外 vs dotrs=Null)",
        |w| write_index_args(w, "123", 0, "k", "", 0),
        verify_safe_index_null_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.SafeIndex",
        "deep_missing_chain_changed",
        CompareMode::Changed,
        "不在チェーンアクセス (.NET=例外 vs dotrs=Null)",
        |w| write_index_args(w, r#"{"a":1}"#, 2, "missing", "deep", 99),
        verify_safe_index_null_changed,
    );

    // 13. JsonObject OrderAndMutation
    reg.add(
        NS,
        "System.Text.Json.JsonObject.OrderAndMutation",
        "preserve_insertion_and_overwrite_order",
        CompareMode::Exact,
        "挿入・上書き位置保持・削除・追加順序一致",
        |_| {},
    );

    // 14. JsonWriter WriteDocument & RejectNonFinite & ControlEscapes
    reg.add(
        NS,
        "System.Text.Json.JsonWriter.WriteDocument",
        "pretty_empty_containers_single_line",
        CompareMode::Exact,
        "pretty=true 空配列・空オブジェクト1行維持",
        |w| {
            w.write_bool(true);
            w.write_u8(0);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonWriter.WriteDocument",
        "compact_complex_document",
        CompareMode::Exact,
        "コンパクト複合ドキュメント直接UTF-8書込",
        |w| {
            w.write_bool(false);
            w.write_u8(1);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonWriter.WriteDocument",
        "pretty_complex_document",
        CompareMode::Exact,
        "インデント複合ドキュメント直接UTF-8書込",
        |w| {
            w.write_bool(true);
            w.write_u8(1);
        },
    );
    reg.add(
        NS,
        "System.Text.Json.JsonWriter.WriteDocument",
        "standard_escapes_and_utf8",
        CompareMode::Exact,
        "引用符・バックスラッシュ・改行・タブ・スラッシュ・UTF-8(BMP)出力",
        |w| {
            w.write_bool(false);
            w.write_u8(2);
        },
    );
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonWriter.WriteDocument",
        "surrogate_emoji_utf8_changed",
        CompareMode::Changed,
        "BMP外絵文字書込 (.NET=\\uD83D\\uDE80 vs dotrs=UTF-8生出力)",
        |w| {
            w.write_bool(false);
            w.write_u8(3);
        },
        verify_writer_surrogate_changed,
    );
    for (name, kind, summary) in [
        ("nan", 0u8, "NaN 書込拒否"),
        ("pos_inf", 1u8, "+Infinity 書込拒否"),
        ("neg_inf", 2u8, "-Infinity 書込拒否"),
    ] {
        reg.add(
            NS,
            "System.Text.Json.JsonWriter.RejectNonFinite",
            name,
            CompareMode::Error,
            summary,
            move |w| w.write_u8(kind),
        );
    }
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonWriter.ControlEscapes",
        "bs_ff_ctrl_hex_changed",
        CompareMode::Changed,
        "0x08/0x0C/0x01/0x1F エスケープ形式 (.NET=\\u0008等 vs dotrs=\\b\\f小文字16進)",
        |w| w.write_str("\u{0008}\u{000C}\u{0001}\u{001F}"),
        verify_control_escapes_changed,
    );
}

fn write_index_args(w: &mut PayloadWriter, json: &str, op: u8, k1: &str, k2: &str, idx: u32) {
    w.write_str(json);
    w.write_u8(op);
    w.write_str(k1);
    w.write_str(k2);
    w.write_u32(idx);
}

fn verify_kind_true_changed(resp: &FourEnvResponses) -> Result<(), String> {
    verify_kind_bool_common(resp, "True")
}

fn verify_kind_false_changed(resp: &FourEnvResponses) -> Result<(), String> {
    verify_kind_bool_common(resp, "False")
}

fn verify_kind_bool_common(resp: &FourEnvResponses, expected_orig: &str) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_o = PayloadReader::new(&o.payload);
    let o_kind = r_o.read_str()?;
    r_o.ensure_exhausted()?;
    if o_kind != expected_orig {
        return Err(format!(
            "[csharp] 期待 \"{expected_orig}\" に対し \"{o_kind}\""
        ));
    }

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r_w = PayloadReader::new(&w.payload);
    let w_kind = r_w.read_str()?;
    r_w.ensure_exhausted()?;
    if w_kind != "Bool" {
        return Err(format!("[dotrs] 期待 \"Bool\" に対し \"{w_kind}\""));
    }
    Ok(())
}

fn verify_safe_index_null_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    expect_err("csharp", orig)?;

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r = PayloadReader::new(&w.payload);
    let is_null = r.read_bool()?;
    let opt_val = r.read_option(|pr| pr.read_i64())?;
    r.ensure_exhausted()?;
    if !is_null || opt_val.is_some() {
        return Err(format!(
            "[dotrs] Null 参照期待に対し is_null={is_null}, val={opt_val:?}"
        ));
    }
    Ok(())
}

fn verify_control_escapes_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_o = PayloadReader::new(&o.payload);
    let o_raw = r_o.read_str()?;
    r_o.ensure_exhausted()?;
    if !o_raw.starts_with('"')
        || !o_raw.ends_with('"')
        || (!o_raw.contains("\\u0008") && !o_raw.contains("\\b"))
    {
        return Err(format!("[csharp] 制御エスケープ出力が想定外: {o_raw}"));
    }

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r_w = PayloadReader::new(&w.payload);
    let w_raw = r_w.read_str()?;
    r_w.ensure_exhausted()?;
    let expected = r#""\b\f\u0001\u001f""#;
    if w_raw != expected {
        return Err(format!("[dotrs] 期待 {expected} に対し {w_raw}"));
    }
    Ok(())
}

fn verify_writer_surrogate_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let mut r_o = PayloadReader::new(&o.payload);
    let o_bytes = r_o.read_bytes()?;
    r_o.ensure_exhausted()?;
    let expected_orig = br#"{"emoji":"\uD83D\uDE80"}"#;
    if o_bytes != expected_orig {
        return Err(format!(
            "[csharp] 期待 {:?} に対し {:?}",
            String::from_utf8_lossy(expected_orig),
            String::from_utf8_lossy(o_bytes)
        ));
    }

    let w = assert_dotrs_3env_equal(resp)?;
    let mut r_w = PayloadReader::new(&w.payload);
    let w_bytes = r_w.read_bytes()?;
    r_w.ensure_exhausted()?;
    let expected_dotrs = "{\"emoji\":\"🚀\"}".as_bytes();
    if w_bytes != expected_dotrs {
        return Err(format!(
            "[dotrs] 期待 {:?} に対し {:?}",
            String::from_utf8_lossy(expected_dotrs),
            String::from_utf8_lossy(w_bytes)
        ));
    }
    Ok(())
}
