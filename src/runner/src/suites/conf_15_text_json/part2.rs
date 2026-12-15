use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Text.Json";

pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonSerializer.StreamAndAsync",
        "stream_writer_async_and_io_error",
        CompareMode::DotrsOnly,
        "serialize_to_vec/writer/async, deserialize_bytes/reader_async, write_line*, IoError",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonTraits.BuiltinsRoundTrip",
        "builtins_all_types_roundtrip",
        CompareMode::DotrsOnly,
        "プリミティブ/日時/Guid/Version/SemVer/PathBuf/OrderedDictionary/タプル等往復",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonTraits.HelpersAndErrors",
        "extract_helpers_and_boundary_errors",
        CompareMode::DotrsOnly,
        "extract_object_field*, is_json_null, missing_field_value, 境界エラー",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonError.Inspect",
        "error_kind_position_and_display",
        CompareMode::DotrsOnly,
        "JsonErrorKind 19種・offset/line/column・Display・From<IoError>",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.AccessorsAndConversions",
        "accessors_mutators_and_from_conversions",
        CompareMode::DotrsOnly,
        "is_*/as_*/get/get_index/to_string_pretty/From<NaN->Null> 等",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonValue.PointerAndMergePatch",
        "rfc6901_pointer_and_rfc7396_merge_patch",
        CompareMode::DotrsOnly,
        "RFC6901 pointer/pointer_mut と RFC7396 merge_patch (深さ上限64安全停止含む)",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonNumber.Operations",
        "number_variants_const_eq_display",
        CompareMode::DotrsOnly,
        "JsonNumber from_*/is_*/as_*, 非有限拒否, 表現区別PartialEq, Display",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonObject.Operations",
        "object_api_case_insensitive_eq_iter",
        CompareMode::DotrsOnly,
        "with_capacity/count/get_ignore_case/PartialEq/iter_mut/Index<&str>/clear",
        |_| {},
        verify_dotrs_ok,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Json.JsonWriter.OptionsAndHelpers",
        "writer_ignore_null_helpers_panic_free_end",
        CompareMode::DotrsOnly,
        "ignore_null_fields/as_str/into_string/write_f64(3.0)/空スコープend_*",
        |_| {},
        verify_dotrs_ok,
    );

    let ndjson_cases: [(u8, &str, &str); 5] = [
        (
            0,
            "bom_empty_lines_crlf_lf_line_number",
            "BOM除去・空行スキップ・CRLF/LF混在・line_number・EOF冪等・into_inner",
        ),
        (
            1,
            "chunked_read_and_over_4096_long_line",
            "2バイト分割読取と4096Bバッファ境界跨ぎ長大行",
        ),
        (
            2,
            "with_options_jsonc_and_write_line_roundtrip",
            "with_options(JSONC/大文字小文字無視)とwrite_line*往復",
        ),
        (
            3,
            "async_next_value_and_next_item_roundtrip",
            "next_value_async / next_item_async と write_line_async 往復",
        ),
        (
            4,
            "error_line_numbers_syntax_type_utf8_io",
            "構文・型不一致・不正UTF-8・I/Oエラー時の行番号付きJsonError",
        ),
    ];
    for (scenario, name, summary) in ndjson_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.Json.JsonLinesReader.Suite",
            name,
            CompareMode::DotrsOnly,
            summary,
            move |w| w.write_u8(scenario),
            verify_dotrs_ok,
        );
    }

    let macro_cases: [(u8, &str, &str); 3] = [
        (
            0,
            "json_macro_literals_nested_and_enum",
            "json! リテラル・末尾カンマ・ネスト・式/enum埋め込み",
        ),
        (
            1,
            "impl_json_struct_rename_default_missing_error",
            "impl_json_struct! リネーム・遅延デフォルト・MissingField・TypeMismatch・null除外",
        ),
        (
            2,
            "impl_json_enum_roundtrip_and_errors",
            "impl_json_enum! 往復・case-insensitive・InvalidValue・From<Enum>",
        ),
    ];
    for (scenario, name, summary) in macro_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.Json.JsonMacros.Suite",
            name,
            CompareMode::DotrsOnly,
            summary,
            move |w| w.write_u8(scenario),
            verify_dotrs_ok,
        );
    }
}

fn verify_dotrs_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let w = expect_ok_str("dotrs-win", &resp.win)?;
    let g = expect_ok_str("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_str("dotrs-musl", &resp.musl)?;
    if w != "ok" {
        return Err(format!("[dotrs-win] 期待 \"ok\" に対し \"{w}\""));
    }
    if g != w {
        return Err(format!("[dotrs-glibc] 応答不一致: \"{g}\" != \"{w}\""));
    }
    if m != w {
        return Err(format!("[dotrs-musl] 応答不一致: \"{m}\" != \"{w}\""));
    }
    Ok(())
}

fn expect_ok_str(env: &str, res: &Result<RpcOutcome, String>) -> Result<String, String> {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    if out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&out.payload);
        return Err(format!("[{env}] {:?}: {detail}", out.status));
    }
    let mut r = PayloadReader::new(&out.payload);
    let text = r.read_string()?;
    r.ensure_exhausted()?;
    Ok(text)
}
