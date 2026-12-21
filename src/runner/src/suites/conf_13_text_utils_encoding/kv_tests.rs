use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter};

use super::{check_eq, verify_dotrs_three_ok};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Text";

fn write_opt_str(w: &mut PayloadWriter, val: Option<&str>) {
    match val {
        Some(s) => {
            w.write_bool(true);
            w.write_str(s);
        }
        None => w.write_bool(false),
    }
}

fn read_kv_pairs(r: &mut PayloadReader<'_>) -> Result<Vec<(String, String)>, String> {
    r.read_array(|rr| {
        let k = rr.read_string()?;
        let v = rr.read_string()?;
        Ok((k, v))
    })
}

struct KvInspectView {
    format_id: u8,
    sections: Vec<String>,
    entries: Vec<(String, String)>,
    got_val: Option<String>,
    try_ok: bool,
    try_msg: String,
    dict_pairs: Vec<(String, String)>,
    ordered_pairs: Vec<(String, String)>,
    serialized: String,
    displayed: String,
}

fn decode_kv_inspect(payload: &[u8]) -> Result<KvInspectView, String> {
    let mut r = PayloadReader::new(payload);
    let format_id = r.read_u8()?;
    let sections = r.read_string_array()?;
    let entries = read_kv_pairs(&mut r)?;
    let got_val = r.read_option(|rr| rr.read_string())?;
    let try_ok = r.read_bool()?;
    let try_msg = r.read_string()?;
    let dict_pairs = read_kv_pairs(&mut r)?;
    let ordered_pairs = read_kv_pairs(&mut r)?;
    let serialized = r.read_string()?;
    let displayed = r.read_string()?;
    r.ensure_exhausted()?;
    Ok(KvInspectView {
        format_id,
        sections,
        entries,
        got_val,
        try_ok,
        try_msg,
        dict_pairs,
        ordered_pairs,
        serialized,
        displayed,
    })
}

pub(crate) fn register(reg: &mut SuiteRegistry) {
    // 1. INI 既定 parse とセクション・try_get 検証
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.ParseAndInspect",
        "kv_ini_basic_and_sections",
        CompareMode::DotrsOnly,
        "INI 既定パース・セクション列挙・try_get 取得",
        |w| {
            w.write_u8(0);
            w.write_bool(true);
            w.write_str(
                "global_k = gval\n[server]\nhost = 127.0.0.1\nport = 8080\n[db]\nurl = local\n",
            );
            write_opt_str(w, Some("server"));
            w.write_str("port");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let v = decode_kv_inspect(p)?;
            check_eq("format_id", v.format_id, 0)?;
            check_eq(
                "sections",
                v.sections,
                alloc::vec![String::from("server"), String::from("db")],
            )?;
            check_eq(
                "entries",
                v.entries,
                alloc::vec![
                    (String::from("host"), String::from("127.0.0.1")),
                    (String::from("port"), String::from("8080")),
                ],
            )?;
            check_eq("got_val", v.got_val.as_deref(), Some("8080"))?;
            check_eq("try_ok", v.try_ok, true)?;
            check_eq("try_msg", v.try_msg.as_str(), "8080")?;
            check_eq(
                "ordered_pairs",
                v.ordered_pairs,
                alloc::vec![
                    (String::from("host"), String::from("127.0.0.1")),
                    (String::from("port"), String::from("8080")),
                ],
            )?;
            check_eq("serialized == displayed", v.serialized == v.displayed, true)?;
            Ok(())
        },
    );

    // 2. 重複キー後勝ち & 無所属セクション空文字正規化
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.ParseAndInspect",
        "kv_ini_duplicate_last_wins_and_empty_section",
        CompareMode::DotrsOnly,
        "重複キー後勝ち・無所属セクション \"\" 正規化・不在キー NotFound",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_str("\u{FEFF}mode = debug\nmode = release\n[s]\na = 1\n");
            write_opt_str(w, Some(""));
            w.write_str("missing");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let v = decode_kv_inspect(p)?;
            check_eq(
                "entries(2件重複保持)",
                v.entries,
                alloc::vec![
                    (String::from("mode"), String::from("debug")),
                    (String::from("mode"), String::from("release")),
                ],
            )?;
            check_eq(
                "dict_pairs(後勝ち)",
                v.dict_pairs,
                alloc::vec![(String::from("mode"), String::from("release"))],
            )?;
            check_eq("got_val(不在)", v.got_val, None)?;
            check_eq("try_ok(不在)", v.try_ok, false)?;
            check_eq("try_msg(NotFound)", v.try_msg.as_str(), "NotFound")?;
            Ok(())
        },
    );

    // 3. 空入力・BOM のみの境界
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.ParseAndInspect",
        "kv_empty_and_bom_only",
        CompareMode::DotrsOnly,
        "UTF-8 BOM のみの入力を空ドキュメントとして受理",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_str("\u{FEFF}");
            write_opt_str(w, None);
            w.write_str("k");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let v = decode_kv_inspect(p)?;
            check_eq("sections empty", v.sections.is_empty(), true)?;
            check_eq("entries empty", v.entries.is_empty(), true)?;
            check_eq("serialized empty", v.serialized.as_str(), "")?;
            Ok(())
        },
    );

    // 4. .env 形式（export, 単一/二重引用符エスケープ, インラインコメント）
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.ParseAndInspect",
        "kv_dotenv_escapes_and_comments",
        CompareMode::DotrsOnly,
        ".env export 接頭辞・単一/二重引用符エスケープ・インラインコメント",
        |w| {
            w.write_u8(1);
            w.write_bool(false);
            w.write_str(
                "# 環境設定\nexport APP_ENV=\"prod\" # 本番\nRAW='a\\nb'\nESC=\"line1\\nline2\\t\\\"q\\\"\\\\\\$x\"\nPLAIN=hello # tail\n",
            );
            write_opt_str(w, None);
            w.write_str("ESC");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let v = decode_kv_inspect(p)?;
            check_eq("format_id", v.format_id, 1)?;
            check_eq(
                "ordered_pairs",
                v.ordered_pairs,
                alloc::vec![
                    (String::from("APP_ENV"), String::from("prod")),
                    (String::from("RAW"), String::from("a\\nb")),
                    (String::from("ESC"), String::from("line1\nline2\t\"q\"\\$x")),
                    (String::from("PLAIN"), String::from("hello")),
                ],
            )?;
            check_eq("got_val", v.got_val.as_deref(), Some("line1\nline2\t\"q\"\\$x"))?;
            Ok(())
        },
    );

    // 5. .properties 形式（継続行, \uXXXX, サロゲートペア, 空白/コロン区切り）
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.ParseAndInspect",
        "kv_properties_escapes_and_continuation",
        CompareMode::DotrsOnly,
        ".properties 継続行・\\uXXXX・サロゲートペア・区切り文字各種",
        |w| {
            w.write_u8(2);
            w.write_bool(false);
            w.write_str(
                "# comment\n! bang comment\napp.greeting : \\u3053\\u3093\\u306b\\u3061\\u306f\nmulti = abc\\\n   def\nsurrogate = \\uD83D\\uDE00\nspace_sep value1\n",
            );
            write_opt_str(w, None);
            w.write_str("app.greeting");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let v = decode_kv_inspect(p)?;
            check_eq("format_id", v.format_id, 2)?;
            check_eq(
                "ordered_pairs",
                v.ordered_pairs,
                alloc::vec![
                    (String::from("app.greeting"), String::from("こんにちは")),
                    (String::from("multi"), String::from("abcdef")),
                    (String::from("surrogate"), String::from("😀")),
                    (String::from("space_sep"), String::from("value1")),
                ],
            )?;
            Ok(())
        },
    );

    // 6. 非破壊編集ラウンドトリップ (INI: CRLF・コメント・空行・引用符・インライン維持)
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.EditRoundTrip",
        "kv_ini_nondestructive_edit_crlf_roundtrip",
        CompareMode::DotrsOnly,
        "INI 非破壊編集（CRLF・コメント・空行・引用符・インラインコメント維持）",
        |w| {
            w.write_u8(0);
            w.write_str("# 先頭コメント\r\n\r\napp = \"old\" ; インライン\r\ntemp = drop\r\n[server]\r\nport = 8080\r\n");
            w.write_u32(6);
            // set app -> new
            w.write_u8(0);
            write_opt_str(w, None);
            w.write_str("app");
            w.write_str("new");
            // set added -> val
            w.write_u8(0);
            write_opt_str(w, None);
            w.write_str("added");
            w.write_str("val");
            // remove temp
            w.write_u8(1);
            write_opt_str(w, None);
            w.write_str("temp");
            w.write_str("");
            // remove missing
            w.write_u8(1);
            write_opt_str(w, None);
            w.write_str("missing");
            w.write_str("");
            // set_in_section server port -> 9090
            w.write_u8(0);
            write_opt_str(w, Some("server"));
            w.write_str("port");
            w.write_str("9090");
            // set_in_section cache ttl -> 60 (新セクション追加)
            w.write_u8(0);
            write_opt_str(w, Some("cache"));
            w.write_str("ttl");
            w.write_str("60");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let out_text = r.read_string()?;
            let sections = r.read_string_array()?;
            let removed = r.read_array(|rr| rr.read_option(|rrr| rrr.read_string()))?;
            let default_fmt = r.read_u8()?;
            r.ensure_exhausted()?;

            let expected = "# 先頭コメント\r\n\r\napp = \"new\" ; インライン\r\nadded = val\r\n[server]\r\nport = 9090\r\n[cache]\r\nttl = 60\r\n";
            check_eq("out_text", out_text.as_str(), expected)?;
            check_eq("sections", sections, alloc::vec![String::from("server"), String::from("cache")])?;
            check_eq("removed", removed, alloc::vec![Some(String::from("drop")), None])?;
            check_eq("default_fmt", default_fmt, 0)?;
            Ok(())
        },
    );

    // 7. .env / .properties 編集ラウンドトリップ（再エスケープ・新規作成）
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueDocument.EditRoundTrip",
        "kv_properties_edit_escape_roundtrip",
        CompareMode::DotrsOnly,
        ".properties 非破壊編集と \\n・日本語エスケープ再出力",
        |w| {
            w.write_u8(2);
            w.write_str("# props header\na=1\n");
            w.write_u32(2);
            w.write_u8(0);
            write_opt_str(w, None);
            w.write_str("a");
            w.write_str("x\ny");
            w.write_u8(0);
            write_opt_str(w, None);
            w.write_str("jp");
            w.write_str("あ");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let out_text = r.read_string()?;
            let _sections = r.read_string_array()?;
            let _removed = r.read_array(|rr| rr.read_option(|rrr| rrr.read_string()))?;
            let _default_fmt = r.read_u8()?;
            r.ensure_exhausted()?;

            if !out_text.starts_with("# props header\n") {
                return Err(format!("ヘッダコメントが消失しました: {out_text}"));
            }
            if !out_text.contains("a=x\\ny\n") {
                return Err(format!("改行エスケープが不正です: {out_text}"));
            }
            if !out_text.contains("jp=あ\n") {
                return Err(format!("日本語エントリ出力が不正です: {out_text}"));
            }
            Ok(())
        },
    );

    // 8. KeyValueText ヘルパー（parse_ini / parse_dotenv / parse_properties / parse_to_dictionary）
    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueText.Helpers",
        "kv_text_parse_to_dictionary_flatten",
        CompareMode::DotrsOnly,
        "KeyValueText::parse_to_dictionary INI セクションフラット展開",
        |w| {
            w.write_u8(1);
            w.write_u8(0);
            w.write_str("app = dotrs\n[server]\nport = 8080\nhost = 127.0.0.1\n");
            w.write_str("");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let pairs = read_kv_pairs(&mut r)?;
            r.ensure_exhausted()?;
            check_eq(
                "flattened dict",
                pairs,
                alloc::vec![
                    (String::from("app"), String::from("dotrs")),
                    (String::from("server.host"), String::from("127.0.0.1")),
                    (String::from("server.port"), String::from("8080")),
                ],
            )?;
            Ok(())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.KeyValueText.Helpers",
        "kv_text_parse_dotenv_helper",
        CompareMode::DotrsOnly,
        "KeyValueText::parse_dotenv ヘルパー",
        |w| {
            w.write_u8(0);
            w.write_u8(1);
            w.write_str("export K=V\n");
            w.write_str("K");
        },
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let got = r.read_option(|rr| rr.read_string())?;
            let out_text = r.read_string()?;
            r.ensure_exhausted()?;
            check_eq("got", got.as_deref(), Some("V"))?;
            check_eq("out_text", out_text.as_str(), "export K=V\n")?;
            Ok(())
        },
    );

    // 9. KeyValueError 構文エラー詳細検査 (INI / DotEnv / Properties)
    let err_cases: &[(&str, u8, &str, u32)] = &[
        (
            "kv_err_ini_unclosed_section_line2",
            0,
            "ok=1\n[unclosed\n",
            2,
        ),
        ("kv_err_ini_missing_equals", 0, "no_equals_here\n", 1),
        ("kv_err_ini_empty_section", 0, "[]\n", 1),
        ("kv_err_dotenv_space_in_key", 1, "BAD KEY=1\n", 1),
        (
            "kv_err_dotenv_unclosed_quote",
            1,
            "A=1\nUNCLOSED=\"abc\n",
            2,
        ),
        (
            "kv_err_dotenv_trailing_after_quote",
            1,
            "Q=\"abc\" extra\n",
            1,
        ),
        ("kv_err_props_invalid_unicode_hex", 2, "k=\\u12G4\n", 1),
        ("kv_err_props_short_unicode", 2, "k=\\u12\n", 1),
        ("kv_err_props_bad_surrogate", 2, "k=\\uD800\\u0041\n", 1),
        ("kv_err_props_empty_key", 2, "=val\n", 1),
    ];

    for &(case_name, fmt_id, input_text, expected_line) in err_cases {
        let verifier = match expected_line {
            1 => verify_kv_err_line1,
            _ => verify_kv_err_line2,
        };
        reg.add_with_verifier(
            NS,
            "System.Text.KeyValueDocument.ParseErrorDetail",
            case_name,
            CompareMode::DotrsOnly,
            format!("構文エラー検出 fmt={fmt_id}, line={expected_line}"),
            |w| {
                w.write_u8(fmt_id);
                w.write_str(input_text);
            },
            verifier,
        );
    }
}

fn verify_kv_err_with_line(resp: &FourEnvResponses, expected_line: u32) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(p);
    let line = r.read_u32()?;
    let msg = r.read_string()?;
    let disp = r.read_string()?;
    let sample_disp = r.read_string()?;
    r.ensure_exhausted()?;

    check_eq("err.line()", line, expected_line)?;
    if msg.is_empty() {
        return Err(String::from("KeyValueError::message() が空です"));
    }
    if !disp.contains("キー・値テキスト解析エラー") {
        return Err(format!("Display 形式不正: {disp}"));
    }
    check_eq(
        "KeyValueError::new(0, ...)",
        sample_disp.as_str(),
        "キー・値テキスト解析エラー: カスタム静的メッセージ",
    )?;
    Ok(())
}

fn verify_kv_err_line1(resp: &FourEnvResponses) -> Result<(), String> {
    verify_kv_err_with_line(resp, 1)
}

fn verify_kv_err_line2(resp: &FourEnvResponses) -> Result<(), String> {
    verify_kv_err_with_line(resp, 2)
}
