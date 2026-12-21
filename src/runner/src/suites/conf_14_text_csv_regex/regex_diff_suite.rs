use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::regex_suite::write_search_args;
use super::{check_dotrs_three_eq_err, check_dotrs_three_eq_ok};

const NS_REGEX: &str = "System.Text.RegularExpressions";
const OPT_NONE: u32 = 0;
const OPT_IGNORE_CASE: u32 = 1 << 0;

pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_diff_utf8_vs_utf16_hiragana_digits",
        CompareMode::Changed,
        "UTF-8 バイト位置 (dotrs=9) vs UTF-16 文字位置 (.NET=3) [あいう123えお]",
        |w| write_search_args(w, r"\d+", OPT_NONE, "あいう123えお"),
        verify_pos_hiragana_digits,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_diff_utf8_vs_utf16_hiragana_span",
        CompareMode::Changed,
        "UTF-8 バイト長 (dotrs=9) vs UTF-16 文字長 (.NET=3) [abcあいうxyz]",
        |w| write_search_args(w, r"[あ-ん]+", OPT_NONE, "abcあいうxyz"),
        verify_pos_hiragana_span,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_diff_utf8_vs_utf16_emoji_surrogate_pair",
        CompareMode::Changed,
        "サロゲートペア絵文字 (dotrs=(5,5)) vs (.NET=(3,3)) [A🚀B🦀C]",
        |w| write_search_args(w, r"B🦀", OPT_NONE, "A🚀B🦀C"),
        verify_pos_emoji_surrogate,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.EnumerateMatches",
        "regex_diff_utf8_vs_utf16_enumerate_matches",
        CompareMode::Changed,
        "ValueMatch 絵文字跨ぎ位置 (dotrs=(4,1),(9,2)) vs (.NET=(2,1),(5,2))",
        |w| write_search_args(w, r"[a-z]+", OPT_NONE, "🚀a🦀bb"),
        verify_enumerate_emoji,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_diff_utf8_vs_utf16_named_group",
        CompareMode::Changed,
        "名前付きグループ絵文字位置 (dotrs=(4,4)) vs (.NET=(2,2))",
        |w| write_search_args(w, r"値=(?<v>🦀)", OPT_NONE, "値=🦀,次=1"),
        verify_pos_named_group_emoji,
    );

    let unsupported_cases: &[(&str, &str, &str, &str)] = &[
        (
            "regex_diff_unsupported_backref_numbered",
            r"(a)\1",
            "aa",
            "後方参照 \\1 (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_backref_named",
            r"(?<w>a)\k<w>",
            "aa",
            "名前付き後方参照 \\k<w> (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_lookahead_pos",
            r"a(?=b)",
            "ab",
            "肯定先読み (?=...) (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_lookahead_neg",
            r"a(?!b)",
            "ac",
            "否定先読み (?!...) (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_lookbehind_pos",
            r"(?<=a)b",
            "ab",
            "肯定後読み (?<=...) (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_lookbehind_neg",
            r"(?<!a)b",
            "cb",
            "否定後読み (?<!...) (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_atomic_group",
            r"(?>a+)b",
            "aaab",
            "アトミックグループ (?>...) (dotrs UnsupportedFeature vs .NET 受理)",
        ),
        (
            "regex_diff_unsupported_unicode_property",
            r"\p{Nd}+",
            "123",
            "Unicode プロパティ \\p{Nd} (dotrs UnsupportedFeature vs .NET 受理)",
        ),
    ];

    for &(case_name, pat, input, summary) in unsupported_cases {
        reg.add_with_verifier(
            NS_REGEX,
            "System.Text.RegularExpressions.Regex.IsMatch",
            case_name,
            CompareMode::Changed,
            summary,
            |w| write_search_args(w, pat, OPT_NONE, input),
            verify_unsupported_feature_diff,
        );
    }

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.IsMatch",
        "regex_diff_ascii_digits_vs_unicode_digits",
        CompareMode::Changed,
        "\\d ASCII限定 (dotrs=false) vs Unicode Nd (.NET=true) [１２３]",
        |w| write_search_args(w, r"^\d+$", OPT_NONE, "１２３"),
        verify_csharp_true_dotrs_false,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.IsMatch",
        "regex_diff_ascii_ignore_case_vs_unicode",
        CompareMode::Changed,
        "IGNORE_CASE ASCII限定 (dotrs=false) vs Unicode (.NET=true) [σ vs Σ]",
        |w| write_search_args(w, r"^σ$", OPT_IGNORE_CASE, "Σ"),
        verify_csharp_true_dotrs_false,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.IsMatchTimeoutDiff",
        "regex_diff_redos_timeout_vs_linear_time",
        CompareMode::Changed,
        "ReDoS ^(a+)+$ ('a'*40+'!'): .NET タイムアウト例外 vs dotrs 線形時間完了",
        |w| {
            let input = format!("{}!", "a".repeat(40));
            w.write_str(r"^(a+)+$");
            w.write_str(&input);
            w.write_u32(50);
        },
        verify_redos_timeout_vs_linear,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Unescape",
        "regex_diff_unescape_trailing_backslash",
        CompareMode::Changed,
        "Regex::unescape 末尾単独 '\\' ('abc\\'): .NET \"abc\" vs dotrs InvalidEscape",
        |w| w.write_str(r"abc\"),
        verify_unescape_trailing_backslash_diff,
    );
}

fn csharp_ok(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => Err(format!(
            "[csharp] Ok を期待しましたが {:?}: {}",
            o.status,
            String::from_utf8_lossy(&o.payload)
        )),
        Err(e) => Err(format!("[csharp] 通信エラー: {e}")),
    }
}

fn csharp_err(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    match orig {
        Ok(o) if o.status == RpcStatus::ExpectedError => Ok(o),
        Ok(o) => Err(format!(
            "[csharp] ExpectedError を期待しましたが {:?} でした",
            o.status
        )),
        Err(e) => Err(format!("[csharp] 通信エラー: {e}")),
    }
}

fn decode_match_first_span(
    payload: &[u8],
) -> Result<(u32, u32, String, Vec<(bool, u32, u32, String, String)>), String> {
    let mut r = PayloadReader::new(payload);
    let success = r.read_bool()?;
    if !success {
        return Err(String::from("MatchFirst が不一致 (false) でした"));
    }
    let index = r.read_u32()?;
    let length = r.read_u32()?;
    let value = r.read_string()?;
    let gcount = r.read_u32()? as usize;
    let mut groups = Vec::with_capacity(gcount);
    for _ in 0..gcount {
        let gs = r.read_bool()?;
        let gi = r.read_u32()?;
        let gl = r.read_u32()?;
        let gv = r.read_string()?;
        let gn = r.read_string()?;
        groups.push((gs, gi, gl, gv, gn));
    }
    r.ensure_exhausted()?;
    Ok((index, length, value, groups))
}

fn verify_match_first_pos_diff(
    resp: &FourEnvResponses,
    exp_cs_idx: u32,
    exp_cs_len: u32,
    exp_rs_idx: u32,
    exp_rs_len: u32,
    exp_val: &str,
) -> Result<(), String> {
    let cs = csharp_ok(resp)?;
    let (cs_i, cs_l, cs_v, _) = decode_match_first_span(&cs.payload)?;
    if cs_i != exp_cs_idx || cs_l != exp_cs_len || cs_v != exp_val {
        return Err(format!(
            "[csharp] UTF-16 位置/長さ不一致: actual=({cs_i},{cs_l},{cs_v}), expected=({exp_cs_idx},{exp_cs_len},{exp_val})"
        ));
    }

    let rs = check_dotrs_three_eq_ok(resp)?;
    let (rs_i, rs_l, rs_v, _) = decode_match_first_span(&rs.payload)?;
    if rs_i != exp_rs_idx || rs_l != exp_rs_len || rs_v != exp_val {
        return Err(format!(
            "[dotrs] UTF-8 バイト位置/長さ不一致: actual=({rs_i},{rs_l},{rs_v}), expected=({exp_rs_idx},{exp_rs_len},{exp_val})"
        ));
    }
    Ok(())
}

fn verify_pos_hiragana_digits(resp: &FourEnvResponses) -> Result<(), String> {
    verify_match_first_pos_diff(resp, 3, 3, 9, 3, "123")
}

fn verify_pos_hiragana_span(resp: &FourEnvResponses) -> Result<(), String> {
    verify_match_first_pos_diff(resp, 3, 3, 3, 9, "あいう")
}

fn verify_pos_emoji_surrogate(resp: &FourEnvResponses) -> Result<(), String> {
    verify_match_first_pos_diff(resp, 3, 3, 5, 5, "B🦀")
}

fn decode_enum_matches(payload: &[u8]) -> Result<Vec<(u32, u32, String)>, String> {
    let mut r = PayloadReader::new(payload);
    let count = r.read_u32()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let idx = r.read_u32()?;
        let len = r.read_u32()?;
        let val = r.read_string()?;
        out.push((idx, len, val));
    }
    r.ensure_exhausted()?;
    Ok(out)
}

fn verify_enumerate_emoji(resp: &FourEnvResponses) -> Result<(), String> {
    let cs = csharp_ok(resp)?;
    let cs_items = decode_enum_matches(&cs.payload)?;
    let exp_cs = vec![
        (2u32, 1u32, String::from("a")),
        (5u32, 2u32, String::from("bb")),
    ];
    if cs_items != exp_cs {
        return Err(format!(
            "[csharp] ValueMatch UTF-16 不一致: actual={cs_items:?}"
        ));
    }

    let rs = check_dotrs_three_eq_ok(resp)?;
    let rs_items = decode_enum_matches(&rs.payload)?;
    let exp_rs = vec![
        (4u32, 1u32, String::from("a")),
        (9u32, 2u32, String::from("bb")),
    ];
    if rs_items != exp_rs {
        return Err(format!(
            "[dotrs] ValueMatch UTF-8 不一致: actual={rs_items:?}"
        ));
    }
    Ok(())
}

fn verify_pos_named_group_emoji(resp: &FourEnvResponses) -> Result<(), String> {
    let cs = csharp_ok(resp)?;
    let (_, _, _, cs_groups) = decode_match_first_span(&cs.payload)?;
    let Some(cs_v) = cs_groups.get(1) else {
        return Err(String::from("[csharp] グループ 1 が欠落しています"));
    };
    if !cs_v.0 || cs_v.1 != 2 || cs_v.2 != 2 || cs_v.3 != "🦀" || cs_v.4 != "v" {
        return Err(format!("[csharp] 名前付きグループ UTF-16 不一致: {cs_v:?}"));
    }

    let rs = check_dotrs_three_eq_ok(resp)?;
    let (_, _, _, rs_groups) = decode_match_first_span(&rs.payload)?;
    let Some(rs_v) = rs_groups.get(1) else {
        return Err(String::from("[dotrs] グループ 1 が欠落しています"));
    };
    if !rs_v.0 || rs_v.1 != 4 || rs_v.2 != 4 || rs_v.3 != "🦀" || rs_v.4 != "v" {
        return Err(format!("[dotrs] 名前付きグループ UTF-8 不一致: {rs_v:?}"));
    }
    Ok(())
}

fn decode_bool(payload: &[u8]) -> Result<bool, String> {
    let mut r = PayloadReader::new(payload);
    let b = r.read_bool()?;
    r.ensure_exhausted()?;
    Ok(b)
}

fn verify_unsupported_feature_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let cs = csharp_ok(resp)?;
    if !decode_bool(&cs.payload)? {
        return Err(String::from(
            "[csharp] .NET 11 では一致 (true) を期待しました",
        ));
    }
    check_dotrs_three_eq_err(resp, "UnsupportedFeature|")
}

fn verify_csharp_true_dotrs_false(resp: &FourEnvResponses) -> Result<(), String> {
    let cs = csharp_ok(resp)?;
    if !decode_bool(&cs.payload)? {
        return Err(String::from("[csharp] .NET 11 では true を期待しました"));
    }
    let rs = check_dotrs_three_eq_ok(resp)?;
    if decode_bool(&rs.payload)? {
        return Err(String::from(
            "[dotrs] ASCII 限定仕様のため false を期待しました",
        ));
    }
    Ok(())
}

fn verify_redos_timeout_vs_linear(resp: &FourEnvResponses) -> Result<(), String> {
    let cs_err = csharp_err(resp)?;
    let cs_detail = String::from_utf8_lossy(&cs_err.payload);
    if !cs_detail.contains("RegexMatchTimeoutException") {
        return Err(format!(
            "[csharp] RegexMatchTimeoutException を期待しましたが {cs_detail} でした"
        ));
    }
    let rs = check_dotrs_three_eq_ok(resp)?;
    if decode_bool(&rs.payload)? {
        return Err(String::from(
            "[dotrs] ReDoS パターン不一致 (false) を期待しました",
        ));
    }
    Ok(())
}

fn verify_unescape_trailing_backslash_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let cs = csharp_ok(resp)?;
    let mut r = PayloadReader::new(&cs.payload);
    let cs_str = r.read_string()?;
    r.ensure_exhausted()?;
    if cs_str != "abc" {
        return Err(format!(
            "[csharp] .NET 11 では \"abc\" を期待しましたが \"{cs_str}\" でした"
        ));
    }
    check_dotrs_three_eq_err(resp, "InvalidEscape|offset=3|")
}
