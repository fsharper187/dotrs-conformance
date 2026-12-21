use alloc::format;
use alloc::string::String;
use alloc::vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{check_dotrs_three_eq_err, check_dotrs_three_eq_ok};

const NS_REGEX: &str = "System.Text.RegularExpressions";

const OPT_NONE: u32 = 0;
const OPT_IGNORE_CASE: u32 = 1 << 0;
const OPT_MULTILINE: u32 = 1 << 1;
const OPT_SINGLELINE: u32 = 1 << 2;
const OPT_IGNORE_WS: u32 = 1 << 3;
const OPT_EXPLICIT_CAPTURE: u32 = 1 << 4;

pub fn register(reg: &mut SuiteRegistry) {
    register_compile_cases(reg);
    register_search_cases(reg);
    register_replace_split_escape_cases(reg);
    register_dotrs_only_cases(reg);
}

fn register_compile_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_basic_unnamed",
        CompareMode::Exact,
        "無名グループ (a)(b)(c) のグループ名一覧",
        |w| write_compile_args(w, r"(a)(b)(c)", OPT_NONE),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_all_named",
        CompareMode::Exact,
        "名前付きグループ (?<year>\\d{4})-(?<month>\\d{2})",
        |w| write_compile_args(w, r"(?<year>\d{4})-(?<month>\d{2})", OPT_NONE),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_empty_pattern",
        CompareMode::Exact,
        "空パターン \"\"",
        |w| write_compile_args(w, "", OPT_NONE),
    );

    let nest_128 = format!("{}a{}", "(".repeat(128), ")".repeat(128));
    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_nesting_128_limit_ok",
        CompareMode::Exact,
        "括弧ネスト上限境界 128 段（受理）",
        |w| write_compile_args(w, &nest_128, OPT_NONE),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_quantifier_1000_limit_ok",
        CompareMode::Exact,
        "量指定子上限境界 a{1000}（受理）",
        |w| write_compile_args(w, r"a{1000}", OPT_NONE),
    );

    let syntax_errs: &[(&str, &str, &str)] = &[
        (
            "regex_compile_err_unclosed_paren",
            r"(abc",
            "未閉じ開き括弧",
        ),
        (
            "regex_compile_err_unmatched_close_paren",
            r"abc)",
            "対応しない閉じ括弧",
        ),
        (
            "regex_compile_err_unclosed_char_class",
            r"[abc",
            "未閉じ文字クラス",
        ),
        (
            "regex_compile_err_invalid_char_range",
            r"[z-a]",
            "逆順文字範囲",
        ),
        (
            "regex_compile_err_invalid_quantifier",
            r"a**",
            "量指定子連続",
        ),
        (
            "regex_compile_err_quantifier_target_missing",
            r"*abc",
            "先頭量指定子",
        ),
        (
            "regex_compile_err_trailing_backslash",
            r"abc\",
            "末尾単独バックスラッシュ",
        ),
        (
            "regex_compile_err_unknown_escape",
            r"\q",
            "未知のエスケープ",
        ),
        (
            "regex_compile_err_invalid_hex_escape",
            r"\x1",
            "16進エスケープ桁数不足",
        ),
        (
            "regex_compile_err_empty_group_name",
            r"(?<>a)",
            "空グループ名",
        ),
        (
            "regex_compile_err_invalid_group_name",
            r"(?<1abc>a)",
            "数字開始グループ名",
        ),
    ];

    for &(case_name, pat, summary) in syntax_errs {
        reg.add(
            NS_REGEX,
            "System.Text.RegularExpressions.Regex.Compile",
            case_name,
            CompareMode::Error,
            summary,
            |w| write_compile_args(w, pat, OPT_NONE),
        );
    }

    let nest_129 = format!("{}a{}", "(".repeat(129), ")".repeat(129));
    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_err_nesting_129_too_deep",
        CompareMode::DotrsOnly,
        "括弧ネスト上限超過 129 段 (NestingTooDeep)",
        |w| write_compile_args(w, &nest_129, OPT_NONE),
        verify_err_nesting_too_deep,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_err_quantifier_1001_too_large",
        CompareMode::DotrsOnly,
        "量指定子展開上限超過 a{1001} (PatternTooLarge)",
        |w| write_compile_args(w, r"a{1001}", OPT_NONE),
        verify_err_pattern_too_large,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_err_duplicate_group_name",
        CompareMode::DotrsOnly,
        "重複グループ名 (?<x>a)(?<x>b) (DuplicateGroupName)",
        |w| write_compile_args(w, r"(?<x>a)(?<x>b)", OPT_NONE),
        verify_err_duplicate_group_name,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Compile",
        "regex_compile_err_surrogate_unicode_escape",
        CompareMode::DotrsOnly,
        "サロゲート領域 \\u{D800} (InvalidHexEscape)",
        |w| write_compile_args(w, r"\u{D800}", OPT_NONE),
        verify_err_invalid_hex_escape,
    );
}

fn register_search_cases(reg: &mut SuiteRegistry) {
    let is_match_cases: &[(&str, &str, u32, &str, &str)] = &[
        (
            "regex_is_match_date_true",
            r"^\d{4}-\d{2}-\d{2}$",
            OPT_NONE,
            "2026-12-15",
            "日付パターン一致",
        ),
        (
            "regex_is_match_date_false",
            r"^\d{4}-\d{2}-\d{2}$",
            OPT_NONE,
            "2026-12-1",
            "日付パターン不一致",
        ),
        (
            "regex_is_match_empty_input_anchor",
            r"^$",
            OPT_NONE,
            "",
            "空文字列アンカー一致",
        ),
        (
            "regex_is_match_empty_input_nonempty",
            r"a+",
            OPT_NONE,
            "",
            "空文字列への非空パターン不一致",
        ),
        (
            "regex_is_match_ignore_case_ascii",
            r"^hello\s+world$",
            OPT_IGNORE_CASE,
            "HeLLo   wOrLd",
            "ASCII IGNORE_CASE 一致",
        ),
        (
            "regex_is_match_multiline_lf",
            r"^item\d+$",
            OPT_MULTILINE,
            "head\nitem42\ntail",
            "MULTILINE 行頭/行末一致",
        ),
        (
            "regex_is_match_singleline_on",
            r"a.b",
            OPT_SINGLELINE,
            "a\nb",
            "SINGLELINE 有効時の . 改行一致",
        ),
        (
            "regex_is_match_singleline_off",
            r"a.b",
            OPT_NONE,
            "a\nb",
            "SINGLELINE 無効時の . 改行不一致",
        ),
        (
            "regex_is_match_ignore_pattern_whitespace",
            "  # comment\n  \\d+ - [a-z]+  ",
            OPT_IGNORE_WS,
            "123-abc",
            "IGNORE_PATTERN_WHITESPACE 空白・コメント無視",
        ),
        (
            "regex_is_match_utf8_hiragana_range",
            r"^[あ-ん]+$",
            OPT_NONE,
            "あいうえお",
            "UTF-8 ひらがな範囲一致",
        ),
        (
            "regex_is_match_word_boundary_true",
            r"\bcat\b",
            OPT_NONE,
            "the cat sat",
            "単語境界 \\b 一致",
        ),
        (
            "regex_is_match_word_boundary_false",
            r"\bcat\b",
            OPT_NONE,
            "scatter",
            "単語境界 \\b 不一致",
        ),
        (
            "regex_is_match_inline_flags",
            r"(?i:foo)bar",
            OPT_NONE,
            "FOObar",
            "インラインフラグ (?i:...) 一致",
        ),
        (
            "regex_is_match_lazy_quantifier",
            r"^<.*?>",
            OPT_NONE,
            "<a><b>",
            "非貪欲量指定子 .*? 一致",
        ),
    ];

    for &(case_name, pat, opts, input, summary) in is_match_cases {
        reg.add(
            NS_REGEX,
            "System.Text.RegularExpressions.Regex.IsMatch",
            case_name,
            CompareMode::Exact,
            summary,
            |w| write_search_args(w, pat, opts, input),
        );
    }

    let count_cases: &[(&str, &str, u32, &str, &str)] = &[
        (
            "regex_count_words_ascii",
            r"\b\w+\b",
            OPT_NONE,
            "one two_3 four",
            "ASCII 単語件数",
        ),
        (
            "regex_count_empty_pattern_ascii",
            "",
            OPT_NONE,
            "abc",
            "空パターンの一致件数 (N+1)",
        ),
        (
            "regex_count_empty_pattern_multibyte",
            "",
            OPT_NONE,
            "あいう",
            "マルチバイト空パターン一致件数 (文字数+1)",
        ),
        (
            "regex_count_zero_length_a_star",
            r"a*",
            OPT_NONE,
            "aba",
            "ゼロ長一致を含む a* 件数",
        ),
        (
            "regex_count_none",
            r"\d+",
            OPT_NONE,
            "no digits",
            "一致 0 件",
        ),
    ];

    for &(case_name, pat, opts, input, summary) in count_cases {
        reg.add(
            NS_REGEX,
            "System.Text.RegularExpressions.Regex.Count",
            case_name,
            CompareMode::Exact,
            summary,
            |w| write_search_args(w, pat, opts, input),
        );
    }

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.EnumerateMatches",
        "regex_enumerate_matches_ascii",
        CompareMode::Exact,
        "ValueMatch ASCII トークン列挙",
        |w| write_search_args(w, r"[a-z]+\d+", OPT_NONE, "a1 bb22 ccc333"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_match_first_lazy_quantifier",
        CompareMode::Exact,
        "非貪欲量指定子 <.*?> の最短一致 (<a>)",
        |w| write_search_args(w, r"<.*?>", OPT_NONE, "<a><b>"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_match_first_optional_unmatched_group",
        CompareMode::Exact,
        "任意グループ未一致時の Group 値確認",
        |w| write_search_args(w, r"(a)(b)?(c)", OPT_NONE, "ac"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_match_first_none",
        CompareMode::Exact,
        "不一致時の None 返却",
        |w| write_search_args(w, r"\d+", OPT_NONE, "abcdef"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchFirst",
        "regex_match_first_explicit_capture",
        CompareMode::Exact,
        "EXPLICIT_CAPTURE 時の名前付きのみキャプチャ",
        |w| write_search_args(w, r"(a)(?<num>\d+)", OPT_EXPLICIT_CAPTURE, "a42"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.MatchesAll",
        "regex_matches_all_named_pairs",
        CompareMode::Exact,
        "RegexMatches 全一致＋キャプチャ群",
        |w| write_search_args(w, r"(?<k>[a-z]+)=(?<v>\d+)", OPT_NONE, "x=10 y=20 z=30"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.GroupLookup",
        "regex_group_lookup_found",
        CompareMode::Exact,
        "名前付き・番号指定グループ取得",
        |w| {
            write_search_args(w, r"(?<y>\d{4})-(?<m>\d{2})", OPT_NONE, "2026-12");
            w.write_str("y");
            w.write_u32(2);
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.GroupLookup",
        "regex_group_lookup_missing",
        CompareMode::Exact,
        "存在しないグループ名・範囲外インデックス取得",
        |w| {
            write_search_args(w, r"(?<y>\d{4})", OPT_NONE, "2026");
            w.write_str("missing");
            w.write_u32(9);
        },
    );
}

fn register_replace_split_escape_cases(reg: &mut SuiteRegistry) {
    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Replace",
        "regex_replace_all_templates",
        CompareMode::Exact,
        "置換テンプレート展開 ($&, ${1}, ${m}, $$, $`, $', $_)",
        |w| {
            write_search_args(w, r"(?<y>\d{4})-(?<m>\d{2})", OPT_NONE, "date:2026-12!");
            w.write_str("[$&|${1}|${m}|$$|$`|$'|$_]");
            w.write_option(Option::<u32>::None.as_ref(), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Replace",
        "regex_replace_count_two",
        CompareMode::Exact,
        "replace_count(2) 上限置換",
        |w| {
            write_search_args(w, r"\d+", OPT_NONE, "1 2 3 4");
            w.write_str("X");
            let limit = 2u32;
            w.write_option(Some(&limit), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Replace",
        "regex_replace_count_zero",
        CompareMode::Exact,
        "replace_count(0) 無置換",
        |w| {
            write_search_args(w, r"\d+", OPT_NONE, "1 2 3");
            w.write_str("X");
            let limit = 0u32;
            w.write_option(Some(&limit), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.ReplaceWith",
        "regex_replace_with_double_numbers",
        CompareMode::Exact,
        "replace_with 数値2倍クロージャ",
        |w| {
            write_search_args(w, r"\d+", OPT_NONE, "a10 b25 c0");
            w.write_u8(0);
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.ReplaceWith",
        "regex_replace_with_index_value",
        CompareMode::Exact,
        "replace_with [index:value] 整形",
        |w| {
            write_search_args(w, r"[a-z]+", OPT_NONE, "foo123bar");
            w.write_u8(1);
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.ReplaceWith",
        "regex_replace_with_group1_upper",
        CompareMode::Exact,
        "replace_with グループ1 ASCII 大文字化",
        |w| {
            write_search_args(w, r"k=([a-z]+)", OPT_NONE, "k=abc k=xyz");
            w.write_u8(2);
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Split",
        "regex_split_boundary_empty_parts",
        CompareMode::Exact,
        "先頭・連続・末尾区切りによる空要素維持分割",
        |w| {
            write_search_args(w, r",", OPT_NONE, ",a,,b,");
            w.write_option(Option::<u32>::None.as_ref(), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Split",
        "regex_split_no_match",
        CompareMode::Exact,
        "不一致時の単一要素分割",
        |w| {
            write_search_args(w, r",", OPT_NONE, "hello");
            w.write_option(Option::<u32>::None.as_ref(), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Split",
        "regex_split_count_two",
        CompareMode::Exact,
        "split_count(2) 最大2分割",
        |w| {
            write_search_args(w, r":\s*", OPT_NONE, "a: b: c");
            let max_parts = 2u32;
            w.write_option(Some(&max_parts), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Split",
        "regex_split_count_one",
        CompareMode::Exact,
        "split_count(1) 非分割",
        |w| {
            write_search_args(w, r",", OPT_NONE, "a,b,c");
            let max_parts = 1u32;
            w.write_option(Some(&max_parts), |pw, v| pw.write_u32(*v));
        },
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Escape",
        "regex_escape_meta_and_whitespace",
        CompareMode::Exact,
        "Regex::escape メタ文字・空白・制御文字エスケープ",
        |w| w.write_str("a+b*c? (x)[y]{z}|^$.# \t\n\r\x0c\\"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Unescape",
        "regex_unescape_standard",
        CompareMode::Exact,
        "Regex::unescape 標準エスケープ復元",
        |w| w.write_str(r"\n\r\t\0\a\f\v\e\x41\u3042\*\\"),
    );

    reg.add(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.Unescape",
        "regex_unescape_err_invalid_hex",
        CompareMode::Error,
        "Regex::unescape 不正16進エスケープ拒否",
        |w| w.write_str(r"\xZZ"),
    );
}

fn register_dotrs_only_cases(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.IsMatch",
        "regex_redos_long_input_linear_time",
        CompareMode::DotrsOnly,
        "ReDoS 耐性 ^(a+)+$ に対する 4000文字 'a'+'!' 高速完了",
        |w| {
            let evil = format!("{}!", "a".repeat(4000));
            write_search_args(w, r"^(a+)+$", OPT_NONE, &evil);
        },
        verify_is_match_false,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.IsMatch",
        "regex_redos_alternation_linear_time",
        CompareMode::DotrsOnly,
        "ReDoS 耐性 ^(a|aa)*b$ に対する 4000文字 'a'+'c' 高速完了",
        |w| {
            let evil = format!("{}c", "a".repeat(4000));
            write_search_args(w, r"^(a|aa)*b$", OPT_NONE, &evil);
        },
        verify_is_match_false,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.DotrsExtras",
        "regex_dotrs_extras_options_algebra",
        CompareMode::DotrsOnly,
        "RegexOptions ビット演算・contains/union/without/is_empty・pattern()/options()",
        |w| w.write_u8(0),
        verify_dotrs_extras_0,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.DotrsExtras",
        "regex_dotrs_extras_error_clone_fused_iter",
        CompareMode::DotrsOnly,
        "RegexError::new / Clone / ValueMatch・Group・RegexMatch 拡張 / FusedIterator",
        |w| w.write_u8(1),
        verify_dotrs_extras_1,
    );

    reg.add_with_verifier(
        NS_REGEX,
        "System.Text.RegularExpressions.Regex.DotrsExtras",
        "regex_dotrs_extras_mixed_groups_dollar0_braced_unescape",
        CompareMode::DotrsOnly,
        "混在グループ順 / $0 置換 / split_count(0,1) / \\u{1F680} 復元",
        |w| w.write_u8(2),
        verify_dotrs_extras_2,
    );
}

fn write_compile_args(w: &mut PayloadWriter, pattern: &str, opts: u32) {
    w.write_str(pattern);
    w.write_u32(opts);
}

pub(crate) fn write_search_args(w: &mut PayloadWriter, pattern: &str, opts: u32, input: &str) {
    w.write_str(pattern);
    w.write_u32(opts);
    w.write_str(input);
}

fn verify_err_nesting_too_deep(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "NestingTooDeep|")
}

fn verify_err_pattern_too_large(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "PatternTooLarge|")
}

fn verify_err_duplicate_group_name(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "DuplicateGroupName|")
}

fn verify_err_invalid_hex_escape(resp: &FourEnvResponses) -> Result<(), String> {
    check_dotrs_three_eq_err(resp, "InvalidHexEscape|")
}

fn verify_is_match_false(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let matched = r.read_bool()?;
    r.ensure_exhausted()?;
    if matched {
        return Err(String::from("不一致 (false) を期待しましたが true でした"));
    }
    Ok(())
}

fn verify_dotrs_extras_0(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ok = r.read_bool()?;
    let pat = r.read_string()?;
    r.ensure_exhausted()?;
    if !ok || pat != "^abc" {
        return Err(format!("DotrsExtras mode=0 不正: ok={ok}, pat={pat}"));
    }
    Ok(())
}

fn verify_dotrs_extras_1(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let err_ok = r.read_bool()?;
    let err_display = r.read_string()?;
    let clone_ok = r.read_bool()?;
    let vm_ok = r.read_bool()?;
    let rm_ok = r.read_bool()?;
    let empty_match_ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if !err_ok || !err_display.contains("4") || !clone_ok || !vm_ok || !rm_ok || !empty_match_ok {
        return Err(format!(
            "DotrsExtras mode=1 不正: err_ok={err_ok}, clone={clone_ok}, vm={vm_ok}, rm={rm_ok}, empty={empty_match_ok}"
        ));
    }
    Ok(())
}

fn verify_dotrs_extras_2(resp: &FourEnvResponses) -> Result<(), String> {
    let out = check_dotrs_three_eq_ok(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let names = r.read_string_array()?;
    let idx_year = r.read_option(|pr| pr.read_u32())?;
    let idx_two = r.read_option(|pr| pr.read_u32())?;
    let idx_missing = r.read_bool()?;
    let replaced = r.read_string()?;
    let split_all = r.read_string_array()?;
    let split_one = r.read_string_array()?;
    let unescaped = r.read_string()?;
    r.ensure_exhausted()?;

    if names != vec![String::from("0"), String::from("year"), String::from("2")]
        || idx_year != Some(1)
        || idx_two != Some(2)
        || !idx_missing
        || replaced != "[2026]-[12]"
        || split_all != vec![String::from("a"), String::from("b"), String::from("c")]
        || split_one != vec![String::from("a1b2c")]
        || unescaped != "🚀OK"
    {
        return Err(String::from(
            "DotrsExtras mode=2 の検証値が仕様期待値と不一致です",
        ));
    }
    Ok(())
}
