use alloc::format;
use alloc::string::String;

use super::{
    check_eq, read_single_bool, read_single_str, read_single_u32, verify_changed_bool,
    verify_dotrs_three_ok,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry, VerifyFn};
use dotrs_conformance_shared::PayloadReader;

const NS: &str = "System.Text";

fn verify_dotrs_true(resp: &FourEnvResponses) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    check_eq("dotrs bool", read_single_bool(p)?, true)
}

fn verify_dotrs_false(resp: &FourEnvResponses) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    check_eq("dotrs bool", read_single_bool(p)?, false)
}

fn verify_csharp_false_dotrs_true(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_bool(resp, false, true)
}

fn verify_csharp_false_dotrs_false(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_bool(resp, false, false)
}

fn verify_csharp_true_dotrs_false(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_bool(resp, true, false)
}

fn verify_dotrs_u32(resp: &FourEnvResponses, expected: u32) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    check_eq("u32", read_single_u32(p)?, expected)
}

fn verify_dotrs_str(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    check_eq("str", read_single_str(p)?, expected)
}

pub(crate) fn register(reg: &mut SuiteRegistry) {
    register_glob_tests(reg);
    register_display_width_tests(reg);
    register_width_and_kana_tests(reg);
}

fn register_glob_tests(reg: &mut SuiteRegistry) {
    // 1. Exact: .NET FileSystemName.MatchesSimpleExpression と完全一致する基本パターン
    let exact_cases: &[(&str, bool, &str, &str)] = &[
        ("glob_exact_ext_hit", false, "*.rs", "main.rs"),
        ("glob_exact_ext_miss", false, "*.rs", "main.txt"),
        ("glob_exact_qmark_hit", false, "a?c", "abc"),
        ("glob_exact_qmark_miss_short", false, "a?c", "ac"),
        ("glob_exact_utf8_qmark", false, "あ?う", "あいう"),
        ("glob_exact_multi_star", false, "***", "hello"),
        (
            "glob_exact_pathological_backtrack",
            false,
            "a*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaac",
        ),
        ("glob_exact_ignore_case_ext", true, "*.JSON", "config.json"),
        ("glob_exact_ignore_case_prefix", true, "FOO*", "foobar"),
        ("glob_exact_case_sensitive_miss", false, "*.RS", "main.rs"),
        ("glob_exact_unclosed_bracket_literal", false, "[abc", "[abc"),
        (
            "glob_exact_escape_star_hit",
            false,
            "escaped\\*lit",
            "escaped*lit",
        ),
        (
            "glob_exact_escape_star_miss",
            false,
            "escaped\\*lit",
            "escaped\\abclit",
        ),
    ];
    for &(case_name, ignore_case, pattern, text) in exact_cases {
        reg.add(
            NS,
            "System.Text.GlobMatch.GlobMatch",
            case_name,
            CompareMode::Exact,
            format!("ignore_case={ignore_case}, pattern={pattern:?}, text={text:?}"),
            |w| {
                w.write_bool(ignore_case);
                w.write_str(pattern);
                w.write_str(text);
            },
        );
    }

    // 2. Changed: 空入力・文字クラス・エスケープ・ASCII 限定大文字小文字無視
    let changed_cases: &[(&str, bool, &str, &str, VerifyFn)] = &[
        (
            "glob_changed_empty_both",
            false,
            "",
            "",
            verify_csharp_false_dotrs_true,
        ),
        (
            "glob_changed_star_empty",
            false,
            "*",
            "",
            verify_csharp_false_dotrs_true,
        ),
        (
            "glob_changed_empty_pat_nonempty",
            false,
            "",
            "a",
            verify_csharp_false_dotrs_false,
        ),
        (
            "glob_changed_char_class_range",
            false,
            "[a-z][0-9]",
            "k7",
            verify_csharp_false_dotrs_true,
        ),
        (
            "glob_changed_char_class_neg_bang",
            false,
            "[!0-9]",
            "a",
            verify_csharp_false_dotrs_true,
        ),
        (
            "glob_changed_char_class_neg_caret",
            false,
            "[^0-9]",
            "5",
            verify_csharp_false_dotrs_false,
        ),
        (
            "glob_changed_char_class_unicode",
            false,
            "[あ-ん]",
            "か",
            verify_csharp_false_dotrs_true,
        ),
        (
            "glob_changed_char_class_reverse",
            false,
            "[z-a]",
            "m",
            verify_csharp_false_dotrs_false,
        ),
        (
            "glob_changed_ignore_case_class",
            true,
            "[A-F][0-9]",
            "e9",
            verify_csharp_false_dotrs_true,
        ),
        (
            "glob_changed_ascii_only_case_non_ascii",
            true,
            "Ä",
            "ä",
            verify_csharp_true_dotrs_false,
        ),
    ];
    for &(case_name, ignore_case, pattern, text, verifier) in changed_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.GlobMatch.GlobMatch",
            case_name,
            CompareMode::Changed,
            format!("ignore_case={ignore_case}, pattern={pattern:?}, text={text:?}"),
            |w| {
                w.write_bool(ignore_case);
                w.write_str(pattern);
                w.write_str(text);
            },
            verifier,
        );
    }

    // 3. DotrsOnly: path_glob_match / path_glob_match_ignore_ascii_case
    let path_cases: &[(&str, bool, &str, &str, bool)] = &[
        (
            "path_glob_double_star_backslash",
            false,
            "src/**/*.rs",
            "src\\text\\glob.rs",
            true,
        ),
        (
            "path_glob_double_star_zero_dir",
            false,
            "src/**/*.rs",
            "src/lib.rs",
            true,
        ),
        (
            "path_glob_single_star_no_cross",
            false,
            "src/*.rs",
            "src/text/mod.rs",
            false,
        ),
        (
            "path_glob_normalize_dots_slashes",
            false,
            "./src//text/./glob.rs",
            "src/text/glob.rs",
            true,
        ),
        (
            "path_glob_trailing_double_star_root",
            false,
            "crates/**",
            "crates",
            true,
        ),
        ("path_glob_dot_vs_dot_slash", false, ".", "./", true),
        ("path_glob_slash_vs_backslash", false, "/", "\\", true),
        ("path_glob_empty_vs_slash", false, "", "/", false),
        (
            "path_glob_consecutive_double_star",
            false,
            "**/**",
            "a/b/c",
            true,
        ),
        (
            "path_glob_backslash_is_separator",
            false,
            "dir\\*.txt",
            "dir/a.txt",
            true,
        ),
        (
            "path_glob_ignore_ascii_case_hit",
            true,
            "App\\Config\\**\\*.INI",
            "app/config/prod/db.ini",
            true,
        ),
        (
            "path_glob_ignore_ascii_case_jp",
            true,
            "日本語/*.TXT",
            "日本語/test.txt",
            true,
        ),
    ];
    for &(case_name, ignore_case, pattern, path, expected) in path_cases {
        let verifier: VerifyFn = if expected {
            verify_dotrs_true
        } else {
            verify_dotrs_false
        };
        reg.add_with_verifier(
            NS,
            "System.Text.GlobMatch.PathGlobMatch",
            case_name,
            CompareMode::DotrsOnly,
            format!("ignore_case={ignore_case}, pattern={pattern:?}, path={path:?}"),
            |w| {
                w.write_bool(ignore_case);
                w.write_str(pattern);
                w.write_str(path);
            },
            verifier,
        );
    }
}

fn register_display_width_tests(reg: &mut SuiteRegistry) {
    // char_width 系 (mode: 0=char_width, 1=char_width_cjk, 2=with(Narrow), 3=with(Wide))
    let char_cases: &[(&str, u8, char, VerifyFn)] = &[
        ("dw_char_ascii", 0, 'A', |r| verify_dotrs_u32(r, 1)),
        ("dw_char_c0_nul", 0, '\0', |r| verify_dotrs_u32(r, 0)),
        ("dw_char_del", 0, '\x7F', |r| verify_dotrs_u32(r, 0)),
        ("dw_char_c1_nel", 0, '\u{0085}', |r| verify_dotrs_u32(r, 0)),
        ("dw_char_half_kana", 0, 'ｱ', |r| verify_dotrs_u32(r, 1)),
        ("dw_char_hiragana", 0, 'あ', |r| verify_dotrs_u32(r, 2)),
        ("dw_char_kanji", 0, '漢', |r| verify_dotrs_u32(r, 2)),
        ("dw_char_emoji", 0, '😀', |r| verify_dotrs_u32(r, 2)),
        ("dw_char_combining_dakuten", 0, '\u{3099}', |r| {
            verify_dotrs_u32(r, 0)
        }),
        ("dw_char_zwsp", 0, '\u{200B}', |r| verify_dotrs_u32(r, 0)),
        ("dw_char_bom", 0, '\u{FEFF}', |r| verify_dotrs_u32(r, 0)),
        ("dw_char_ivs", 0, '\u{E0100}', |r| verify_dotrs_u32(r, 0)),
        ("dw_char_ambiguous_default_narrow", 0, '○', |r| {
            verify_dotrs_u32(r, 1)
        }),
        ("dw_char_ambiguous_cjk_wide", 1, '○', |r| {
            verify_dotrs_u32(r, 2)
        }),
        ("dw_char_ambiguous_with_narrow", 2, '☆', |r| {
            verify_dotrs_u32(r, 1)
        }),
        ("dw_char_ambiguous_with_wide", 3, '─', |r| {
            verify_dotrs_u32(r, 2)
        }),
    ];
    for &(case_name, mode, ch, verifier) in char_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.DisplayWidth.CharWidth",
            case_name,
            CompareMode::DotrsOnly,
            format!("mode={mode}, ch=U+{:04X}", ch as u32),
            |w| {
                w.write_u8(mode);
                w.write_u32(ch as u32);
            },
            verifier,
        );
    }

    // display_width 系
    let str_cases: &[(&str, u8, &str, VerifyFn)] = &[
        ("dw_str_empty", 0, "", |r| verify_dotrs_u32(r, 0)),
        ("dw_str_mixed_half_full", 0, "ｱｲｳ全角ABC", |r| {
            verify_dotrs_u32(r, 10)
        }),
        ("dw_str_combining", 2, "か\u{3099}き\u{0301}!", |r| {
            verify_dotrs_u32(r, 5)
        }),
        ("dw_str_ivs_kanji", 0, "葛\u{E0100}飾", |r| {
            verify_dotrs_u32(r, 4)
        }),
        ("dw_str_ambiguous_narrow", 2, "○×△", |r| {
            verify_dotrs_u32(r, 3)
        }),
        ("dw_str_ambiguous_cjk_wide", 1, "○×△", |r| {
            verify_dotrs_u32(r, 6)
        }),
        ("dw_str_ambiguous_with_wide", 3, "①②", |r| {
            verify_dotrs_u32(r, 4)
        }),
    ];
    for &(case_name, mode, text, verifier) in str_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.DisplayWidth.StringWidth",
            case_name,
            CompareMode::DotrsOnly,
            format!("mode={mode}, text={text:?}"),
            |w| {
                w.write_u8(mode);
                w.write_str(text);
            },
            verifier,
        );
    }

    // truncate_by_width
    let trunc_cases: &[(&str, &str, u32, bool, VerifyFn)] = &[
        ("dw_trunc_empty", "", 5, false, |r| verify_dotrs_str(r, "")),
        (
            "dw_trunc_zero_max_with_combining",
            "\u{3099}abc",
            0,
            false,
            |r| verify_dotrs_str(r, ""),
        ),
        ("dw_trunc_first_wide_exceeds", "あいう", 1, false, |r| {
            verify_dotrs_str(r, "")
        }),
        ("dw_trunc_boundary_5", "あいう", 5, false, |r| {
            verify_dotrs_str(r, "あい")
        }),
        ("dw_trunc_fits_all", "あいう", 6, false, |r| {
            verify_dotrs_str(r, "あいう")
        }),
        ("dw_trunc_keep_combining", "か\u{3099}き", 2, false, |r| {
            verify_dotrs_str(r, "か\u{3099}")
        }),
        ("dw_trunc_keep_ivs", "葛\u{E0100}飾", 2, false, |r| {
            verify_dotrs_str(r, "葛\u{E0100}")
        }),
        ("dw_trunc_ambiguous_wide", "○△", 2, true, |r| {
            verify_dotrs_str(r, "○")
        }),
        ("dw_trunc_ambiguous_narrow", "○△", 2, false, |r| {
            verify_dotrs_str(r, "○△")
        }),
    ];
    for &(case_name, text, max_cols, amb_wide, verifier) in trunc_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.DisplayWidth.TruncateByWidth",
            case_name,
            CompareMode::DotrsOnly,
            format!("text={text:?}, max={max_cols}, wide={amb_wide}"),
            |w| {
                w.write_str(text);
                w.write_u32(max_cols);
                w.write_bool(amb_wide);
            },
            verifier,
        );
    }
}

fn register_width_and_kana_tests(reg: &mut SuiteRegistry) {
    // WidthTargets 演算・ビットフラグ検証
    reg.add_with_verifier(
        NS,
        "System.Text.WidthAndKanaConvert.WidthTargetsOps",
        "wk_width_targets_ops",
        CompareMode::DotrsOnly,
        "WidthTargets ビット演算・集合メソッド全検証",
        |_| {},
        |resp: &FourEnvResponses| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let is_alnum = r.read_bool()?;
            let is_upper_digits = r.read_bool()?;
            let is_upper_only = r.read_bool()?;
            let is_empty_after_sub = r.read_bool()?;
            let ascii_no_space = r.read_u32()?;
            let inter = r.read_u32()?;
            let contains_alpha = r.read_bool()?;
            let not_contains_kana = r.read_bool()?;
            let sym_bits = r.read_u32()?;
            let all_bits = r.read_u32()?;
            let default_empty = r.read_bool()?;
            r.ensure_exhausted()?;

            check_eq("is_alnum", is_alnum, true)?;
            check_eq("is_upper_digits", is_upper_digits, true)?;
            check_eq("is_upper_only", is_upper_only, true)?;
            check_eq("is_empty_after_sub", is_empty_after_sub, true)?;
            check_eq("ascii_no_space", ascii_no_space, 0b0000_1111)?;
            check_eq("inter(ALPHANUMERIC)", inter, 0b0000_0111)?;
            check_eq("contains_alpha", contains_alpha, true)?;
            check_eq("not_contains_kana", not_contains_kana, true)?;
            check_eq("sym_bits", sym_bits, 0b0001_1000)?;
            check_eq("all_bits", all_bits, 0b0111_1111)?;
            check_eq("default_empty", default_empty, true)?;
            Ok(())
        },
    );

    // WidthAndKanaConvert 変換ケース (op: 0=to_full, 1=to_full_with, 2=to_half, 3=to_half_with, 4=hk->fk, 5=fk->hk, 6=hira->kata, 7=kata->hira)
    let conv_cases: &[(&str, u8, u32, &str, VerifyFn)] = &[
        (
            "wk_to_fullwidth_all",
            0,
            0,
            "ABC 123! ｶﾞｷﾞﾊﾟ",
            |r| verify_dotrs_str(r, "ＡＢＣ　１２３！　ガギパ"),
        ),
        (
            "wk_to_halfwidth_all",
            2,
            0,
            "ＡＢＣ　１２３！　ガギパ",
            |r| verify_dotrs_str(r, "ABC 123! ｶﾞｷﾞﾊﾟ"),
        ),
        ("wk_to_fullwidth_empty", 0, 0, "", |r| {
            verify_dotrs_str(r, "")
        }),
        ("wk_to_full_none_target", 1, 0, "ABC123", |r| {
            verify_dotrs_str(r, "ABC123")
        }),
        ("wk_to_full_upper_only", 1, 1, "Ab1! ｶ", |r| {
            verify_dotrs_str(r, "Ａb1! ｶ")
        }),
        ("wk_to_full_lower_only", 1, 2, "Ab1! ｶ", |r| {
            verify_dotrs_str(r, "Aｂ1! ｶ")
        }),
        ("wk_to_full_digits_only", 1, 4, "A12-34", |r| {
            verify_dotrs_str(r, "A１２-３４")
        }),
        ("wk_to_full_ascii_symbols_dollar", 1, 8, "A$!¢", |r| {
            verify_dotrs_str(r, "A＄！¢")
        }),
        (
            "wk_to_full_currency_symbols",
            1,
            16,
            "$¢£¬¦¥₩!",
            |r| verify_dotrs_str(r, "＄￠￡￢￤￥￦!"),
        ),
        ("wk_to_full_space_only", 1, 32, "a b", |r| {
            verify_dotrs_str(r, "a　b")
        }),
        (
            "wk_to_half_ascii_keep_kana",
            3,
            0b0010_1111,
            "Ａ１！　ガギパ",
            |r| verify_dotrs_str(r, "A1! ガギパ"),
        ),
        ("wk_non_compat_overline_preserved", 0, 0, "¯‾￣", |r| {
            verify_dotrs_str(r, "¯‾￣")
        }),
        (
            "wk_dakuten_compose_edge",
            4,
            0,
            "ｶ\u{3099}ﾊ\u{309A}ｳﾞﾜﾞｦﾞｱﾞ",
            |r| verify_dotrs_str(r, "ガパヴヷヺア゛"),
        ),
        (
            "wk_dakuten_decompose_edge",
            5,
            0,
            "カ\u{3099}ハ\u{309A}か\u{3099}ヵヶヮヰヱヸヹ",
            |r| verify_dotrs_str(r, "ｶﾞﾊﾟか\u{3099}ヵヶヮヰヱヸヹ"),
        ),
        (
            "wk_half_kana_to_full",
            4,
            0,
            "東京ABC ｶﾞｷﾞﾊﾟｳﾞ｡｢｣､･ｰ",
            |r| verify_dotrs_str(r, "東京ABC ガギパヴ。「」、・ー"),
        ),
        (
            "wk_full_kana_to_half",
            5,
            0,
            "東京ABC ガギパヴ。「」、・ー",
            |r| verify_dotrs_str(r, "東京ABC ｶﾞｷﾞﾊﾟｳﾞ｡｢｣､･ｰ"),
        ),
        (
            "wk_hiragana_to_katakana",
            6,
            0,
            "ぁあいうえおゖゔゝゞー東京ABCｶﾞ",
            |r| verify_dotrs_str(r, "ァアイウエオヶヴヽヾー東京ABCｶﾞ"),
        ),
        (
            "wk_katakana_to_hiragana",
            7,
            0,
            "ァアイウエオヶヴヽヾーヷヸヹヺ東京ABCｶﾞ",
            |r| verify_dotrs_str(r, "ぁあいうえおゖゔゝゞーヷヸヹヺ東京ABCｶﾞ"),
        ),
    ];
    for &(case_name, op, bits, text, verifier) in conv_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.WidthAndKanaConvert.Convert",
            case_name,
            CompareMode::DotrsOnly,
            format!("op={op}, bits=0x{bits:02X}, text={text:?}"),
            |w| {
                w.write_u8(op);
                w.write_u32(bits);
                w.write_str(text);
            },
            verifier,
        );
    }
}
