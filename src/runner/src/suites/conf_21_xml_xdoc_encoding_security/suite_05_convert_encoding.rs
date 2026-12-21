use alloc::format;
use alloc::string::String;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::suites::conf_20_xml_core::verify_changed_strict_rejection;

/// Suite 05 (XmlConvertAndEncoding): XmlConvert 型変換・名前変換・文字コード双方向突合（計 71 ケース）です。
pub fn register(reg: &mut SuiteRegistry) {
    // 1. XmlConvert 名前変換・検証 (20 ケース)
    for (name, op, input, mode, desc) in [
        (
            "enc_name_leading_digits",
            0u8,
            "123abc",
            CompareMode::Exact,
            "EncodeName 先頭数字",
        ),
        (
            "enc_name_space_symbols",
            0,
            "Order Detail+1",
            CompareMode::Exact,
            "EncodeName 空白・記号",
        ),
        (
            "enc_name_colon_allowed",
            0,
            "a:b",
            CompareMode::Exact,
            "EncodeName コロン許容",
        ),
        (
            "enc_local_name_colon_escaped",
            1,
            "a:b",
            CompareMode::Exact,
            "EncodeLocalName コロン退避",
        ),
        (
            "enc_name_japanese",
            0,
            "注文_明細",
            CompareMode::Exact,
            "EncodeName 日本語識別子",
        ),
        (
            "enc_name_emoji_surrogate",
            0,
            "item🚀",
            CompareMode::Exact,
            "EncodeName サロゲートペア絵文字",
        ),
        (
            "enc_name_collision_x0020",
            0,
            "_x0020_",
            CompareMode::Exact,
            "EncodeName 既存 _x0020_ 衝突退避",
        ),
        (
            "enc_name_collision_x005f_upper",
            0,
            "_x005F_",
            CompareMode::Exact,
            "EncodeName 既存 _x005F_ 衝突退避",
        ),
        (
            "enc_name_invalid_escape_literal",
            0,
            "_xZZZZ_",
            CompareMode::Exact,
            "EncodeName 不正 _xZZZZ_ 非変換",
        ),
        (
            "dec_name_space_escape",
            2,
            "Order_x0020_Detail",
            CompareMode::Exact,
            "DecodeName _x0020_ 復元",
        ),
        (
            "dec_name_collision_escaped",
            2,
            "_x005f_x0020_",
            CompareMode::Exact,
            "DecodeName 衝突退避復元",
        ),
        (
            "dec_name_invalid_escape_passthrough",
            2,
            "_xZZZZ_",
            CompareMode::Exact,
            "DecodeName 不正 _xZZZZ_ 素通し",
        ),
        (
            "dec_name_surrogate_pair_lower",
            2,
            "_xd83d__xde80_",
            CompareMode::Exact,
            "DecodeName サロゲートペア復元",
        ),
        (
            "verify_name_valid_colon",
            3,
            "ns:elem",
            CompareMode::Exact,
            "VerifyName 正常 QName",
        ),
        (
            "verify_name_err_leading_digit",
            3,
            "1abc",
            CompareMode::Error,
            "VerifyName 先頭数字拒否",
        ),
        (
            "verify_ncname_valid_jp",
            4,
            "項目_1",
            CompareMode::Exact,
            "VerifyNCName 正常日本語",
        ),
        (
            "verify_ncname_err_colon",
            4,
            "ns:elem",
            CompareMode::Error,
            "VerifyNCName コロン拒否",
        ),
        (
            "verify_xml_chars_valid_jp_emoji",
            5,
            "A\t\n\rあ🚀",
            CompareMode::Exact,
            "VerifyXmlChars 正常",
        ),
        (
            "verify_xml_chars_err_nul",
            5,
            "A\0B",
            CompareMode::Error,
            "VerifyXmlChars NUL 拒否",
        ),
        (
            "verify_xml_chars_err_ctrl_01",
            5,
            "A\u{0001}B",
            CompareMode::Error,
            "VerifyXmlChars U+0001 拒否",
        ),
    ] {
        reg.add("System.Xml", "Xml.Convert.NameOps", name, mode, desc, |w| {
            w.write_u8(op);
            w.write_str(input);
        });
    }

    // 2. XSD スカラー・日時・TimeSpan 変換 (31 ケース)
    for (name, kind, input, mode, desc) in [
        ("bool_true", 0u8, "true", CompareMode::Exact, "boolean true"),
        (
            "bool_false",
            0,
            "false",
            CompareMode::Exact,
            "boolean false",
        ),
        ("bool_1", 0, "1", CompareMode::Exact, "boolean 1"),
        ("bool_0", 0, "0", CompareMode::Exact, "boolean 0"),
        (
            "bool_trimmed_true",
            0,
            "  true \n",
            CompareMode::Exact,
            "boolean 前後空白トリム",
        ),
        (
            "bool_err_upper_TRUE",
            0,
            "TRUE",
            CompareMode::Error,
            "boolean 大文字 TRUE 拒否",
        ),
        (
            "i32_min",
            1,
            "-2147483648",
            CompareMode::Exact,
            "i32 最小値",
        ),
        ("i32_max", 1, "2147483647", CompareMode::Exact, "i32 最大値"),
        (
            "i32_err_overflow",
            1,
            "2147483648",
            CompareMode::Error,
            "i32 オーバーフロー拒否",
        ),
        (
            "i64_min",
            2,
            "-9223372036854775808",
            CompareMode::Exact,
            "i64 最小値",
        ),
        (
            "i64_max",
            2,
            "9223372036854775807",
            CompareMode::Exact,
            "i64 最大値",
        ),
        ("u64_zero", 3, "0", CompareMode::Exact, "u64 最小値 0"),
        (
            "u64_max",
            3,
            "18446744073709551615",
            CompareMode::Exact,
            "u64 最大値",
        ),
        (
            "u64_err_negative",
            3,
            "-1",
            CompareMode::Error,
            "u64 負数拒否",
        ),
        ("f32_inf", 4, "INF", CompareMode::Exact, "f32 INF"),
        ("f32_neg_inf", 4, "-INF", CompareMode::Exact, "f32 -INF"),
        ("f32_nan", 4, "NaN", CompareMode::Exact, "f32 NaN"),
        ("f64_neg_zero", 5, "-0", CompareMode::Exact, "f64 -0"),
        (
            "f64_scientific",
            5,
            "1.5e2",
            CompareMode::Exact,
            "f64 科学表記 1.5e2",
        ),
        (
            "utc_datetime_z",
            6,
            "2026-12-21T05:31:14Z",
            CompareMode::Exact,
            "UTC 日時 Z",
        ),
        (
            "offset_datetime_plus9",
            7,
            "2026-12-21T14:31:14+09:00",
            CompareMode::Exact,
            "オフセット日時 +09:00",
        ),
        (
            "offset_datetime_minus5",
            7,
            "2026-12-21T09:31:14-05:00",
            CompareMode::Exact,
            "オフセット日時 -05:00",
        ),
        (
            "date_only_iso",
            8,
            "2026-12-21",
            CompareMode::Exact,
            "DateOnly ISO",
        ),
        (
            "time_only_ms",
            9,
            "14:31:14.125",
            CompareMode::Exact,
            "TimeOnly ミリ秒付き",
        ),
        (
            "timespan_zero",
            10,
            "PT0S",
            CompareMode::Exact,
            "TimeSpan PT0S",
        ),
        (
            "timespan_hm",
            10,
            "PT1H30M",
            CompareMode::Exact,
            "TimeSpan PT1H30M",
        ),
        (
            "timespan_full",
            10,
            "P2DT3H4M5.5S",
            CompareMode::Exact,
            "TimeSpan P2DT3H4M5.5S",
        ),
        (
            "timespan_negative",
            10,
            "-PT5M",
            CompareMode::Exact,
            "TimeSpan -PT5M",
        ),
        (
            "timespan_err_invalid",
            10,
            "INVALID",
            CompareMode::Error,
            "TimeSpan 不正値拒否",
        ),
    ] {
        reg.add(
            "System.Xml",
            "Xml.Convert.XsdScalar",
            name,
            mode,
            desc,
            |w| {
                w.write_u8(kind);
                w.write_str(input);
            },
        );
    }

    // W3C XSD double 正規字句 ("INF" / "-INF" / "NaN") 厳格準拠（意図的仕様差: Changed 2 ケース）
    for (name, input, desc) in [
        (
            "f64_err_infinity_word",
            "Infinity",
            "f64 Infinity 拒否（W3C XSD double 正規字句厳格化: .NET 11 は Ok / dotrs-xml は InvalidValue 拒否）",
        ),
        (
            "f64_err_lower_nan",
            "nan",
            "f64 nan 拒否（W3C XSD double 正規字句厳格化: .NET 11 は Ok / dotrs-xml は InvalidValue 拒否）",
        ),
    ] {
        reg.add_with_verifier(
            "System.Xml",
            "Xml.Convert.XsdScalar",
            name,
            CompareMode::Changed,
            desc,
            |w| {
                w.write_u8(5);
                w.write_str(input);
            },
            verify_xsd_double_lexical_strict,
        );
    }

    // 3. マルチ文字コード双方向クロス往復 (10 エンコーディング × 2 方向 = 20 ケース)
    let encodings: [(u8, &str, &str, &str, &str, &str); 10] = [
        (0, "utf8_no_bom", "注文", "言語", "日本語", "東京都港区🚀"),
        (1, "utf8_bom", "注文", "言語", "日本語", "東京都港区🚀"),
        (
            2,
            "utf16le_no_bom",
            "注文",
            "言語",
            "日本語",
            "東京都港区🚀",
        ),
        (3, "utf16le_bom", "注文", "言語", "日本語", "東京都港区🚀"),
        (
            4,
            "utf16be_no_bom",
            "注文",
            "言語",
            "日本語",
            "東京都港区🚀",
        ),
        (5, "utf16be_bom", "注文", "言語", "日本語", "東京都港区🚀"),
        (
            6,
            "shift_jis_cp932",
            "注文",
            "拡張",
            "①髙㈱ｱｲｳ",
            "東京都港区①髙㈱",
        ),
        (7, "euc_jp", "注文", "種別", "日本語", "東京大阪ｱｲｳ"),
        (8, "iso_2022_jp", "文書", "言語", "日本語", "東京大阪ABC"),
        (9, "iso_8859_1", "doc", "name", "café", "naïve résumé ©"),
    ];

    for (enc_id, enc_name, elem, attr_k, attr_v, body) in encodings {
        reg.add_xml_cross_orig_to_dotrs(
            "System.Xml",
            "Xml.Encoding.Consume",
            format!("enc_dir_a_orig_to_dotrs_{enc_name}"),
            format!("方向A (.NET {enc_name}生成 -> dotrs自動判別読込)"),
            "Xml.Encoding.Produce",
            |w| {
                w.write_u8(enc_id);
                w.write_str(elem);
                w.write_str(attr_k);
                w.write_str(attr_v);
                w.write_str(body);
            },
            |_| {},
        );
        reg.add_xml_cross_dotrs_to_orig(
            "System.Xml",
            "Xml.Encoding.Consume",
            format!("enc_dir_b_dotrs_to_orig_{enc_name}"),
            format!("方向B (dotrs {enc_name}生成 -> .NET自動判別読込)"),
            "Xml.Encoding.Produce",
            |w| {
                w.write_u8(enc_id);
                w.write_str(elem);
                w.write_str(attr_k);
                w.write_str(attr_v);
                w.write_str(body);
            },
            |_| {},
        );
    }
}

fn verify_xsd_double_lexical_strict(resp: &FourEnvResponses) -> Result<(), String> {
    verify_changed_strict_rejection(resp, "InvalidValue:")
}
