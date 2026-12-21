use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use super::{
    check_eq, expect_orig_outcome, read_single_bytes, read_single_str,
    verify_dotrs_three_expected_error, verify_dotrs_three_ok,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry, VerifyFn};

const NS: &str = "System.Text";

fn verify_meta(
    resp: &FourEnvResponses,
    exp_name: &str,
    exp_cp: Option<u32>,
    exp_bom: &[u8],
    exp_sb: bool,
    exp_ebcdic: bool,
) -> Result<(), String> {
    let _orig = expect_orig_outcome(resp)?;
    let p = verify_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(p);
    let name = r.read_string()?;
    let cp = r.read_option(|rr| rr.read_u32())?;
    let bom = r.read_bytes()?.to_vec();
    let is_sb = r.read_bool()?;
    let is_ebcdic = r.read_bool()?;
    r.ensure_exhausted()?;

    check_eq("name", name.as_str(), exp_name)?;
    check_eq("code_page", cp, exp_cp)?;
    check_eq("bom_bytes", bom.as_slice(), exp_bom)?;
    check_eq("is_single_byte", is_sb, exp_sb)?;
    check_eq("is_ebcdic", is_ebcdic, exp_ebcdic)?;
    Ok(())
}

fn verify_changed_sjis_compat_encode(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig_outcome(resp)?;
    if orig.status != RpcStatus::ExpectedError {
        return Err(format!(
            "[csharp] U+301C/U+2212 の厳密 CP932 エンコードは ExpectedError を期待しましたが {:?} でした",
            orig.status
        ));
    }
    let p = verify_dotrs_three_ok(resp)?;
    let bytes = read_single_bytes(p)?;
    check_eq(
        "dotrs ShiftJis compat bytes",
        bytes,
        b"\x81\x60\x81\x7C".as_slice(),
    )
}

fn verify_changed_utf8bom_encode(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig_outcome(resp)?;
    if orig.status != RpcStatus::Ok {
        return Err(format!(
            "[csharp] Ok を期待しましたが {:?} でした",
            orig.status
        ));
    }
    check_eq(
        "csharp bytes",
        read_single_bytes(&orig.payload)?,
        b"ABC".as_slice(),
    )?;

    let p = verify_dotrs_three_ok(resp)?;
    check_eq(
        "dotrs Utf8Bom bytes",
        read_single_bytes(p)?,
        b"\xEF\xBB\xBFABC".as_slice(),
    )
}

fn verify_changed_utf8_strip_bom_decode(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig_outcome(resp)?;
    if orig.status != RpcStatus::Ok {
        return Err(format!(
            "[csharp] Ok を期待しましたが {:?} でした",
            orig.status
        ));
    }
    check_eq(
        "csharp string",
        read_single_str(&orig.payload)?,
        "\u{FEFF}ABC",
    )?;

    let p = verify_dotrs_three_ok(resp)?;
    check_eq("dotrs stripped string", read_single_str(p)?, "ABC")
}

fn verify_changed_cp930_encode_nonempty(resp: &FourEnvResponses) -> Result<(), String> {
    let _orig = expect_orig_outcome(resp)?;
    let p = verify_dotrs_three_ok(resp)?;
    let bytes = read_single_bytes(p)?;
    if !bytes.starts_with(b"\xC1\xC2") || !bytes.ends_with(b"\x0F") {
        return Err(format!("Cp930 出力形式が想定外です: {bytes:02X?}"));
    }
    Ok(())
}

fn verify_changed_cp939_encode_ascii_lower(resp: &FourEnvResponses) -> Result<(), String> {
    let _orig = expect_orig_outcome(resp)?;
    let p = verify_dotrs_three_ok(resp)?;
    let bytes = read_single_bytes(p)?;
    if !bytes.starts_with(b"\xC1\x82") || !bytes.ends_with(b"\x0F") {
        return Err(format!("Cp939 出力形式が想定外です: {bytes:02X?}"));
    }
    Ok(())
}

fn verify_changed_dotrs_str(resp: &FourEnvResponses, expected: &str) -> Result<(), String> {
    let _orig = expect_orig_outcome(resp)?;
    let p = verify_dotrs_three_ok(resp)?;
    check_eq("changed decoded str", read_single_str(p)?, expected)
}

fn verify_changed_eucjp_hojo(resp: &FourEnvResponses) -> Result<(), String> {
    let _orig = expect_orig_outcome(resp)?;
    let p = verify_dotrs_three_ok(resp)?;
    let s = read_single_str(p)?;
    if s.chars().count() != 1 || s == "\u{FFFD}" {
        return Err(format!("JIS X 0212 補助漢字デコード結果が不正です: {s:?}"));
    }
    Ok(())
}

fn verify_changed_sjis_lossy_ascii_recovery(resp: &FourEnvResponses) -> Result<(), String> {
    let _orig = expect_orig_outcome(resp)?;
    let p = verify_dotrs_three_ok(resp)?;
    check_eq("ShiftJis lossy recovery", read_single_str(p)?, "\u{FFFD}0")
}

pub(crate) fn register(reg: &mut SuiteRegistry) {
    register_metadata_and_resolution(reg);
    register_roundtrip_and_errors(reg);
    register_lossy_and_replace(reg);
}

fn register_metadata_and_resolution(reg: &mut SuiteRegistry) {
    let metas: &[(&str, u8, VerifyFn)] = &[
        ("enc_meta_utf8", 0, |r| {
            verify_meta(r, "utf-8", Some(65001), b"", false, false)
        }),
        ("enc_meta_utf8bom", 1, |r| {
            verify_meta(r, "utf-8-bom", Some(65001), b"\xEF\xBB\xBF", false, false)
        }),
        ("enc_meta_utf16le", 2, |r| {
            verify_meta(r, "utf-16le", Some(1200), b"\xFF\xFE", false, false)
        }),
        ("enc_meta_utf16be", 3, |r| {
            verify_meta(r, "utf-16be", Some(1201), b"\xFE\xFF", false, false)
        }),
        ("enc_meta_utf32le", 4, |r| {
            verify_meta(
                r,
                "utf-32le",
                Some(12000),
                b"\xFF\xFE\x00\x00",
                false,
                false,
            )
        }),
        ("enc_meta_utf32be", 5, |r| {
            verify_meta(
                r,
                "utf-32be",
                Some(12001),
                b"\x00\x00\xFE\xFF",
                false,
                false,
            )
        }),
        ("enc_meta_ascii", 6, |r| {
            verify_meta(r, "us-ascii", Some(20127), b"", true, false)
        }),
        ("enc_meta_latin1", 7, |r| {
            verify_meta(r, "iso-8859-1", Some(28591), b"", true, false)
        }),
        ("enc_meta_sjis", 8, |r| {
            verify_meta(r, "shift_jis", Some(932), b"", false, false)
        }),
        ("enc_meta_eucjp", 9, |r| {
            verify_meta(r, "euc-jp", Some(51932), b"", false, false)
        }),
        ("enc_meta_iso2022jp", 10, |r| {
            verify_meta(r, "iso-2022-jp", Some(50220), b"", false, false)
        }),
        ("enc_meta_cp930", 11, |r| {
            verify_meta(r, "IBM930", Some(930), b"", false, true)
        }),
        ("enc_meta_cp939", 12, |r| {
            verify_meta(r, "IBM939", Some(939), b"", false, true)
        }),
    ];
    for &(case_name, enc_id, verifier) in metas {
        reg.add_with_verifier(
            NS,
            "System.Text.Encoding.Metadata",
            case_name,
            CompareMode::Changed,
            format!("enc_id={enc_id}"),
            |w| w.write_u8(enc_id),
            verifier,
        );
    }

    let name_resolutions: &[(&str, bool, &str, u32, Option<u8>)] = &[
        ("enc_from_name_utf8", false, "utf-8", 0, Some(0)),
        ("enc_from_name_utf8bom_sig", false, "utf-8-sig", 0, Some(1)),
        (
            "enc_from_name_win31j_trim_case",
            false,
            "  Windows-31J ",
            0,
            Some(8),
        ),
        ("enc_from_name_ucs2be", false, "ucs-2be", 0, Some(3)),
        ("enc_from_name_ibm930", false, "cp50930", 0, Some(11)),
        ("enc_from_name_ibm939", false, "IBM-939", 0, Some(12)),
        ("enc_from_name_empty_none", false, "   ", 0, None),
        ("enc_from_name_non_ascii_none", false, "日本語", 0, None),
        (
            "enc_from_name_too_long_none",
            false,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0,
            None,
        ),
        ("enc_from_cp_65001", true, "", 65001, Some(0)),
        ("enc_from_cp_1200", true, "", 1200, Some(2)),
        ("enc_from_cp_932", true, "", 932, Some(8)),
        ("enc_from_cp_51932", true, "", 51932, Some(9)),
        ("enc_from_cp_50220", true, "", 50220, Some(10)),
        ("enc_from_cp_50930", true, "", 50930, Some(11)),
        ("enc_from_cp_939", true, "", 939, Some(12)),
        ("enc_from_cp_unknown", true, "", 99999, None),
    ];
    for &(case_name, is_cp, label, cp, expected) in name_resolutions {
        let verifier: VerifyFn = match expected {
            Some(0) => |r| verify_opt_u8(r, Some(0)),
            Some(1) => |r| verify_opt_u8(r, Some(1)),
            Some(2) => |r| verify_opt_u8(r, Some(2)),
            Some(3) => |r| verify_opt_u8(r, Some(3)),
            Some(8) => |r| verify_opt_u8(r, Some(8)),
            Some(9) => |r| verify_opt_u8(r, Some(9)),
            Some(10) => |r| verify_opt_u8(r, Some(10)),
            Some(11) => |r| verify_opt_u8(r, Some(11)),
            Some(12) => |r| verify_opt_u8(r, Some(12)),
            _ => |r| verify_opt_u8(r, None),
        };
        reg.add_with_verifier(
            NS,
            "System.Text.Encoding.ResolveNameAndCodePage",
            case_name,
            CompareMode::DotrsOnly,
            format!("is_cp={is_cp}, label={label:?}, cp={cp}"),
            |w| {
                w.write_bool(is_cp);
                w.write_str(label);
                w.write_u32(cp);
            },
            verifier,
        );
    }
}

fn verify_opt_u8(resp: &FourEnvResponses, expected: Option<u8>) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(p);
    let actual = r.read_option(|rr| rr.read_u8())?;
    r.ensure_exhausted()?;
    check_eq("Option<u8>", actual, expected)
}

fn register_roundtrip_and_errors(reg: &mut SuiteRegistry) {
    // 1. Exact EncodeStrict
    let exact_encodes: &[(&str, u8, &str)] = &[
        ("enc_exact_utf8_empty", 0, ""),
        ("enc_exact_utf8_jp_emoji", 0, "ABC日本語😀"),
        ("enc_exact_utf16le_jp_emoji", 2, "ABC日本語😀"),
        ("enc_exact_utf16be_jp_emoji", 3, "ABC日本語😀"),
        ("enc_exact_utf32le_jp_emoji", 4, "ABC日本語😀"),
        ("enc_exact_utf32be_jp_emoji", 5, "ABC日本語😀"),
        ("enc_exact_ascii", 6, "Hello, ASCII 0123!"),
        ("enc_exact_latin1", 7, "Caf\u{00E9} \u{00FF}\u{00A9}"),
        (
            "enc_exact_sjis_jp_halfkana_gaiji",
            8,
            "ABCｱｲｳ漢字～㈱\u{E000}",
        ),
        ("enc_exact_eucjp_jp", 9, "ABCあいう漢字"),
        ("enc_exact_iso2022jp_jp", 10, "ABCあいう漢字XYZ"),
    ];
    for &(case_name, enc_id, text) in exact_encodes {
        reg.add(
            NS,
            "System.Text.Encoding.EncodeStrict",
            case_name,
            CompareMode::Exact,
            format!("enc_id={enc_id}, text={text:?}"),
            |w| {
                w.write_u8(enc_id);
                w.write_str(text);
            },
        );
    }

    // 2. Exact DecodeStrict
    let exact_decodes: &[(&str, u8, &[u8])] = &[
        ("dec_exact_utf8_empty", 0, b""),
        ("dec_exact_utf8_jp_emoji", 0, "ABC日本語😀".as_bytes()),
        ("dec_exact_utf16le_surrogate", 2, b"A\x00\x3D\xD8\x00\xDE"),
        ("dec_exact_utf16be_surrogate", 3, b"\x00A\xD8\x3D\xDE\x00"),
        ("dec_exact_utf32le", 4, b"A\x00\x00\x00\x00\xF6\x01\x00"),
        ("dec_exact_utf32be", 5, b"\x00\x00\x00A\x00\x01\xF6\x00"),
        ("dec_exact_ascii", 6, b"Hello 7bit"),
        ("dec_exact_latin1_all_high", 7, b"A\xA9\xE9\xFF"),
        ("dec_exact_sjis_mixed", 8, b"A\xB1\x82\xA0\x8A\xBF\xF0\x40"),
        ("dec_exact_eucjp_mixed", 9, b"A\xA4\xA2\xB4\xC1"),
        ("dec_exact_iso2022jp", 10, b"A\x1B$B$\"\x1B(BZ"),
    ];
    for &(case_name, enc_id, raw) in exact_decodes {
        reg.add(
            NS,
            "System.Text.Encoding.DecodeStrict",
            case_name,
            CompareMode::Exact,
            format!("enc_id={enc_id}, len={}", raw.len()),
            |w| {
                w.write_u8(enc_id);
                w.write_bytes(raw);
            },
        );
    }

    // DecodeKeepBom (Exact): strip_bom=false で C# と一致
    reg.add(
        NS,
        "System.Text.Encoding.DecodeKeepBom",
        "dec_exact_keep_utf8_bom",
        CompareMode::Exact,
        "UTF-8 BOM を除去せず U+FEFF として保持",
        |w| {
            w.write_u8(0);
            w.write_bytes(b"\xEF\xBB\xBFABC");
        },
    );

    // 3. Changed (BOM 付与/除去・ShiftJis 7組記号・EBCDIC Cp930/Cp939・EUC-JP 0x8F)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.EncodeStrict",
        "enc_changed_utf8bom_preamble",
        CompareMode::Changed,
        "Utf8Bom エンコード時の BOM 自動付与差異",
        |w| {
            w.write_u8(1);
            w.write_str("ABC");
        },
        verify_changed_utf8bom_encode,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeStrict",
        "dec_changed_utf8_strip_bom",
        CompareMode::Changed,
        "Utf8 既定デコード時の先頭 BOM 自動除去差異",
        |w| {
            w.write_u8(0);
            w.write_bytes(b"\xEF\xBB\xBFABC");
        },
        verify_changed_utf8_strip_bom_decode,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.EncodeStrict",
        "enc_changed_sjis_compat_wave_minus",
        CompareMode::Changed,
        "ShiftJis 既定エンコード時の波ダッシュ U+301C / 負号 U+2212 自動受理",
        |w| {
            w.write_u8(8);
            w.write_str("〜−");
        },
        verify_changed_sjis_compat_encode,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.EncodeStrict",
        "enc_changed_cp930_katakana_kanji",
        CompareMode::Changed,
        "Cp930 (EBCDIC カタカナ拡張) エンコードと SO/SI 終端復帰",
        |w| {
            w.write_u8(11);
            w.write_str("ABｱｲ漢字");
        },
        verify_changed_cp930_encode_nonempty,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.EncodeStrict",
        "enc_changed_cp939_lower_kanji",
        CompareMode::Changed,
        "Cp939 (EBCDIC 英小文字拡張) エンコードと SO/SI 終端復帰",
        |w| {
            w.write_u8(12);
            w.write_str("Ab漢字");
        },
        verify_changed_cp939_encode_ascii_lower,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeStrict",
        "dec_changed_cp930_so_si",
        CompareMode::Changed,
        "Cp930 EBCDIC SBCS+DBCS デコード",
        |w| {
            w.write_u8(11);
            w.write_bytes(b"\xC1\xC2\x40\xF0\x0E\x40\x40\x0F");
        },
        |r| verify_changed_dotrs_str(r, "AB 0　"),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeStrict",
        "dec_changed_cp939_so_si",
        CompareMode::Changed,
        "Cp939 EBCDIC 英小文字+DBCS デコード",
        |w| {
            w.write_u8(12);
            w.write_bytes(b"\xC1\x82\x40\xF0\x0E\x40\x40\x0F");
        },
        |r| verify_changed_dotrs_str(r, "Ab 0　"),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeStrict",
        "dec_changed_eucjp_0212_hojo",
        CompareMode::Changed,
        "EucJp 3バイト JIS X 0212 補助漢字 (0x8F B0 A1) デコード",
        |w| {
            w.write_u8(9);
            w.write_bytes(b"\x8F\xB0\xA1");
        },
        verify_changed_eucjp_hojo,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeStrict",
        "dec_changed_eucjp_0x8e_halfkana",
        CompareMode::Changed,
        "EucJp 2バイト半角カナ (0x8E B1 B2 -> ｱｲ) デコード",
        |w| {
            w.write_u8(9);
            w.write_bytes(b"\x8E\xB1\x8E\xB2");
        },
        |r| verify_changed_dotrs_str(r, "ｱｲ"),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeStrict",
        "dec_changed_iso2022jp_esc_i_halfkana",
        CompareMode::Changed,
        "Iso2022Jp ESC ( I 半角カナデコード",
        |w| {
            w.write_u8(10);
            w.write_bytes(b"\x1B(I123\x1B(B");
        },
        |r| verify_changed_dotrs_str(r, "ｱｲｳ"),
    );

    // 4. Error (厳格モード 4 環境エラー一致)
    let strict_encode_errors: &[(&str, u8, &str)] = &[
        ("enc_err_ascii_jp", 6, "あ"),
        ("enc_err_latin1_jp", 7, "あ"),
        ("enc_err_sjis_emoji", 8, "😀"),
        ("enc_err_eucjp_emoji", 9, "😀"),
        ("enc_err_iso2022jp_emoji", 10, "😀"),
    ];
    for &(case_name, enc_id, text) in strict_encode_errors {
        reg.add(
            NS,
            "System.Text.Encoding.EncodeStrict",
            case_name,
            CompareMode::Error,
            format!("enc_id={enc_id}, unmappable={text:?}"),
            |w| {
                w.write_u8(enc_id);
                w.write_str(text);
            },
        );
    }

    let strict_decode_errors: &[(&str, u8, &[u8])] = &[
        ("dec_err_utf8_invalid_ff", 0, b"\xFF\xFE"),
        ("dec_err_utf8_truncated", 0, b"A\xE3\x81"),
        ("dec_err_utf8_overlong", 0, b"\xC0\xAF"),
        ("dec_err_utf16le_lone_high", 2, b"\x41\x00\x3D\xD8"),
        ("dec_err_utf16le_odd_len", 2, b"\x41\x00\x42"),
        ("dec_err_utf32le_surrogate", 4, b"\x00\xD8\x00\x00"),
        ("dec_err_utf32le_out_of_range", 4, b"\x00\x00\x11\x00"),
        ("dec_err_utf32le_bad_len", 4, b"\x41\x00\x00"),
        ("dec_err_ascii_8bit", 6, b"A\x80B"),
        ("dec_err_sjis_truncated", 8, b"\x82"),
        ("dec_err_sjis_bad_trail", 8, b"\x81\x20"),
        ("dec_err_eucjp_truncated_0x8f", 9, b"\x8F\xB0"),
    ];
    for &(case_name, enc_id, raw) in strict_decode_errors {
        reg.add(
            NS,
            "System.Text.Encoding.DecodeStrict",
            case_name,
            CompareMode::Error,
            format!("enc_id={enc_id}, len={}", raw.len()),
            |w| {
                w.write_u8(enc_id);
                w.write_bytes(raw);
            },
        );
    }

    // EBCDIC 異常系 (DotrsOnly ExpectedError)
    let ebcdic_errors: &[(&str, u8, &[u8])] = &[
        ("dec_err_cp930_double_so", 11, b"\x0E\x0E"),
        ("dec_err_cp930_lone_si", 11, b"\x0F"),
        ("dec_err_cp939_unclosed_so_eof", 12, b"\x0E\x45\x41"),
    ];
    for &(case_name, enc_id, raw) in ebcdic_errors {
        reg.add_with_verifier(
            NS,
            "System.Text.Encoding.DecodeStrict",
            case_name,
            CompareMode::DotrsOnly,
            format!("EBCDIC シフト異常 enc_id={enc_id}"),
            |w| {
                w.write_u8(enc_id);
                w.write_bytes(raw);
            },
            verify_dotrs_three_expected_error,
        );
    }
}

fn register_lossy_and_replace(reg: &mut SuiteRegistry) {
    // Lossy Exact
    reg.add(
        NS,
        "System.Text.Encoding.EncodeLossy",
        "enc_lossy_exact_ascii",
        CompareMode::Exact,
        "Ascii encode_lossy -> ?",
        |w| {
            w.write_u8(6);
            w.write_str("AあB");
        },
    );
    reg.add(
        NS,
        "System.Text.Encoding.DecodeLossy",
        "dec_lossy_exact_utf8",
        CompareMode::Exact,
        "Utf8 decode_lossy -> U+FFFD",
        |w| {
            w.write_u8(0);
            w.write_bytes(b"A\xE3\x81B");
        },
    );
    reg.add(
        NS,
        "System.Text.Encoding.DecodeLossy",
        "dec_lossy_exact_ascii",
        CompareMode::Exact,
        "Ascii decode_lossy -> U+FFFD",
        |w| {
            w.write_u8(6);
            w.write_bytes(b"A\x80B");
        },
    );

    // ShiftJis 2 バイト目 ASCII 回復 (Changed: 0x30 '0' は第2バイト範囲外のため先行 0x81 のみ置換)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.DecodeLossy",
        "dec_lossy_changed_sjis_ascii_recovery",
        CompareMode::Changed,
        "ShiftJis 2バイト目 ASCII バイト回復",
        |w| {
            w.write_u8(8);
            w.write_bytes(b"\x81\x30");
        },
        verify_changed_sjis_lossy_ascii_recovery,
    );

    // EBCDIC encode_lossy (0x6F '?' 置換)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.EncodeLossy",
        "enc_lossy_cp930_0x6f",
        CompareMode::DotrsOnly,
        "Cp930 encode_lossy で表現不能文字が 0x6F へ置換",
        |w| {
            w.write_u8(11);
            w.write_str("A😀B");
        },
        |resp| {
            let p = verify_dotrs_three_ok(resp)?;
            check_eq(
                "Cp930 lossy bytes",
                read_single_bytes(p)?,
                b"\xC1\x6F\xC2".as_slice(),
            )
        },
    );

    // Replace Exact & Error
    reg.add(
        NS,
        "System.Text.Encoding.EncodeReplace",
        "enc_replace_exact_latin1",
        CompareMode::Exact,
        "Latin1 encode_replace(\"[?]\")",
        |w| {
            w.write_u8(7);
            w.write_str("AあB");
            w.write_str("[?]");
        },
    );
    reg.add(
        NS,
        "System.Text.Encoding.DecodeReplace",
        "dec_replace_exact_ascii",
        CompareMode::Exact,
        "Ascii decode_replace(\"<BAD>\")",
        |w| {
            w.write_u8(6);
            w.write_bytes(b"A\x80B");
            w.write_str("<BAD>");
        },
    );
    reg.add(
        NS,
        "System.Text.Encoding.EncodeReplace",
        "enc_replace_err_unmappable_replacement",
        CompareMode::Error,
        "replacement 自体が表現不能な場合はエラー",
        |w| {
            w.write_u8(6);
            w.write_str("AあB");
            w.write_str("日本語");
        },
    );
}
