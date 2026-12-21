use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{
    check_eq, read_single_bytes, read_single_str, verify_dotrs_three_expected_error,
    verify_dotrs_three_ok,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry, VerifyFn};

const NS: &str = "System.Text";

fn verify_err_detail(
    resp: &FourEnvResponses,
    exp_kind: u8,
    exp_cp: u32,
    exp_enc_id: u8,
    exp_offset: u32,
    exp_len: u32,
    exp_io_kind: u8,
) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(p);
    let kind = r.read_u8()?;
    let cp = r.read_u32()?;
    let enc_id = r.read_u8()?;
    let offset = r.read_u32()?;
    let len = r.read_u32()?;
    let msg = r.read_string()?;
    let disp = r.read_string()?;
    let io_kind = r.read_u8()?;
    r.ensure_exhausted()?;

    check_eq("kind", kind, exp_kind)?;
    check_eq("unmappable_cp", cp, exp_cp)?;
    check_eq("encoding", enc_id, exp_enc_id)?;
    check_eq("offset", offset, exp_offset)?;
    check_eq("length", len, exp_len)?;
    check_eq("io_kind", io_kind, exp_io_kind)?;
    if msg.is_empty() || !disp.contains("文字コード変換エラー") {
        return Err(format!(
            "メッセージ/Display が不正です: msg={msg:?}, disp={disp:?}"
        ));
    }
    Ok(())
}

fn verify_detect_detail(
    resp: &FourEnvResponses,
    exp_enc: u8,
    min_conf: u8,
    max_conf: u8,
    exp_bom: bool,
) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(p);
    let simple = r.read_u8()?;
    let detailed = r.read_u8()?;
    let conf = r.read_u8()?;
    let has_bom = r.read_bool()?;
    r.ensure_exhausted()?;

    check_eq("detect == detect_detailed.encoding", simple, detailed)?;
    check_eq("encoding", detailed, exp_enc)?;
    check_eq("has_bom", has_bom, exp_bom)?;
    if conf < min_conf || conf > max_conf {
        return Err(format!(
            "confidence 範囲外: actual={conf}, expected={min_conf}..={max_conf}"
        ));
    }
    Ok(())
}

pub(crate) fn register(reg: &mut SuiteRegistry) {
    register_options_and_errors(reg);
    register_maps_and_hooks(reg);
    register_normalize_and_detect(reg);
}

fn register_options_and_errors(reg: &mut SuiteRegistry) {
    // EncodingOptions: strip_bom_on_decode=false (UTF-16LE BOM 保持)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.WithOptions",
        "enc_opt_keep_utf16le_bom",
        CompareMode::DotrsOnly,
        "EncodingOptions::with_strip_bom_on_decode(false) UTF-16LE",
        |w| {
            w.write_u8(2);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(true);
            w.write_u8(0);
            w.write_bytes(b"\xFF\xFEA\x00");
        },
        |r| {
            check_eq(
                "str",
                read_single_str(verify_dotrs_three_ok(r)?)?,
                "\u{FEFF}A",
            )
        },
    );

    // EncodingOptions: accept_compat_variants_on_encode=false
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.WithOptions",
        "enc_opt_reject_compat_sjis_wave",
        CompareMode::DotrsOnly,
        "accept_compat_variants_on_encode=false で ShiftJis U+301C 拒否",
        |w| {
            w.write_u8(8);
            w.write_bool(true);
            w.write_bool(true);
            w.write_bool(false);
            w.write_u8(0);
            w.write_bytes("〜".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );

    // EncodingOptions: decode_glyph_style = PreferJisStandard vs PreferWindows31J
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.WithOptions",
        "enc_opt_decode_glyph_prefer_jis",
        CompareMode::DotrsOnly,
        "ShiftJis 0x8160 を PreferJisStandard で U+301C へデコード",
        |w| {
            w.write_u8(8);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bool(true);
            w.write_u8(2);
            w.write_bytes(b"\x81\x60");
        },
        |r| check_eq("str", read_single_str(verify_dotrs_three_ok(r)?)?, "〜"),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.WithOptions",
        "enc_opt_decode_glyph_prefer_win31j",
        CompareMode::DotrsOnly,
        "EucJp 0xA1C1 を PreferWindows31J で U+FF5E へデコード",
        |w| {
            w.write_u8(9);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bool(true);
            w.write_u8(1);
            w.write_bytes(b"\xA1\xC1");
        },
        |r| check_eq("str", read_single_str(verify_dotrs_three_ok(r)?)?, "～"),
    );

    // EncodingError 詳細検証
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.ErrorInspect",
        "enc_err_inspect_unmappable_ascii",
        CompareMode::DotrsOnly,
        "Ascii \"ABあ\" -> UnmappableChar('あ'), offset=2, len=3, IoErrorKind::InvalidData",
        |w| {
            w.write_u8(6);
            w.write_bool(true);
            w.write_bool(true);
            w.write_bytes("ABあ".as_bytes());
        },
        |r| verify_err_detail(r, 2, 'あ' as u32, 6, 2, 3, 2),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.ErrorInspect",
        "enc_err_inspect_utf8_unexpected_eof",
        CompareMode::DotrsOnly,
        "Utf8 b\"A\\xE3\\x81\" -> UnexpectedEof, offset=1, len=2, IoErrorKind::InvalidUtf8",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bytes(b"A\xE3\x81");
        },
        |r| verify_err_detail(r, 1, 0, 0, 1, 2, 1),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.ErrorInspect",
        "enc_err_inspect_utf8_invalid_seq",
        CompareMode::DotrsOnly,
        "Utf8 b\"\\xFF\" -> InvalidByteSequence, offset=0, len=1, IoErrorKind::InvalidUtf8",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bytes(b"\xFF");
        },
        |r| verify_err_detail(r, 0, 0, 0, 0, 1, 1),
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.ErrorInspect",
        "enc_err_inspect_sjis_undefined_code",
        CompareMode::DotrsOnly,
        "ShiftJis 未定義コード b\"\\x81\\xAD\" -> UndefinedCode, offset=0, len=2, InvalidData",
        |w| {
            w.write_u8(8);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bytes(b"\x81\xAD");
        },
        |r| verify_err_detail(r, 3, 0, 8, 0, 2, 2),
    );
}

fn register_maps_and_hooks(reg: &mut SuiteRegistry) {
    // 0: DecodeMap::from_sorted_slice (ShiftJis 外字上書き + lookup)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_decode_map_sorted_gaiji",
        CompareMode::DotrsOnly,
        "DecodeMap::from_sorted_slice で ShiftJis 外字 PUA 上書き",
        |w| {
            w.write_u8(0);
            w.write_u8(8);
            w.write_bytes(b"A\xF0\x40\xF0\x41Z");
        },
        |resp| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let text = r.read_string()?;
            let hit = r.read_string()?;
            let miss = r.read_bool()?;
            r.ensure_exhausted()?;
            check_eq("text", text.as_str(), "A[外字1][外字2]Z")?;
            check_eq("lookup hit", hit.as_str(), "[外字2]")?;
            check_eq("lookup miss", miss, true)?;
            Ok(())
        },
    );

    // 1: DecodeMap::from_entries (Ascii 未登録バイト列はエラー維持)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_decode_map_entries_hit",
        CompareMode::DotrsOnly,
        "DecodeMap::from_entries (未ソート) で Ascii 未定義バイト置換",
        |w| {
            w.write_u8(1);
            w.write_u8(6);
            w.write_bytes(b"A\x80\xFFB");
        },
        |r| {
            check_eq(
                "str",
                read_single_str(verify_dotrs_three_ok(r)?)?,
                "A<EUR><FF>B",
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_decode_map_entries_unmapped_err",
        CompareMode::DotrsOnly,
        "DecodeMap 未登録バイトは元の EncodingError 返却",
        |w| {
            w.write_u8(1);
            w.write_u8(6);
            w.write_bytes(b"A\x81B");
        },
        verify_dotrs_three_expected_error,
    );

    // 2: EncodeMap::from_sorted_slice (EucJp 旧字体フォールバック + lookup)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_map_sorted_eucjp",
        CompareMode::DotrsOnly,
        "EncodeMap::from_sorted_slice (髙->高, 﨑->崎)",
        |w| {
            w.write_u8(2);
            w.write_u8(9);
            w.write_bytes("髙﨑".as_bytes());
        },
        |resp| {
            let p = verify_dotrs_three_ok(resp)?;
            let mut r = PayloadReader::new(p);
            let bytes = r.read_bytes()?.to_vec();
            let hit = r.read_string()?;
            let miss = r.read_bool()?;
            r.ensure_exhausted()?;
            check_eq("hit", hit.as_str(), "高")?;
            check_eq("miss", miss, true)?;
            if bytes.len() != 4 {
                return Err(format!("EUC-JP 2文字のバイト長が不正です: {}", bytes.len()));
            }
            Ok(())
        },
    );

    // 3: EncodeMap::from_entries 正常 & 置換文字列表現不能エラー
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_map_entries_latin1_hit",
        CompareMode::DotrsOnly,
        "EncodeMap::from_entries (未ソート) で Latin1 置換",
        |w| {
            w.write_u8(3);
            w.write_u8(7);
            w.write_bytes("X😀あY".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"X:grin:aY".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_map_entries_unmappable_replacement_err",
        CompareMode::DotrsOnly,
        "EncodeMap 置換先文字列が対象エンコーディングで表現不能時はエラー",
        |w| {
            w.write_u8(3);
            w.write_u8(6);
            w.write_bytes("★".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );

    // 4: decode_with_hook (正常 + 中断エラー)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_decode_with_hook_ok",
        CompareMode::DotrsOnly,
        "decode_with_hook で UnmappedBytes 情報を用いた置換",
        |w| {
            w.write_u8(4);
            w.write_u8(6);
            w.write_bytes(b"A\x80B");
        },
        |r| {
            check_eq(
                "hook decoded",
                read_single_str(verify_dotrs_three_ok(r)?)?,
                "A[InvalidByteSequence@1:80]B",
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_decode_with_hook_abort_err",
        CompareMode::DotrsOnly,
        "decode_with_hook フックが Err を返した場合の即座中断",
        |w| {
            w.write_u8(4);
            w.write_u8(6);
            w.write_bytes(b"A\xEEB");
        },
        verify_dotrs_three_expected_error,
    );

    // 5: encode_with_hook (write_replacement_str + write_raw_sbcs + write_raw_dbcs_pair)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_with_hook_iso2022jp_sbcs_and_dbcs",
        CompareMode::DotrsOnly,
        "Iso2022Jp encode_with_hook でシフト状態自動保守",
        |w| {
            w.write_u8(5);
            w.write_u8(10);
            w.write_bytes("あ★い😀".as_bytes());
        },
        |r| {
            let b = read_single_bytes(verify_dotrs_three_ok(r)?)?;
            if !b.ends_with(b"[U+1F600@9]") {
                return Err(format!("Iso2022Jp hook 出力末尾が不正です: {b:02X?}"));
            }
            Ok(())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_with_hook_cp939_raw_dbcs_pair",
        CompareMode::DotrsOnly,
        "Cp939 encode_with_hook で write_raw_dbcs_pair + SI 閉鎖",
        |w| {
            w.write_u8(5);
            w.write_u8(12);
            w.write_bytes("A♥B".as_bytes());
        },
        |r| {
            check_eq(
                "Cp939 hook bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\xC1\x0E\x40\x40\x0F\xC2".as_slice(),
            )
        },
    );

    // 6: encode_with_hook Sink 異常系 (EBCDIC に 0x0E SBCS / 範囲外 DBCS 拒否)
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_with_hook_ebcdic_reject_so_sbcs",
        CompareMode::DotrsOnly,
        "EncodeSink::write_raw_sbcs(0x0E) on Cp939 拒否",
        |w| {
            w.write_u8(6);
            w.write_u8(12);
            w.write_bytes("😀".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.MapsAndHooks",
        "enc_encode_with_hook_ebcdic_reject_bad_dbcs",
        CompareMode::DotrsOnly,
        "EncodeSink::write_raw_dbcs_pair(0x20, 0x20) on Cp939 拒否",
        |w| {
            w.write_u8(6);
            w.write_u8(12);
            w.write_bytes("🚀".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );
}

fn register_normalize_and_detect(reg: &mut SuiteRegistry) {
    let all_win31j = "―～∥－￠￡￢";
    let all_jis = "—〜‖−¢£¬";

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.NormalizeSymbols",
        "norm_sym_standard_noop",
        CompareMode::DotrsOnly,
        "GlyphStyle::Standard は無変換",
        |w| {
            w.write_u8(0);
            w.write_str("〜～−－");
        },
        |r| {
            check_eq(
                "str",
                read_single_str(verify_dotrs_three_ok(r)?)?,
                "〜～−－",
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.NormalizeSymbols",
        "norm_sym_prefer_win31j_all7",
        CompareMode::DotrsOnly,
        "GlyphStyle::PreferWindows31J で 7 組すべてを Win31J 側へ統一",
        |w| {
            w.write_u8(1);
            w.write_str(all_jis);
        },
        |r| {
            check_eq(
                "str",
                read_single_str(verify_dotrs_three_ok(r)?)?,
                "―～∥－￠￡￢",
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.NormalizeSymbols",
        "norm_sym_prefer_jis_all7",
        CompareMode::DotrsOnly,
        "GlyphStyle::PreferJisStandard で 7 組すべてを JIS 標準側へ統一",
        |w| {
            w.write_u8(2);
            w.write_str(all_win31j);
        },
        |r| {
            check_eq(
                "str",
                read_single_str(verify_dotrs_three_ok(r)?)?,
                "—〜‖−¢£¬",
            )
        },
    );

    // detect / detect_detailed 全4段階
    let detect_cases: &[(&str, &[u8], VerifyFn)] = &[
        (
            "detect_bom_utf32le_over_utf16le",
            b"\xFF\xFE\x00\x00A\x00\x00\x00",
            |r| verify_detect_detail(r, 4, 100, 100, true),
        ),
        (
            "detect_bom_utf32be",
            b"\x00\x00\xFE\xFF\x00\x00\x00A",
            |r| verify_detect_detail(r, 5, 100, 100, true),
        ),
        ("detect_bom_utf8bom", b"\xEF\xBB\xBFhello", |r| {
            verify_detect_detail(r, 1, 100, 100, true)
        }),
        ("detect_bom_utf16le", b"\xFF\xFEA\x00", |r| {
            verify_detect_detail(r, 2, 100, 100, true)
        }),
        ("detect_bom_utf16be", b"\xFE\xFF\x00A", |r| {
            verify_detect_detail(r, 3, 100, 100, true)
        }),
        ("detect_empty_utf8_conf50", b"", |r| {
            verify_detect_detail(r, 0, 50, 50, false)
        }),
        (
            "detect_iso2022jp_conf98",
            b"ABC\x1B$B$3$s$K$A$O\x1B(B",
            |r| verify_detect_detail(r, 10, 98, 98, false),
        ),
        ("detect_pure_ascii_conf95", b"Hello, world!\n", |r| {
            verify_detect_detail(r, 6, 95, 95, false)
        }),
        ("detect_ascii_with_nul_conf85", b"ABC\x00DEF", |r| {
            verify_detect_detail(r, 6, 85, 85, false)
        }),
        (
            "detect_nobom_utf16le_ascii_conf90",
            b"H\x00e\x00l\x00l\x00o\x00",
            |r| verify_detect_detail(r, 2, 90, 90, false),
        ),
        (
            "detect_utf8_multibyte_conf97_99",
            "日本語のUTF-8文字列です".as_bytes(),
            |r| verify_detect_detail(r, 0, 97, 99, false),
        ),
        (
            "detect_shift_jis_japanese",
            b"\x82\xB1\x82\xF1\x82\xC9\x82\xBF\x82\xCD\x93\xFA\x96\x7B\x8C\xEA",
            |r| verify_detect_detail(r, 8, 75, 95, false),
        ),
        (
            "detect_euc_jp_japanese",
            b"\xA4\xB3\xA4\xF3\xA4\xCB\xA4\xC1\xA4\xCF\xC6\xFC\xCB\xDC\xB8\xEC",
            |r| verify_detect_detail(r, 9, 75, 95, false),
        ),
        ("detect_latin1_fallback_conf40", b"\x80\x80\x80\x80", |r| {
            verify_detect_detail(r, 7, 40, 40, false)
        }),
    ];
    for &(case_name, raw, verifier) in detect_cases {
        reg.add_with_verifier(
            NS,
            "System.Text.Encoding.Detect",
            case_name,
            CompareMode::DotrsOnly,
            format!("detect len={}", raw.len()),
            |w| w.write_bytes(raw),
            verifier,
        );
    }
}
