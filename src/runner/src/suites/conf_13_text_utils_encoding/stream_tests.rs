use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadReader;

use super::{
    check_eq, expect_orig_outcome, read_single_bytes, verify_dotrs_three_expected_error,
    verify_dotrs_three_ok,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Text";

fn split_bytes_chunks(bytes: &[u8], chunk_len: usize) -> Vec<Vec<u8>> {
    let step = if chunk_len == 0 { 1 } else { chunk_len };
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let end = idx.saturating_add(step).min(bytes.len());
        if let Some(slice) = bytes.get(idx..end) {
            out.push(slice.to_vec());
        }
        idx = end;
    }
    out
}

fn verify_reader_str(
    resp: &FourEnvResponses,
    expected: &str,
    exp_enc_id: u8,
) -> Result<(), String> {
    let p = verify_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(p);
    let actual = r.read_string()?;
    let enc_id = r.read_u8()?;
    r.ensure_exhausted()?;
    check_eq("decoded string", actual.as_str(), expected)?;
    check_eq("encoding()", enc_id, exp_enc_id)?;
    Ok(())
}

pub(crate) fn register(reg: &mut SuiteRegistry) {
    register_reader_tests(reg);
    register_writer_tests(reg);
}

fn register_reader_tests(reg: &mut SuiteRegistry) {
    // 1. Exact: 1〜3 バイト供給 + 各種バッファ長での BOM・マルチバイト・サロゲート・シフト跨ぎ
    let exact_cases: &[(&str, u8, u8, u8, bool, &[u8])] = &[
        (
            "reader_exact_utf8_1byte_buf2",
            0,
            1,
            2,
            true,
            "ABC日本語😀".as_bytes(),
        ),
        (
            "reader_exact_utf8bom_1byte_strip",
            1,
            1,
            0,
            true,
            b"\xEF\xBB\xBF\xE3\x81\x82A",
        ),
        (
            "reader_exact_utf16le_1byte_bom_surrogate",
            2,
            1,
            3,
            true,
            b"\xFF\xFEA\x00\x3D\xD8\x00\xDE",
        ),
        (
            "reader_exact_utf16be_1byte_bom_surrogate",
            3,
            1,
            0,
            true,
            b"\xFE\xFF\x00A\xD8\x3D\xDE\x00",
        ),
        (
            "reader_exact_utf32le_3byte_bom",
            4,
            3,
            0,
            true,
            b"\xFF\xFE\x00\x00A\x00\x00\x00\x00\xF6\x01\x00",
        ),
        (
            "reader_exact_utf32be_3byte_bom",
            5,
            3,
            0,
            true,
            b"\x00\x00\xFE\xFF\x00\x00\x00A\x00\x01\xF6\x00",
        ),
        (
            "reader_exact_sjis_1byte_buf3",
            8,
            1,
            3,
            true,
            b"A\xB1\x82\xA0\x8A\xBF",
        ),
        (
            "reader_exact_eucjp_1byte",
            9,
            1,
            0,
            true,
            b"A\xA4\xA2\xB4\xC1",
        ),
        (
            "reader_exact_iso2022jp_1byte_shift",
            10,
            1,
            0,
            true,
            b"A\x1B$B$3$s$K$A$O\x1B(BZ",
        ),
        ("reader_exact_empty_input", 0, 1, 0, true, b""),
    ];
    for &(case_name, enc_id, chunk_sz, read_buf_sz, strip_bom, raw) in exact_cases {
        reg.add(
            NS,
            "System.Text.EncodingReader.ReadChunked",
            case_name,
            CompareMode::Exact,
            format!(
                "enc={enc_id}, chunk={chunk_sz}, rbuf={read_buf_sz}, len={}",
                raw.len()
            ),
            |w| {
                w.write_u8(enc_id);
                w.write_u8(chunk_sz);
                w.write_u8(read_buf_sz);
                w.write_bool(false);
                w.write_bool(strip_bom);
                w.write_u8(0);
                w.write_bytes(raw);
            },
        );
    }

    // 2. Exact (lossy=true): 1 バイト供給での孤立サロゲート/途切れ置換
    reg.add(
        NS,
        "System.Text.EncodingReader.ReadChunked",
        "reader_exact_lossy_utf16le_lone_surrogate",
        CompareMode::Exact,
        "new_lossy Utf16Le 1バイト供給 孤立サロゲート -> A\\u{FFFD}",
        |w| {
            w.write_u8(2);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bool(true);
            w.write_bool(true);
            w.write_u8(0);
            w.write_bytes(b"A\x00\x3D\xD8");
        },
    );

    // 3. Error: 厳格モード 1 バイト供給での途切れ/不正シーケンス
    let err_cases: &[(&str, u8, &[u8])] = &[
        ("reader_err_utf8_truncated", 0, b"A\xE3\x81"),
        ("reader_err_utf8_invalid", 0, b"\xFF\xFE"),
        ("reader_err_utf16le_lone_surrogate", 2, b"A\x00\x3D\xD8"),
        ("reader_err_sjis_truncated", 8, b"A\x82"),
    ];
    for &(case_name, enc_id, raw) in err_cases {
        reg.add(
            NS,
            "System.Text.EncodingReader.ReadChunked",
            case_name,
            CompareMode::Error,
            format!("enc={enc_id}, len={}", raw.len()),
            |w| {
                w.write_u8(enc_id);
                w.write_u8(1);
                w.write_u8(0);
                w.write_bool(false);
                w.write_bool(true);
                w.write_u8(0);
                w.write_bytes(raw);
            },
        );
    }

    // 4. Changed / DotrsOnly: EBCDIC 1バイト供給・未閉じ SO・EucJp 0x8F 3バイト跨ぎ・with_options
    reg.add_with_verifier(
        NS,
        "System.Text.EncodingReader.ReadChunked",
        "reader_changed_cp939_1byte_so_si",
        CompareMode::Changed,
        "Cp939 1バイト供給 SO/SI 跨ぎデコード",
        |w| {
            w.write_u8(12);
            w.write_u8(1);
            w.write_u8(2);
            w.write_bool(false);
            w.write_bool(true);
            w.write_u8(0);
            w.write_bytes(b"\xC1\x82\x0E\x40\x40\x0F\xF0");
        },
        |r| {
            let _orig = expect_orig_outcome(r)?;
            verify_reader_str(r, "Ab　0", 12)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingReader.ReadChunked",
        "reader_dotrs_cp930_unclosed_so_eof_err",
        CompareMode::DotrsOnly,
        "Cp930 1バイト供給 未閉じ SO 末尾 EOF で厳密エラー",
        |w| {
            w.write_u8(11);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bool(false);
            w.write_bool(true);
            w.write_u8(0);
            w.write_bytes(b"\xC1\x0E\x40\x40");
        },
        verify_dotrs_three_expected_error,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingReader.ReadChunked",
        "reader_dotrs_eucjp_0x8f_1byte",
        CompareMode::DotrsOnly,
        "EucJp 0x8F 3バイト補助漢字 1バイト跨ぎデコード",
        |w| {
            w.write_u8(9);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bool(false);
            w.write_bool(true);
            w.write_u8(0);
            w.write_bytes(b"\x8F\xB0\xA1");
        },
        |r| {
            let p = verify_dotrs_three_ok(r)?;
            let mut pr = PayloadReader::new(p);
            let s = pr.read_string()?;
            let eid = pr.read_u8()?;
            pr.ensure_exhausted()?;
            check_eq("enc_id", eid, 9)?;
            if s.chars().count() != 1 || s == "\u{FFFD}" {
                return Err(format!("EUC-JP 0x8F 補助漢字デコード結果不正: {s:?}"));
            }
            Ok(())
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingReader.ReadChunked",
        "reader_dotrs_with_options_keep_bom_and_glyph",
        CompareMode::DotrsOnly,
        "EncodingReader::with_options(strip_bom=false, PreferWindows31J)",
        |w| {
            w.write_u8(9);
            w.write_u8(2);
            w.write_u8(0);
            w.write_bool(false);
            w.write_bool(false);
            w.write_u8(1);
            w.write_bytes(b"\xA1\xC1");
        },
        |r| verify_reader_str(r, "～", 9),
    );
}

fn register_writer_tests(reg: &mut SuiteRegistry) {
    let sample_utf8 = "😀日本語ABC".as_bytes();
    let chunks_1b = split_bytes_chunks(sample_utf8, 1);

    // 1. Exact: 1バイト分割 UTF-8 書込 -> finish()
    for &(case_name, enc_id) in &[
        ("writer_exact_utf8_1byte", 0u8),
        ("writer_exact_utf8bom_1byte", 1u8),
        ("writer_exact_utf16le_1byte", 2u8),
        ("writer_exact_utf16be_1byte", 3u8),
        ("writer_exact_utf32le_1byte", 4u8),
        ("writer_exact_utf32be_1byte", 5u8),
    ] {
        reg.add(
            NS,
            "System.Text.EncodingWriter.WriteChunked",
            case_name,
            CompareMode::Exact,
            format!("enc={enc_id}, 1バイト分割 UTF-8 書込"),
            |w| {
                w.write_u8(enc_id);
                w.write_bool(false);
                w.write_bool(true);
                w.write_bool(false);
                w.write_bool(false);
                w.write_bytes_array(&chunks_1b);
            },
        );
    }

    // 日本語エンコーディング (ShiftJis, EucJp, Iso2022Jp) 1バイト分割 UTF-8 書込
    let jp_chunks = split_bytes_chunks("あいう漢字ABC".as_bytes(), 1);
    for &(case_name, enc_id) in &[
        ("writer_exact_sjis_1byte", 8u8),
        ("writer_exact_eucjp_1byte", 9u8),
        ("writer_exact_iso2022jp_1byte", 10u8),
    ] {
        reg.add(
            NS,
            "System.Text.EncodingWriter.WriteChunked",
            case_name,
            CompareMode::Exact,
            format!("enc={enc_id}, 1バイト分割 UTF-8 書込"),
            |w| {
                w.write_u8(enc_id);
                w.write_bool(false);
                w.write_bool(true);
                w.write_bool(false);
                w.write_bool(false);
                w.write_bytes_array(&jp_chunks);
            },
        );
    }

    // write_str 連続書込 (Iso2022Jp 単一シフト塊)
    reg.add(
        NS,
        "System.Text.EncodingWriter.WriteChunked",
        "writer_exact_iso2022jp_write_str_multi",
        CompareMode::Exact,
        "Iso2022Jp write_str 連続呼び出しで単一シフトシーケンス出力",
        |w| {
            w.write_u8(10);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bool(true);
            w.write_bool(false);
            let arr = alloc::vec![
                "あ".as_bytes().to_vec(),
                "い".as_bytes().to_vec(),
                "う".as_bytes().to_vec(),
            ];
            w.write_bytes_array(&arr);
        },
    );

    // 2. Error: 未完結 UTF-8 端数で finish() エラー & 変換不能文字エラー
    reg.add(
        NS,
        "System.Text.EncodingWriter.WriteChunked",
        "writer_err_incomplete_utf8_on_finish",
        CompareMode::Error,
        "未完結 UTF-8 断片を残したまま finish() でエラー",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bool(false);
            w.write_bool(false);
            let arr = alloc::vec![b"A".to_vec(), b"\xE3\x81".to_vec()];
            w.write_bytes_array(&arr);
        },
    );

    reg.add(
        NS,
        "System.Text.EncodingWriter.WriteChunked",
        "writer_err_unmappable_char_strict",
        CompareMode::Error,
        "厳密モード ShiftJis に 😀 書込でエラー",
        |w| {
            w.write_u8(8);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bool(true);
            w.write_bool(false);
            let arr = alloc::vec!["Hello😀".as_bytes().to_vec()];
            w.write_bytes_array(&arr);
        },
    );

    // 3. DotrsOnly: PartialWrite・flush・flush_shift_state・空 Utf8Bom・new_lossy 端数
    reg.add_with_verifier(
        NS,
        "System.Text.EncodingWriter.PartialAndFlushBehavior",
        "writer_partial_1byte_and_flush_keeps_shift",
        CompareMode::DotrsOnly,
        "OneByteLimitWriter + flush() が Iso2022Jp シフトを閉じないこと",
        |w| w.write_u8(0),
        |r| {
            let p = verify_dotrs_three_ok(r)?;
            let mut pr = PayloadReader::new(p);
            let enc_ok = pr.read_bool()?;
            let out = pr.read_bytes()?.to_vec();
            pr.ensure_exhausted()?;
            check_eq("encoding()", enc_ok, true)?;
            // 単一の ESC $ B ... ESC ( B で 3 文字が出力される
            check_eq(
                "Iso2022Jp out",
                out.as_slice(),
                b"\x1B$B$\"$$$&\x1B(B".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingWriter.PartialAndFlushBehavior",
        "writer_empty_utf8bom_finish_emits_bom",
        CompareMode::DotrsOnly,
        "空のまま Utf8Bom.finish() で EF BB BF 出力",
        |w| w.write_u8(1),
        |r| {
            check_eq(
                "BOM",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\xEF\xBB\xBF".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingWriter.PartialAndFlushBehavior",
        "writer_incomplete_utf8_before_write_str_invalid_utf8",
        CompareMode::DotrsOnly,
        "未完結 UTF-8 後に write_str() で IoErrorKind::InvalidUtf8",
        |w| w.write_u8(2),
        |r| {
            let p = verify_dotrs_three_ok(r)?;
            let mut pr = PayloadReader::new(p);
            let code = pr.read_u8()?;
            pr.ensure_exhausted()?;
            check_eq("InvalidUtf8 code", code, 1)
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingWriter.PartialAndFlushBehavior",
        "writer_lossy_incomplete_utf8_finish_replaces_fffd",
        CompareMode::DotrsOnly,
        "new_lossy で未完結 UTF-8 端数が finish() 時に U+FFFD になる",
        |w| w.write_u8(3),
        |r| {
            check_eq(
                "lossy out",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"A\xEF\xBF\xBD".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.EncodingWriter.PartialAndFlushBehavior",
        "writer_cp930_1byte_split_and_flush_shift_state",
        CompareMode::DotrsOnly,
        "Cp930 1バイト分割 UTF-8 + flush_shift_state() での明示 SI リセット",
        |w| w.write_u8(4),
        |r| {
            let out = read_single_bytes(verify_dotrs_three_ok(r)?)?;
            if !out.starts_with(b"\x0E") || !out.ends_with(b"\x0F\xF1\xF2") {
                return Err(format!(
                    "Cp930 flush_shift_state 出力が不正です: {out:02X?}"
                ));
            }
            Ok(())
        },
    );

    // with_options(accept_compat_variants_on_encode=false) on EncodingWriter
    reg.add_with_verifier(
        NS,
        "System.Text.EncodingWriter.WriteChunked",
        "writer_dotrs_with_options_reject_compat_wave",
        CompareMode::DotrsOnly,
        "EncodingWriter::with_options(accept_compat=false) で U+301C 拒否",
        |w| {
            w.write_u8(8);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(true);
            w.write_bool(false);
            let arr = alloc::vec!["〜".as_bytes().to_vec()];
            w.write_bytes_array(&arr);
        },
        verify_dotrs_three_expected_error,
    );
}
