use alloc::vec::Vec;

use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers;

/// `System.IO` ストリーム系適合テストスイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // =========================================================================
    // Cursor<T>
    // =========================================================================
    reg.add(
        "System.IO",
        "System.IO.Cursor.WriteSeekOverwriteRead",
        "write_seek_start_end_current_overwrite",
        CompareMode::Exact,
        "書き込み・SeekFrom::{Start,End,Current}・上書き・rewind・全読み",
        |w| {
            w.write_bytes(b"HELLO____WORLD");
            w.write_u64(5);
            w.write_bytes(b"_RS_");
            w.write_i64(-5);
            w.write_bytes(b"earth");
            w.write_i64(-9);
            w.write_bytes(b"DOT");
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.WritePastEndZeroFill",
        "set_position_past_end_zero_fill_and_eof_read",
        CompareMode::Exact,
        "終端超え位置への書き込み時の 0u8 自動埋めと終端以降 read=0",
        |w| {
            w.write_bytes(&[1, 2, 3]);
            w.write_u64(7);
            w.write_bytes(&[9, 8]);
            w.write_u64(20);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.SeekNegativeError",
        "seek_negative_from_current_error",
        CompareMode::Error,
        "SeekFrom::Current(-100) による負位置シーク拒否",
        |w| {
            w.write_bytes(b"abc");
            w.write_u8(1);
            w.write_i64(-100);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.SeekNegativeError",
        "seek_negative_from_end_error",
        CompareMode::Error,
        "SeekFrom::End(-10) による負位置シーク拒否",
        |w| {
            w.write_bytes(b"abc");
            w.write_u8(2);
            w.write_i64(-10);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.SeekNegativeError",
        "seek_negative_from_start_error",
        CompareMode::Error,
        "SeekFrom::Start 負値拒否",
        |w| {
            w.write_bytes(b"abc");
            w.write_u8(0);
            w.write_i64(-1);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.ReadExactAndUtf8",
        "read_exact_and_utf8_multibyte",
        CompareMode::Exact,
        "read_exact(4) + read_to_string 日本語絵文字UTF-8",
        |w| {
            w.write_bytes("HDR:日本語テスト🚀".as_bytes());
            w.write_u32(4);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.ReadExactAndUtf8",
        "read_exact_short_eof_error",
        CompareMode::Error,
        "read_exact 要求長超過による UnexpectedEof エラー",
        |w| {
            w.write_bytes(b"SHORT");
            w.write_u32(16);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.ReadExactAndUtf8",
        "read_to_string_invalid_utf8_error",
        CompareMode::Error,
        "不正 UTF-8 バイト列による InvalidUtf8 エラー",
        |w| {
            w.write_bytes(b"OK\xff\xfe\x80");
            w.write_u32(2);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.BufReadLines",
        "lines_crlf_lf_empty_and_no_trailing_newline",
        CompareMode::Exact,
        "CRLF/LF/空行/終端改行なし/日本語混在の lines()",
        |w| {
            w.write_bytes("1行目\r\n\r\n2行目\n最終行".as_bytes());
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.BufReadLines",
        "lines_empty_input",
        CompareMode::Exact,
        "空入力の lines()",
        |w| {
            w.write_bytes(&[]);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.Cursor.AsyncReadWrite",
        "async_write_seek_read_roundtrip",
        CompareMode::Exact,
        "block_on 経由の AsyncWrite / AsyncRead 往復",
        |w| {
            w.write_bytes(b"ASYNC_");
            w.write_bytes("????_日本語OK".as_bytes());
            w.write_u64(6);
            w.write_bytes(b"TEST");
            w.write_u32(11);
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.Cursor.DotrsTraitsAndTake",
        "cursor_default_bufread_and_take_adapter",
        CompareMode::DotrsOnly,
        "Cursor::default/get_ref/get_mut/fill_buf/consume/read_line/Take アダプタ",
        |w| {
            w.write_bytes(b"line1\r\nkey:SKIP_PAYLOAD_REST");
            w.write_u64(7);
            w.write_u64(5);
            w.write_u32(5);
            w.write_u8(b':');
        },
        verifiers::verify_cursor_dotrs_traits_and_take,
    );

    // =========================================================================
    // SliceCursor<'a>
    // =========================================================================
    reg.add(
        "System.IO",
        "System.IO.SliceCursor.ReadPrimitivesLe",
        "all_le_numeric_types_normal",
        CompareMode::Exact,
        "u8/i8/u16..u128/i16..i128/f32/f64 LE 全型通常値",
        |w| {
            let mut buf = Vec::with_capacity(74);
            buf.push(0xAB);
            buf.push((-42i8) as u8);
            buf.extend_from_slice(&0x1234u16.to_le_bytes());
            buf.extend_from_slice(&(-12345i16).to_le_bytes());
            buf.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            buf.extend_from_slice(&(-987_654_321i32).to_le_bytes());
            buf.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
            buf.extend_from_slice(&(-9_876_543_210_123i64).to_le_bytes());
            buf.extend_from_slice(&0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210u128.to_le_bytes());
            buf.extend_from_slice(&(-123_456_789_012_345_678_901i128).to_le_bytes());
            buf.extend_from_slice(&(-12.375f32).to_le_bytes());
            buf.extend_from_slice(&987_654.125f64.to_le_bytes());
            w.write_bytes(&buf);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.SliceCursor.ReadPrimitivesLe",
        "all_le_numeric_types_boundaries",
        CompareMode::Exact,
        "u8/i8/u16..u128/i16..i128/f32/f64 LE 最大最小・-0.0・Inf境界",
        |w| {
            let mut buf = Vec::with_capacity(74);
            buf.push(u8::MAX);
            buf.push(i8::MIN as u8);
            buf.extend_from_slice(&u16::MAX.to_le_bytes());
            buf.extend_from_slice(&i16::MIN.to_le_bytes());
            buf.extend_from_slice(&u32::MAX.to_le_bytes());
            buf.extend_from_slice(&i32::MIN.to_le_bytes());
            buf.extend_from_slice(&u64::MAX.to_le_bytes());
            buf.extend_from_slice(&i64::MIN.to_le_bytes());
            buf.extend_from_slice(&u128::MAX.to_le_bytes());
            buf.extend_from_slice(&i128::MIN.to_le_bytes());
            buf.extend_from_slice(&(-0.0f32).to_le_bytes());
            buf.extend_from_slice(&f64::INFINITY.to_le_bytes());
            w.write_bytes(&buf);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.SliceCursor.ReadPrimitivesBe",
        "all_be_numeric_types_normal",
        CompareMode::Exact,
        "u16..u128/i16..i128/f32/f64 BE 全型通常値",
        |w| {
            let mut buf = Vec::with_capacity(72);
            buf.extend_from_slice(&0x5678u16.to_be_bytes());
            buf.extend_from_slice(&(-23456i16).to_be_bytes());
            buf.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
            buf.extend_from_slice(&(-654_321_987i32).to_be_bytes());
            buf.extend_from_slice(&0x1112_1314_1516_1718u64.to_be_bytes());
            buf.extend_from_slice(&(-1_234_567_890_987i64).to_be_bytes());
            buf.extend_from_slice(&0xFEDC_BA98_7654_3210_0123_4567_89AB_CDEFu128.to_be_bytes());
            buf.extend_from_slice(&(-987_654_321_012_345_678_901i128).to_be_bytes());
            buf.extend_from_slice(&3.625f32.to_be_bytes());
            buf.extend_from_slice(&(-4.75f64).to_be_bytes());
            w.write_bytes(&buf);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.SliceCursor.ReadPrimitivesLe",
        "le_short_buffer_eof_error",
        CompareMode::Error,
        "LE 数値群読取時の終端不足エラー",
        |w| {
            w.write_bytes(&[1, 2, 3, 4, 5]);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.SliceCursor.ShortReadError",
        "read_exact_slice_short_error",
        CompareMode::Error,
        "read_exact_slice 終端不足による UnexpectedEof",
        |w| {
            w.write_bytes(b"ABC");
            w.write_u32(10);
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.SliceCursor.DotrsZeroCopyAndRollback",
        "zero_copy_methods_and_atomic_rollback",
        CompareMode::DotrsOnly,
        "peek/skip/read_exact_slice/read_until/失敗時 position 不変/BufRead/AsyncRead",
        |w| {
            w.write_bytes(b"MAGIC____KEY:VALUE");
            w.write_u32(5);
            w.write_u32(4);
            w.write_u8(b':');
            w.write_u32(999);
        },
        verifiers::verify_slice_cursor_dotrs_rollback,
    );

    // =========================================================================
    // BufReader<R>
    // =========================================================================
    reg.add(
        "System.IO",
        "System.IO.BufReader.ChunkedReadAndSeek",
        "small_cap_7_boundary_cross_and_seek",
        CompareMode::Exact,
        "容量 7 での境界跨ぎ読取と SeekFrom::{Current, End}",
        |w| {
            w.write_bytes(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
            w.write_u32(7);
            w.write_u32(10);
            w.write_i64(-4);
            w.write_u32(5);
            w.write_i64(-6);
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.BufReader.ZeroCapacityClamp",
        "capacity_zero_clamped_to_one",
        CompareMode::Changed,
        "with_capacity(0) の 1 クランプ vs .NET ArgumentOutOfRangeException",
        |w| {
            w.write_bytes(b"clamp_test_data");
        },
        verifiers::verify_buf_reader_zero_capacity,
    );

    reg.add(
        "System.IO",
        "System.IO.BufReader.SeekNegativeError",
        "seek_negative_beyond_start_error",
        CompareMode::Error,
        "BufReader 先頭前への負シークエラー",
        |w| {
            w.write_bytes(b"0123456789");
            w.write_u32(7);
            w.write_i64(-10);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.BufReader.ReadLinesAndInvalidUtf8",
        "lines_multibyte_across_7byte_buffer",
        CompareMode::Exact,
        "容量 7 バッファ境界跨ぎのマルチバイト UTF-8 + CRLF/LF 行読取",
        |w| {
            w.write_bytes("あいうえお\r\nかきくけこ🚀\n終端無し行".as_bytes());
            w.write_u32(7);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.BufReader.ReadLinesAndInvalidUtf8",
        "lines_invalid_utf8_error",
        CompareMode::Error,
        "不正 UTF-8 を含む行読取エラー",
        |w| {
            w.write_bytes(b"valid\n\xff\xfe\n");
            w.write_u32(7);
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.BufReader.DotrsInternalsAndAsync",
        "buffer_seek_opt_lines_and_async_bypass",
        CompareMode::DotrsOnly,
        "buffer()/SeekFrom::Current 内蔵カーソル不変/read_line/Lines/AsyncRead バイパス",
        |w| {
            w.write_bytes(b"0123456\r\n89ABCDEF_END");
            w.write_u32(7);
        },
        verifiers::verify_buf_reader_dotrs_internals,
    );

    // =========================================================================
    // BufWriter<W>
    // =========================================================================
    reg.add(
        "System.IO",
        "System.IO.BufWriter.BufferedWriteAndBypass",
        "small_cap_7_overflow_bypass_seek_flush",
        CompareMode::Exact,
        "容量 7 でのバッファ滞留・超過フラッシュ・直接書込・seek・flush",
        |w| {
            w.write_u32(7);
            let chunks: [&[u8]; 5] = [
                b"AB",
                b"CDE",
                b"FGHI",
                b"0123456789",
                b"tail",
            ];
            w.write_array(&chunks, |pw, c| pw.write_bytes(c));
            w.write_u64(5);
            w.write_bytes(b"PATCH");
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.BufWriter.ZeroCapacityClamp",
        "capacity_zero_clamped_to_one",
        CompareMode::Changed,
        "with_capacity(0) の 1 クランプ vs .NET ArgumentOutOfRangeException",
        |w| {
            w.write_bytes(b"write_clamp_payload");
        },
        verifiers::verify_buf_writer_zero_capacity,
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.BufWriter.DotrsInternalsAndAsync",
        "buffer_flush_buf_into_inner_async_and_drop",
        CompareMode::DotrsOnly,
        "buffer()/flush_buf()/into_inner()/AsyncWrite/Drop 自動フラッシュ",
        |_| {},
        verifiers::verify_buf_writer_dotrs_internals,
    );

    // =========================================================================
    // StreamCopy
    // =========================================================================
    reg.add(
        "System.IO",
        "System.IO.StreamCopy.CopySync",
        "copy_empty",
        CompareMode::Exact,
        "空ストリーム (0 bytes) 同期コピー",
        |w| w.write_bytes(&[]),
    );

    reg.add(
        "System.IO",
        "System.IO.StreamCopy.CopySync",
        "copy_exact_8192_boundary",
        CompareMode::Exact,
        "8192 bytes (COPY_BUF_SIZE 境界) 同期コピー",
        |w| {
            let payload = make_pattern_bytes(8192);
            w.write_bytes(&payload);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.StreamCopy.CopySync",
        "copy_70000_bytes_over_64kib",
        CompareMode::Exact,
        "70000 bytes (64 KiB 超) 同期コピー",
        |w| {
            let payload = make_pattern_bytes(70_000);
            w.write_bytes(&payload);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.StreamCopy.CopyAsync",
        "copy_async_empty",
        CompareMode::Exact,
        "空ストリーム (0 bytes) 非同期コピー",
        |w| w.write_bytes(&[]),
    );

    reg.add(
        "System.IO",
        "System.IO.StreamCopy.CopyAsync",
        "copy_async_8193_boundary",
        CompareMode::Exact,
        "8193 bytes (8 KiB+1) 非同期コピー",
        |w| {
            let payload = make_pattern_bytes(8193);
            w.write_bytes(&payload);
        },
    );

    reg.add(
        "System.IO",
        "System.IO.StreamCopy.CopyAsync",
        "copy_async_70000_bytes_over_64kib",
        CompareMode::Exact,
        "70000 bytes (64 KiB 超) 非同期コピー",
        |w| {
            let payload = make_pattern_bytes(70_000);
            w.write_bytes(&payload);
        },
    );

    reg.add_with_verifier(
        "System.IO",
        "System.IO.StreamCopy.DotrsTakeAndBufWriter",
        "copy_limited_by_take_into_buf_writer",
        CompareMode::DotrsOnly,
        "Take(11) 制限コピーと BufWriter 出力確定",
        |w| {
            w.write_bytes(b"HEADER_BODY_IGNORED_TAIL");
            w.write_u64(11);
        },
        verifiers::verify_stream_copy_dotrs_take_bufwriter,
    );
}

fn make_pattern_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let b = ((i.wrapping_mul(131)).wrapping_add(i >> 8) & 0xFF) as u8;
        out.push(b);
    }
    out
}
