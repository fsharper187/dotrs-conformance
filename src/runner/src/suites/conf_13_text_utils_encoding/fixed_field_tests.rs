use super::{
    check_eq, read_single_bytes, read_single_u32, verify_dotrs_three_expected_error,
    verify_dotrs_three_ok,
};
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.Text";

pub(crate) fn register(reg: &mut SuiteRegistry) {
    // op: 0=valid_truncate_len, 1=truncate_encoded_bytes, 2=encode_fixed_field, 3=encode_fixed_field_lossy
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_valid_truncate_utf8bom_lt3",
        CompareMode::DotrsOnly,
        "Utf8Bom max_bytes=2 で BOM 分断防止のため 0 返却",
        |w| {
            w.write_u8(0);
            w.write_u8(1);
            w.write_u32(2);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes(b"\xEF\xBB\xBFABC");
        },
        |r| {
            check_eq(
                "valid_truncate_len",
                read_single_u32(verify_dotrs_three_ok(r)?)?,
                0,
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_valid_truncate_utf16le_surrogate",
        CompareMode::DotrsOnly,
        "Utf16Le サロゲートペア境界で max_bytes=4 -> 2",
        |w| {
            w.write_u8(0);
            w.write_u8(2);
            w.write_u32(4);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes(b"A\x00\x3D\xD8\x00\xDE");
        },
        |r| {
            check_eq(
                "valid_truncate_len",
                read_single_u32(verify_dotrs_three_ok(r)?)?,
                2,
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_truncate_cp939_dbcs_adds_si",
        CompareMode::DotrsOnly,
        "Cp939 DBCS 途中切り詰め時に SI (0x0F) 自動付与",
        |w| {
            w.write_u8(1);
            w.write_u8(12);
            w.write_u32(5);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes(b"\x0E\x40\x40\x40\x40\x0F");
        },
        |r| {
            check_eq(
                "truncated Cp939",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\x0E\x40\x40\x0F".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_truncate_cp939_no_empty_so_si",
        CompareMode::DotrsOnly,
        "Cp939 1文字も入らない場合は空 SO+SI を出力しない",
        |w| {
            w.write_u8(1);
            w.write_u8(12);
            w.write_u32(3);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes(b"\x0E\x40\x40\x0F");
        },
        |r| {
            check_eq(
                "truncated empty",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_truncate_iso2022jp_adds_esc_b",
        CompareMode::DotrsOnly,
        "Iso2022Jp 途中切り詰め時に ESC ( B 自動付与",
        |w| {
            w.write_u8(1);
            w.write_u8(10);
            w.write_u32(9);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes(b"\x1B$B$\"$$\x1B(B");
        },
        |r| {
            check_eq(
                "truncated Iso2022Jp",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\x1B$B$\"\x1B(B".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_encode_cp939_right_zero",
        CompareMode::DotrsOnly,
        "Cp939 Right + FieldPad::Zero -> EBCDIC 0xF0 埋め",
        |w| {
            w.write_u8(2);
            w.write_u8(12);
            w.write_u32(6);
            w.write_u8(0);
            w.write_u8(2);
            w.write_u8(0);
            w.write_bytes("AB".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\xC1\xC2\xF0\xF0\xF0\xF0".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_encode_cp939_left_space",
        CompareMode::DotrsOnly,
        "Cp939 Left + FieldPad::Space -> 先頭 0x40 埋め",
        |w| {
            w.write_u8(2);
            w.write_u8(12);
            w.write_u32(6);
            w.write_u8(1);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes("AB".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\x40\x40\x40\x40\xC1\xC2".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_encode_utf8bom_left_keeps_bom_first",
        CompareMode::DotrsOnly,
        "Utf8Bom Left パディングで BOM (EF BB BF) 先頭維持",
        |w| {
            w.write_u8(2);
            w.write_u8(1);
            w.write_u32(6);
            w.write_u8(1);
            w.write_u8(2);
            w.write_u8(0);
            w.write_bytes("A".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\xEF\xBB\xBF00A".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_encode_cp939_fullwidth_space_with_remainder",
        CompareMode::DotrsOnly,
        "Cp939 FullwidthSpace (SO 40 40 .. SI) + 端数 0x40 補完",
        |w| {
            w.write_u8(2);
            w.write_u8(12);
            w.write_u32(8);
            w.write_u8(0);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes("A".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"\xC1\x0E\x40\x40\x40\x40\x0F\x40".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_encode_iso2022jp_fullwidth_space_with_remainder",
        CompareMode::DotrsOnly,
        "Iso2022Jp FullwidthSpace (ESC$B 2121*2 ESC(B) + 端数 0x20 補完",
        |w| {
            w.write_u8(2);
            w.write_u8(10);
            w.write_u32(12);
            w.write_u8(0);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes("A".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"A\x1B$B!!!!\x1B(B ".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_encode_ascii_custom_sbcs",
        CompareMode::DotrsOnly,
        "Ascii CustomSbcs(b'_') パディング",
        |w| {
            w.write_u8(2);
            w.write_u8(6);
            w.write_u32(5);
            w.write_u8(1);
            w.write_u8(3);
            w.write_u8(b'_');
            w.write_bytes("Hi".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"___Hi".as_slice(),
            )
        },
    );

    // 厳密モード設定エラー群
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_err_utf16le_odd_len",
        CompareMode::DotrsOnly,
        "Utf16Le 奇数バイト長で InvalidConfiguration",
        |w| {
            w.write_u8(2);
            w.write_u8(2);
            w.write_u32(5);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes("A".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_err_ascii_fullwidth_space",
        CompareMode::DotrsOnly,
        "Ascii + FullwidthSpace で UnmappableChar",
        |w| {
            w.write_u8(2);
            w.write_u8(6);
            w.write_u32(5);
            w.write_u8(0);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes("A".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_err_cp939_invalid_custom_sbcs_so",
        CompareMode::DotrsOnly,
        "Cp939 + CustomSbcs(0x0E) で InvalidConfiguration",
        |w| {
            w.write_u8(2);
            w.write_u8(12);
            w.write_u32(4);
            w.write_u8(0);
            w.write_u8(3);
            w.write_u8(0x0E);
            w.write_bytes("A".as_bytes());
        },
        verify_dotrs_three_expected_error,
    );

    // encode_fixed_field_lossy 境界回復
    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_lossy_utf16le_odd_len_pad_zero",
        CompareMode::DotrsOnly,
        "encode_fixed_field_lossy Utf16Le 奇数長で末尾 0x00 補完",
        |w| {
            w.write_u8(3);
            w.write_u8(2);
            w.write_u32(5);
            w.write_u8(0);
            w.write_u8(0);
            w.write_u8(0);
            w.write_bytes("A".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"A\x00 \x00\x00".as_slice(),
            )
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Text.Encoding.FixedField",
        "ff_lossy_ascii_fullwidth_fallback_space",
        CompareMode::DotrsOnly,
        "encode_fixed_field_lossy Ascii + FullwidthSpace + 変換不能文字の安全フォールバック",
        |w| {
            w.write_u8(3);
            w.write_u8(6);
            w.write_u32(5);
            w.write_u8(0);
            w.write_u8(1);
            w.write_u8(0);
            w.write_bytes("Aあ".as_bytes());
        },
        |r| {
            check_eq(
                "bytes",
                read_single_bytes(verify_dotrs_three_ok(r)?)?,
                b"A?   ".as_slice(),
            )
        },
    );
}
