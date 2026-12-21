use alloc::vec::Vec;

use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers;

/// `System.Guid`、`System.Random`、`System.Convert` の適合テストケースを登録します。
pub(super) fn register(reg: &mut SuiteRegistry) {
    // --- System.Guid ---
    reg.add(
        "System",
        "System.Guid.Empty",
        "guid_empty_constants_and_formats",
        CompareMode::Exact,
        "引数なし（Guid::EMPTY の D/N/B/is_empty/version/BE bytes 一致）",
        |_| {},
    );

    reg.add(
        "System",
        "System.Guid.ParseAndFormat",
        "parse_format_d_lowercase",
        CompareMode::Exact,
        "D形式: 00112233-4455-6677-8899-aabbccddeeff",
        |w| w.write_str("00112233-4455-6677-8899-aabbccddeeff"),
    );

    reg.add(
        "System",
        "System.Guid.ParseAndFormat",
        "parse_format_n_uppercase",
        CompareMode::Exact,
        "N形式(大文字): 00112233445566778899AABBCCDDEEFF",
        |w| w.write_str("00112233445566778899AABBCCDDEEFF"),
    );

    reg.add(
        "System",
        "System.Guid.ParseAndFormat",
        "parse_format_b_with_whitespace",
        CompareMode::Exact,
        "B形式(前後空白): ' {00112233-4455-6677-8899-aabbccddeeff} '",
        |w| w.write_str(" {00112233-4455-6677-8899-aabbccddeeff} "),
    );

    reg.add(
        "System",
        "System.Guid.ParseAndFormat",
        "parse_format_p_parentheses",
        CompareMode::Exact,
        "P形式: (00112233-4455-6677-8899-aabbccddeeff)",
        |w| w.write_str("(00112233-4455-6677-8899-aabbccddeeff)"),
    );

    reg.add(
        "System",
        "System.Guid.ParseAndFormat",
        "parse_format_all_f_max",
        CompareMode::Exact,
        "全F境界: FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
        |w| w.write_str("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"),
    );

    for (case_name, bad) in [
        ("parse_error_empty", ""),
        ("parse_error_non_guid", "not-a-guid"),
        (
            "parse_error_too_short_35",
            "00112233-4455-6677-8899-aabbccddeef",
        ),
        (
            "parse_error_too_long_37",
            "00112233-4455-6677-8899-aabbccddeeff0",
        ),
        (
            "parse_error_hyphen_misaligned",
            "001122334455-6677-8899-aabbccddeeff",
        ),
        (
            "parse_error_mismatched_braces",
            "{00112233-4455-6677-8899-aabbccddeeff)",
        ),
        (
            "parse_error_non_hex_char",
            "00112233-4455-6677-8899-aabbccddeezz",
        ),
    ] {
        reg.add(
            "System",
            "System.Guid.ParseAndFormat",
            case_name,
            CompareMode::Error,
            bad,
            |w| w.write_str(bad),
        );
    }

    reg.add_with_verifier(
        "System",
        "System.Guid.FromStrAndOrder",
        "guid_from_str_default_ord_and_non_v7_ts",
        CompareMode::DotrsOnly,
        "引数なし（FromStr/Default/Ord辞書順/非v7 timestamp_millis_v7=None）",
        |_| {},
        verifiers::verify_guid_from_str_order,
    );

    reg.add(
        "System",
        "System.Guid.BytesEndianness",
        "bytes_rfc9562_big_endian_roundtrip_exact",
        CompareMode::Exact,
        "big_endian_mode=true（RFC 9562 ビッグエンディアン配列往復）",
        |w| {
            w.write_str("00112233-4455-6677-8899-aabbccddeeff");
            w.write_bool(true);
        },
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.BytesEndianness",
        "bytes_mixed_le_vs_rfc9562_be_changed",
        CompareMode::Changed,
        "big_endian_mode=false（.NET 混合エンディアン vs dotrs RFC 9562 ビッグエンディアン）",
        |w| {
            w.write_str("00112233-4455-6677-8899-aabbccddeeff");
            w.write_bool(false);
        },
        verifiers::verify_guid_bytes_mixed_vs_rfc9562,
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.CreateV4",
        "create_v4_version_variant_uniqueness",
        CompareMode::OsSpecific,
        "引数なし（UUID v4 バージョン4・RFCバリアント・非同一性検証）",
        |_| {},
        verifiers::verify_guid_create_v4,
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.CreateV7",
        "create_v7_monotonic_ordering_8_samples",
        CompareMode::DotrsOnly,
        "引数なし（UUID v7 連続8回生成の厳密単調増加・辞書順・タイムスタンプ検証）",
        |_| {},
        verifiers::verify_guid_create_v7,
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.CreateV7WithTimestamp",
        "create_v7_with_timestamp_epoch_0",
        CompareMode::OsSpecific,
        "unix_millis=0（エポック時刻の UUID v7 時刻埋め込み検証）",
        |w| w.write_i64(0),
        verifiers::verify_guid_v7_ts_epoch,
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.CreateV7WithTimestamp",
        "create_v7_with_timestamp_2024_12_11",
        CompareMode::OsSpecific,
        "unix_millis=1733900000123（2024年ミリ秒時刻埋め込み検証）",
        |w| w.write_i64(1_733_900_000_123),
        verifiers::verify_guid_v7_ts_2024,
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.CreateV7WithTimestamp",
        "create_v7_with_timestamp_negative_clamped_changed",
        CompareMode::Changed,
        "unix_millis=-1000（.NET 例外 vs dotrs 0 クランプ）",
        |w| w.write_i64(-1000),
        verifiers::verify_guid_v7_ts_neg_clamp,
    );

    reg.add_with_verifier(
        "System",
        "System.Guid.CreateV7WithTimestamp",
        "create_v7_with_timestamp_48bit_max_clamped_changed",
        CompareMode::Changed,
        "unix_millis=0x0001_0000_0000_0000（.NET 範囲外例外 vs dotrs 48bit上限クランプ）",
        |w| w.write_i64(0x0001_0000_0000_0000),
        verifiers::verify_guid_v7_ts_max_clamp,
    );

    // --- System.Random ---
    for (case_name, seed) in [
        ("from_seed_42_deterministic_3env", 42u64),
        ("from_seed_0_zero_state_guard", 0u64),
        ("from_seed_u64_max_boundary", u64::MAX),
    ] {
        reg.add_with_verifier(
            "System",
            "System.Random.FromSeedSuite",
            case_name,
            CompareMode::DotrsOnly,
            case_name,
            |w| w.write_u64(seed),
            verifiers::verify_random_from_seed_suite,
        );
    }

    reg.add_with_verifier(
        "System",
        "System.Random.DefaultAndNew",
        "random_new_and_default_range_check",
        CompareMode::DotrsOnly,
        "引数なし（Random::new / Default::default 範囲確認）",
        |_| {},
        verifiers::verify_random_default_and_new,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.NextI32Range",
        "next_i32_negative_range",
        CompareMode::OsSpecific,
        "min=-50, max=-10",
        |w| {
            w.write_i32(-50);
            w.write_i32(-10);
        },
        verifiers::verify_random_i32_range_neg50_neg10,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.NextI32Range",
        "next_i32_single_element_range",
        CompareMode::OsSpecific,
        "min=5, max=6",
        |w| {
            w.write_i32(5);
            w.write_i32(6);
        },
        verifiers::verify_random_i32_range_single_5,
    );

    reg.add(
        "System",
        "System.Random.NextI32Range",
        "next_i32_min_eq_max_returns_min_exact",
        CompareMode::Exact,
        "min=10, max=10（境界一致時は両方 10 を返却）",
        |w| {
            w.write_i32(10);
            w.write_i32(10);
        },
    );

    reg.add_with_verifier(
        "System",
        "System.Random.NextI32Range",
        "next_i32_min_gt_max_fallback_changed",
        CompareMode::Changed,
        "min=10, max=5（.NET ArgumentOutOfRangeException vs dotrs min=10 非パニック）",
        |w| {
            w.write_i32(10);
            w.write_i32(5);
        },
        verifiers::verify_random_i32_min_gt_max_10,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.NextI32Range",
        "next_i32_max_gt_min_extreme_changed",
        CompareMode::Changed,
        "min=i32::MAX, max=i32::MIN（極端逆転範囲の非パニック確認）",
        |w| {
            w.write_i32(i32::MAX);
            w.write_i32(i32::MIN);
        },
        verifiers::verify_random_i32_min_gt_max_max,
    );

    reg.add(
        "System",
        "System.Random.NextI64Range",
        "next_i64_min_eq_max_returns_min_exact",
        CompareMode::Exact,
        "min=10, max=10",
        |w| {
            w.write_i64(10);
            w.write_i64(10);
        },
    );

    reg.add_with_verifier(
        "System",
        "System.Random.NextI64Range",
        "next_i64_min_gt_max_fallback_changed",
        CompareMode::Changed,
        "min=10, max=5（.NET 例外 vs dotrs min=10 非パニック）",
        |w| {
            w.write_i64(10);
            w.write_i64(5);
        },
        verifiers::verify_random_i64_min_gt_max_10,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.NextI64Range",
        "next_i64_max_gt_min_extreme_changed",
        CompareMode::Changed,
        "min=i64::MAX, max=i64::MIN",
        |w| {
            w.write_i64(i64::MAX);
            w.write_i64(i64::MIN);
        },
        verifiers::verify_random_i64_min_gt_max_max,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.TryNext",
        "try_next_valid_ranges_including_i64_full",
        CompareMode::DotrsOnly,
        "i32=[0,100), i64=[i64::MIN, i64::MAX)",
        |w| {
            w.write_i32(0);
            w.write_i32(100);
            w.write_i64(i64::MIN);
            w.write_i64(i64::MAX);
        },
        verifiers::verify_random_try_next_valid,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.TryNext",
        "try_next_equal_and_inverted_returns_none",
        CompareMode::DotrsOnly,
        "i32=(10,10), i64=(i64::MAX, i64::MIN)",
        |w| {
            w.write_i32(10);
            w.write_i32(10);
            w.write_i64(i64::MAX);
            w.write_i64(i64::MIN);
        },
        verifiers::verify_random_try_next_invalid,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.GetString",
        "get_string_empty_choices_nonzero_len_changed",
        CompareMode::Changed,
        "choices=\"\", length=4（.NET 例外 vs dotrs None）",
        |w| {
            w.write_str("");
            w.write_i32(4);
        },
        verifiers::verify_random_get_string_empty_nonzero,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.GetString",
        "get_string_empty_choices_zero_len_changed",
        CompareMode::Changed,
        "choices=\"\", length=0（dotrs は Some(\"\") を返却）",
        |w| {
            w.write_str("");
            w.write_i32(0);
        },
        verifiers::verify_random_get_string_empty_zero,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.GetString",
        "get_string_multibyte_utf8_12chars",
        CompareMode::OsSpecific,
        "choices=\"あいう🚀\", length=12",
        |w| {
            w.write_str("あいう🚀");
            w.write_i32(12);
        },
        verifiers::verify_random_get_string_utf8,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.FillSecure",
        "fill_secure_empty_0_bytes",
        CompareMode::OsSpecific,
        "byte_len=0, hex_len=0, lowercase=true",
        |w| {
            w.write_u32(0);
            w.write_u32(0);
            w.write_bool(true);
        },
        verifiers::verify_random_fill_secure_0,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.FillSecure",
        "fill_secure_32bytes_hex_31_upper",
        CompareMode::OsSpecific,
        "byte_len=32, hex_len=31, lowercase=false",
        |w| {
            w.write_u32(32);
            w.write_u32(31);
            w.write_bool(false);
        },
        verifiers::verify_random_fill_secure_32_31_upper,
    );

    reg.add_with_verifier(
        "System",
        "System.Random.FillSecure",
        "fill_secure_64bytes_hex_32_lower",
        CompareMode::OsSpecific,
        "byte_len=64, hex_len=32, lowercase=true",
        |w| {
            w.write_u32(64);
            w.write_u32(32);
            w.write_bool(true);
        },
        verifiers::verify_random_fill_secure_64_32_lower,
    );

    // --- System.Convert ---
    let mut all_256 = Vec::with_capacity(256);
    for b in 0u16..=255u16 {
        all_256.push(b as u8);
    }

    for (case_name, data) in [
        ("to_base64_empty", [].as_slice()),
        ("to_base64_1byte_pad2", &[0x61u8]),
        ("to_base64_2bytes_pad1", &[0x61u8, 0x62]),
        ("to_base64_3bytes_nopad", &[0x61u8, 0x62, 0x63]),
        ("to_base64_4bytes_pad2", &[0x61u8, 0x62, 0x63, 0x64]),
        ("to_base64_plus_slash_symbols", &[0xFBu8, 0xFF, 0xBF]),
        (
            "to_base64_utf8_multibyte",
            "こんにちは🚀Base64テスト".as_bytes(),
        ),
        ("to_base64_all_256_bytes", all_256.as_slice()),
    ] {
        reg.add(
            "System",
            "System.Convert.ToBase64",
            case_name,
            CompareMode::Exact,
            case_name,
            |w| w.write_bytes(data),
        );
    }

    for (case_name, text) in [
        ("from_base64_empty", ""),
        ("from_base64_whitespace_only", "  \r\n\t "),
        ("from_base64_1byte", "YQ=="),
        ("from_base64_2bytes", "YWI="),
        ("from_base64_3bytes", "YWJj"),
        ("from_base64_4bytes", "YWJjZA=="),
        ("from_base64_with_ascii_whitespace", "SGVs\r\n bG8=\t "),
        (
            "from_base64_utf8_multibyte",
            "44GT44KT44Gr44Gh44Gv8J+agEJhc2U2NOODhuOCueODiA==",
        ),
    ] {
        reg.add(
            "System",
            "System.Convert.FromBase64",
            case_name,
            CompareMode::Exact,
            text,
            |w| w.write_str(text),
        );
    }

    for (case_name, bad) in [
        ("from_base64_err_len_1", "A"),
        ("from_base64_err_len_7", "Zm9vCg="),
        ("from_base64_err_invalid_char", "SGVs!G8="),
        ("from_base64_err_url_chars", "-_8="),
        ("from_base64_err_pad_middle", "AA=A"),
        ("from_base64_err_pad_three", "A==="),
        ("from_base64_err_pad_four", "===="),
        ("from_base64_err_pad_mid_block", "YWI=YQ=="),
    ] {
        reg.add(
            "System",
            "System.Convert.FromBase64",
            case_name,
            CompareMode::Error,
            bad,
            |w| w.write_str(bad),
        );
    }

    for (case_name, non_canon) in [
        ("from_base64_err_non_canonical_2pad_changed", "AB=="),
        ("from_base64_err_non_canonical_1pad_changed", "AAB="),
    ] {
        reg.add_with_verifier(
            "System",
            "System.Convert.FromBase64",
            case_name,
            CompareMode::Changed,
            non_canon,
            |w| w.write_str(non_canon),
            verifiers::verify_convert_base64_non_canonical,
        );
    }

    for (case_name, data) in [
        ("to_base64url_empty", [].as_slice()),
        ("to_base64url_1byte", &[0x61u8]),
        ("to_base64url_2bytes", &[0xFBu8, 0xFF]),
        ("to_base64url_3bytes", &[0x61u8, 0x62, 0x63]),
        ("to_base64url_4bytes", &[0x61u8, 0x62, 0x63, 0x64]),
        (
            "to_base64url_utf8_multibyte",
            "こんにちは🚀Base64Url".as_bytes(),
        ),
        ("to_base64url_all_256_bytes", all_256.as_slice()),
    ] {
        reg.add(
            "System",
            "System.Convert.ToBase64Url",
            case_name,
            CompareMode::Exact,
            case_name,
            |w| w.write_bytes(data),
        );
    }

    for (case_name, text) in [
        ("from_base64url_empty", ""),
        ("from_base64url_1byte_nopad", "YQ"),
        ("from_base64url_2bytes_nopad", "YWI"),
        ("from_base64url_3bytes_nopad", "YWJj"),
        ("from_base64url_dash_underscore", "-_8"),
    ] {
        reg.add(
            "System",
            "System.Convert.FromBase64Url",
            case_name,
            CompareMode::Exact,
            text,
            |w| w.write_str(text),
        );
    }

    reg.add_with_verifier(
        "System",
        "System.Convert.FromBase64Url",
        "from_base64url_with_pad_fbff_changed",
        CompareMode::Changed,
        "-_8=",
        |w| w.write_str("-_8="),
        verifiers::verify_convert_base64url_pad_fbff,
    );

    reg.add_with_verifier(
        "System",
        "System.Convert.FromBase64Url",
        "from_base64url_with_pad_61_changed",
        CompareMode::Changed,
        "YQ==",
        |w| w.write_str("YQ=="),
        verifiers::verify_convert_base64url_pad_61,
    );

    reg.add_with_verifier(
        "System",
        "System.Convert.FromBase64Url",
        "from_base64url_with_pad_6162_changed",
        CompareMode::Changed,
        "YWI=",
        |w| w.write_str("YWI="),
        verifiers::verify_convert_base64url_pad_6162,
    );

    for (case_name, bad) in [
        ("from_base64url_err_len_mod4_eq1", "A"),
        ("from_base64url_err_len_5", "YWJjA"),
        ("from_base64url_err_std_chars", "+/+/"),
        ("from_base64url_err_invalid_char", "SGVs!G8"),
        ("from_base64url_err_whitespace", "SGVs G8"),
    ] {
        reg.add(
            "System",
            "System.Convert.FromBase64Url",
            case_name,
            CompareMode::Error,
            bad,
            |w| w.write_str(bad),
        );
    }

    for (case_name, bad) in [
        ("from_base64url_err_pad_three", "A==="),
        ("from_base64url_err_pad_four", "===="),
        ("from_base64url_err_pad_short", "YQ="),
        ("from_base64url_err_non_canonical_2pad", "AB=="),
        ("from_base64url_err_non_canonical_1pad", "AAB="),
    ] {
        reg.add_with_verifier(
            "System",
            "System.Convert.FromBase64Url",
            case_name,
            CompareMode::Changed,
            bad,
            |w| w.write_str(bad),
            verifiers::verify_convert_base64url_invalid_pad,
        );
    }

    for (case_name, data, lower) in [
        ("to_hex_empty_upper", [].as_slice(), false),
        ("to_hex_empty_lower", [].as_slice(), true),
        ("to_hex_sample_upper", &[0x0Au8, 0xFE, 0x19], false),
        ("to_hex_sample_lower", &[0x0Au8, 0xFE, 0x19], true),
        ("to_hex_all_256_upper", all_256.as_slice(), false),
        ("to_hex_all_256_lower", all_256.as_slice(), true),
    ] {
        reg.add(
            "System",
            "System.Convert.ToHex",
            case_name,
            CompareMode::Exact,
            case_name,
            |w| {
                w.write_bytes(data);
                w.write_bool(lower);
            },
        );
    }

    for (case_name, text) in [
        ("from_hex_empty", ""),
        ("from_hex_zero", "00"),
        ("from_hex_ff", "FF"),
        ("from_hex_mixed_case", "0aFe19"),
    ] {
        reg.add(
            "System",
            "System.Convert.FromHex",
            case_name,
            CompareMode::Exact,
            text,
            |w| w.write_str(text),
        );
    }

    for (case_name, bad) in [
        ("from_hex_err_odd_1", "0"),
        ("from_hex_err_odd_3", "abc"),
        ("from_hex_err_non_hex", "0G"),
        ("from_hex_err_0x_prefix", "0x0A"),
        ("from_hex_err_whitespace", " 0A"),
        ("from_hex_err_utf8", "あ"),
    ] {
        reg.add(
            "System",
            "System.Convert.FromHex",
            case_name,
            CompareMode::Error,
            bad,
            |w| w.write_str(bad),
        );
    }

    reg.add_with_verifier(
        "System",
        "System.Convert.ErrorKinds",
        "convert_error_variants_display_and_core_error",
        CompareMode::DotrsOnly,
        "引数なし（InvalidLength/InvalidCharacter/InvalidPadding と Display/Error 検証）",
        |_| {},
        verifiers::verify_convert_error_kinds,
    );
}
