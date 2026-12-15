use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{
    NS_BUFFERS, NS_COLLECTIONS, ensure_dotrs_three_ok, expect_err_env, expect_ok_env, expect_orig,
    verify_dotrs_single_bool_true,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

/// `ByteSet`・`Dictionary`・`Entry` スイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    register_byteset(reg);
    register_dictionary(reg);
}

fn register_byteset(reg: &mut SuiteRegistry) {
    // SearchContains (Exact)
    let search_cases: [(&str, u8, &[u8], &[u8], &[u8], &str); 7] = [
        (
            "ascii_digits_hit",
            2,
            b"",
            b"status=200 OK",
            b"09/:",
            "ASCII_DIGITS, haystack='status=200 OK'",
        ),
        (
            "ascii_whitespace_hit",
            1,
            b"",
            b" \t\r\nhello",
            b" \t\r\na",
            "ASCII_WHITESPACE, haystack=' \\t\\r\\nhello'",
        ),
        (
            "ascii_hex_boundaries",
            3,
            b"",
            b"0xDEADbeef",
            b"09afAFgG@Z/",
            "ASCII_HEX_DIGITS, 境界文字検査",
        ),
        (
            "ascii_alnum_boundaries",
            4,
            b"",
            b"___",
            b"09AZaz_/@[`{",
            "ASCII_ALPHANUMERIC, 境界文字検査",
        ),
        (
            "custom_empty_haystack",
            0,
            b",;\t|",
            b"",
            b",| ",
            "カスタム区切り, 空 haystack",
        ),
        (
            "empty_needle_nonempty_haystack",
            0,
            b"",
            b"abc\x00\xff",
            b"\x00a\xff",
            "空 needle, バイナリ haystack",
        ),
        (
            "binary_and_utf8_bytes",
            0,
            b"\x00\x7f\x80\xff",
            b"\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\x00\xff",
            b"\x00\x80\xe6\xff",
            "非ASCII・NUL・0xFF 含むバイト検索",
        ),
    ];

    for (name, kind, needle, haystack, probes, summary) in search_cases {
        reg.add(
            NS_BUFFERS,
            "System.Buffers.ByteSet.SearchContains",
            name,
            CompareMode::Exact,
            summary,
            |w| {
                w.write_u8(kind);
                w.write_bytes(needle);
                w.write_bytes(haystack);
                w.write_bytes(probes);
            },
        );
    }

    // SearchIndices (Changed: Option<usize> vs -1)
    let index_cases: [(&str, u8, &[u8], &[u8], &str); 6] = [
        (
            "digits_mixed_hit",
            2,
            b"",
            b"123abc456def",
            "ASCII_DIGITS, haystack='123abc456def'",
        ),
        (
            "digits_no_match",
            2,
            b"",
            b"no-digits-here",
            "ASCII_DIGITS, 未検出時 None vs -1",
        ),
        (
            "whitespace_all_match",
            1,
            b"",
            b" \t\r\n ",
            "ASCII_WHITESPACE, index_of_any_except 未検出",
        ),
        (
            "empty_haystack",
            2,
            b"",
            b"",
            "空 haystack で全検索未検出",
        ),
        (
            "empty_needle",
            0,
            b"",
            b"xyz",
            "空 needle での検索と except=Some(0)",
        ),
        (
            "both_empty",
            0,
            b"",
            b"",
            "空 needle かつ 空 haystack",
        ),
    ];

    for (name, kind, needle, haystack, summary) in index_cases {
        reg.add_with_verifier(
            NS_BUFFERS,
            "System.Buffers.ByteSet.SearchIndices",
            name,
            CompareMode::Changed,
            summary,
            |w| {
                w.write_u8(kind);
                w.write_bytes(needle);
                w.write_bytes(haystack);
            },
            verify_byteset_search_indices,
        );
    }

    // SetAlgebra (Exact: 256bit ビットマップ全一致)
    let algebra_cases: [(&str, u8, u8, u8, &[u8], &[u8], u8, u8, &str); 8] = [
        (
            "from_range_lowercase",
            0,
            b'a',
            b'z',
            b"",
            b"",
            0,
            0,
            "from_range('a'..='z')",
        ),
        (
            "from_range_full_0_to_255",
            0,
            0,
            255,
            b"",
            b"",
            0,
            0,
            "from_range(0..=255) 全バイト境界",
        ),
        (
            "from_range_inverted_empty",
            0,
            200,
            100,
            b"",
            b"",
            0,
            0,
            "from_range(200..=100) 逆順空集合",
        ),
        (
            "union_overlapping",
            1,
            0,
            0,
            b"abc\x00",
            b"cde\xff",
            0,
            0,
            "和集合 union",
        ),
        (
            "intersection_common",
            2,
            0,
            0,
            b"abc\xff",
            b"bcd\xff",
            0,
            0,
            "積集合 intersection",
        ),
        (
            "complement_digits",
            3,
            0,
            0,
            b"0123456789",
            b"",
            0,
            0,
            "補集合 complement",
        ),
        (
            "difference_except",
            4,
            0,
            0,
            b"abcdef",
            b"bdf",
            0,
            0,
            "差集合 a ∩ !b",
        ),
        (
            "range_insert_remove_chain",
            5,
            b'0',
            b'9',
            b"",
            b"",
            b'_',
            b'0',
            "from_range('0'..='9').insert('_').remove('0')",
        ),
    ];

    for (name, op, rs, re, a, b, b1, b2, summary) in algebra_cases {
        reg.add(
            NS_BUFFERS,
            "System.Buffers.ByteSet.SetAlgebra",
            name,
            CompareMode::Exact,
            summary,
            |w| {
                w.write_u8(op);
                w.write_u8(rs);
                w.write_u8(re);
                w.write_bytes(a);
                w.write_bytes(b);
                w.write_u8(b1);
                w.write_u8(b2);
            },
        );
    }

    // DotrsExtensions (DotrsOnly)
    reg.add_with_verifier(
        NS_BUFFERS,
        "System.Buffers.ByteSet.DotrsExtensions",
        "str_ascii_delim_found",
        CompareMode::DotrsOnly,
        "const構築 + index_of_any_str('key=日本語値')",
        |w| {
            w.write_str("key=日本語値");
            w.write_str(":=");
            w.write_u8(200);
            w.write_u8(100);
        },
        verify_byteset_dotrs_found_idx3,
    );

    reg.add_with_verifier(
        NS_BUFFERS,
        "System.Buffers.ByteSet.DotrsExtensions",
        "str_multibyte_not_found",
        CompareMode::DotrsOnly,
        "index_of_any_str 未検出 + 非ASCII無変換",
        |w| {
            w.write_str("日本語テスト");
            w.write_str(":=");
            w.write_u8(255);
            w.write_u8(0);
        },
        verify_byteset_dotrs_not_found,
    );

    reg.add_with_verifier(
        NS_BUFFERS,
        "System.Buffers.ByteSet.DotrsExtensions",
        "str_empty_haystack",
        CompareMode::DotrsOnly,
        "空文字列 haystack 検索",
        |w| {
            w.write_str("");
            w.write_str("abc");
            w.write_u8(1);
            w.write_u8(0);
        },
        verify_byteset_dotrs_not_found,
    );

    reg.add_with_verifier(
        NS_BUFFERS,
        "System.Buffers.ByteSet.DotrsExtensions",
        "needle_utf8_multibyte",
        CompareMode::DotrsOnly,
        "from_ascii_str に日本語 UTF-8 を渡した際の非パニック検索",
        |w| {
            w.write_str("abcあいう");
            w.write_str("あ");
            w.write_u8(10);
            w.write_u8(5);
        },
        verify_byteset_dotrs_found_idx3,
    );
}

fn register_dictionary(reg: &mut SuiteRegistry) {
    // BasicOps (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.BasicOps",
        "crud_insert_try_add_remove_retain",
        CompareMode::Exact,
        "insert/try_add/get/get_or/contains_key/get_or_add/get_mut/remove/retain",
        |w| {
            let ops: &[(u8, &str, i32)] = &[
                (0, "alpha", 10),
                (0, "alpha", 20),
                (1, "alpha", 999),
                (1, "beta", 5),
                (3, "alpha", 0),
                (3, "missing", 0),
                (4, "missing", -7),
                (4, "beta", -7),
                (5, "beta", 0),
                (5, "none", 0),
                (8, "gamma", 30),
                (8, "gamma", 999),
                (9, "gamma", 12),
                (9, "none", 12),
                (2, "alpha", 0),
                (2, "alpha", 0),
                (0, "delta", 100),
                (7, "", 20),
            ];
            w.write_array(ops, |pw, (op, k, v)| {
                pw.write_u8(*op);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.BasicOps",
        "utf8_multibyte_and_empty_key",
        CompareMode::Exact,
        "空文字キー・日本語キー・i32::MIN/MAX 境界",
        |w| {
            let ops: &[(u8, &str, i32)] = &[
                (0, "", 0),
                (0, "設定キー", i32::MAX),
                (0, "境界最小", i32::MIN),
                (1, "", 123),
                (3, "", 0),
                (3, "設定キー", 0),
                (4, "未登録日本語", -1),
                (5, "境界最小", 0),
            ];
            w.write_array(ops, |pw, (op, k, v)| {
                pw.write_u8(*op);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.BasicOps",
        "clear_and_reuse",
        CompareMode::Exact,
        "clear 後の空確認と再挿入",
        |w| {
            let ops: &[(u8, &str, i32)] = &[
                (0, "k1", 1),
                (0, "k2", 2),
                (6, "", 0),
                (5, "k1", 0),
                (0, "k3", 33),
            ];
            w.write_array(ops, |pw, (op, k, v)| {
                pw.write_u8(*op);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.BasicOps",
        "empty_dictionary_queries",
        CompareMode::Exact,
        "空辞書への各種参照・削除・retain",
        |w| {
            let ops: &[(u8, &str, i32)] = &[
                (3, "x", 0),
                (4, "x", 42),
                (5, "x", 0),
                (2, "x", 0),
                (7, "", 0),
            ];
            w.write_array(ops, |pw, (op, k, v)| {
                pw.write_u8(*op);
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    // TryGetFound (Exact) & TryGetMissing (Error)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.TryGetFound",
        "found_existing_key",
        CompareMode::Exact,
        "try_get で登録済みキー取得",
        |w| {
            let pairs: &[(&str, i32)] = &[("host", 80), ("port", 443)];
            w.write_array(pairs, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_str("port");
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.TryGetMissing",
        "missing_key_error",
        CompareMode::Error,
        "不在キーで IoErrorKind::NotFound vs KeyNotFoundException",
        |w| {
            let pairs: &[(&str, i32)] = &[("host", 80)];
            w.write_array(pairs, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_str("missing");
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.TryGetMissing",
        "empty_dict_missing_key_error",
        CompareMode::Error,
        "空辞書への try_get で ExpectedError",
        |w| {
            let pairs: &[(&str, i32)] = &[];
            w.write_array(pairs, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_str("any");
        },
    );

    // MissingKeySemantics (Changed: Index 廃止)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.MissingKeySemantics",
        "index_abolished_vs_key_not_found",
        CompareMode::Changed,
        "Index廃止: dotrs get=None & try_get=NotFound vs C# KeyNotFoundException",
        |w| {
            let pairs: &[(&str, i32)] = &[("present", 1)];
            w.write_array(pairs, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_str("absent");
        },
        verify_dict_missing_key_semantics,
    );

    // CapacityAndEquality (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.CapacityAndEquality",
        "same_entries_diff_order_equal",
        CompareMode::Exact,
        "順序非依存 PartialEq と重複キー後勝ち・shrink_to_fit",
        |w| {
            w.write_u32(16);
            let a: &[(&str, i32)] = &[("a", 1), ("b", 2), ("a", 10)];
            let b: &[(&str, i32)] = &[("b", 2), ("a", 10)];
            w.write_array(a, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_array(b, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.CapacityAndEquality",
        "different_values_not_equal",
        CompareMode::Exact,
        "値不一致時は PartialEq == false",
        |w| {
            w.write_u32(4);
            let a: &[(&str, i32)] = &[("a", 1), ("b", 2)];
            let b: &[(&str, i32)] = &[("a", 1), ("b", 99)];
            w.write_array(a, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_array(b, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.Dictionary.CapacityAndEquality",
        "empty_dicts_equal",
        CompareMode::Exact,
        "容量 0 の空辞書同士の比較",
        |w| {
            w.write_u32(0);
            let empty: &[(&str, i32)] = &[];
            w.write_array(empty, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_array(empty, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
        },
    );

    // DotrsEntryAndIter (DotrsOnly)
    let entry_cases: [(&str, u8, &str); 3] = [
        (
            "entry_occupied_vacant_api",
            0,
            "Entry/OccupiedEntry/VacantEntry 全操作",
        ),
        (
            "entry_and_modify_staging_drop",
            1,
            "and_modify のみ呼んでドロップ時のステージング反映",
        ),
        (
            "iter_mut_and_exact_size_iterators",
            2,
            "Iter/IterMut/IntoIter/Keys/Values の ExactSizeIterator 動作",
        ),
    ];

    for (name, scenario, summary) in entry_cases {
        reg.add_with_verifier(
            NS_COLLECTIONS,
            "System.Collections.Dictionary.DotrsEntryAndIter",
            name,
            CompareMode::DotrsOnly,
            summary,
            |w| w.write_u8(scenario),
            verify_dotrs_single_bool_true,
        );
    }
}

fn verify_byteset_search_indices(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o = expect_ok_env("csharp", orig)?;
    let w_bytes = ensure_dotrs_three_ok(resp)?;

    let mut ro = PayloadReader::new(&o.payload);
    let o_any = ro.read_i32()?;
    let o_exc = ro.read_i32()?;
    let o_last = ro.read_i32()?;
    ro.ensure_exhausted()?;

    let mut rw = PayloadReader::new(w_bytes);
    let w_any = rw.read_option(|r| r.read_u32())?;
    let w_exc = rw.read_option(|r| r.read_u32())?;
    let w_last = rw.read_option(|r| r.read_u32())?;
    rw.ensure_exhausted()?;

    check_opt_vs_i32("index_of_any", w_any, o_any)?;
    check_opt_vs_i32("index_of_any_except", w_exc, o_exc)?;
    check_opt_vs_i32("last_index_of_any", w_last, o_last)?;
    Ok(())
}

fn check_opt_vs_i32(label: &str, opt: Option<u32>, idx: i32) -> Result<(), String> {
    if idx < 0 {
        if idx != -1 || opt.is_some() {
            return Err(format!(
                "{label}: 未検出期待ですが dotrs={opt:?}, csharp={idx} でした"
            ));
        }
        return Ok(());
    }
    let expected = u32::try_from(idx)
        .map_err(|_| format!("{label}: csharp インデックス変換失敗: {idx}"))?;
    if opt != Some(expected) {
        return Err(format!(
            "{label}: インデックス不一致: dotrs={opt:?}, csharp={expected}"
        ));
    }
    Ok(())
}

fn verify_byteset_dotrs_found_idx3(resp: &FourEnvResponses) -> Result<(), String> {
    verify_byteset_dotrs_impl(resp, Some(3), true)
}

fn verify_byteset_dotrs_not_found(resp: &FourEnvResponses) -> Result<(), String> {
    verify_byteset_dotrs_impl(resp, None, false)
}

fn verify_byteset_dotrs_impl(
    resp: &FourEnvResponses,
    expected_idx: Option<u32>,
    expected_contains: bool,
) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let const_ok = r.read_bool()?;
    let inv_empty = r.read_bool()?;
    let needle_non_empty = r.read_bool()?;
    let idx_str = r.read_option(|pr| pr.read_u32())?;
    let contains_str = r.read_bool()?;
    let trait_ok = r.read_bool()?;
    r.ensure_exhausted()?;

    if !const_ok || !inv_empty || !needle_non_empty || !trait_ok {
        return Err(format!(
            "ByteSet 自己検査フラグ失敗: const={const_ok}, inv={inv_empty}, needle={needle_non_empty}, trait={trait_ok}"
        ));
    }
    if idx_str != expected_idx || contains_str != expected_contains {
        return Err(format!(
            "index_of_any_str/contains_any_str 不一致: actual=({idx_str:?}, {contains_str}), expected=({expected_idx:?}, {expected_contains})"
        ));
    }
    Ok(())
}

fn verify_dict_missing_key_semantics(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let err_name = expect_err_env("csharp", orig)?;
    if err_name != "KeyNotFoundException" {
        return Err(format!(
            "[csharp] KeyNotFoundException を期待しましたが {err_name} でした"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let get_is_none = r.read_bool()?;
    let try_get_is_not_found = r.read_bool()?;
    r.ensure_exhausted()?;

    if !get_is_none || !try_get_is_not_found {
        return Err(format!(
            "dotrs 不在キー挙動不正: get_is_none={get_is_none}, try_get_is_not_found={try_get_is_not_found}"
        ));
    }
    Ok(())
}
