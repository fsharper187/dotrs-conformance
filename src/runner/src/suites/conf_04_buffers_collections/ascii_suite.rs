use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{
    NS_COLLECTIONS, ensure_dotrs_three_ok, expect_ok_env, expect_orig,
    verify_dotrs_single_bool_true,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

/// `AsciiIgnoreCase` スイートを登録します。
pub fn register(reg: &mut SuiteRegistry) {
    let cmp_cases: [(&str, &str, &str, &str); 5] = [
        (
            "ascii_same_ignore_case",
            "Content-Type",
            "content-type",
            "ASCII 大小無視で等価・ハッシュ一致",
        ),
        (
            "ascii_different_order",
            "Alpha",
            "beta",
            "ASCII 大小無視の辞書順比較",
        ),
        (
            "utf8_japanese_and_ascii",
            "日本語ABC",
            "日本語abc",
            "日本語混在文字列の ASCII 部分大小無視",
        ),
        (
            "japanese_kana_not_folded",
            "テストあいう",
            "テストアイウ",
            "平仮名・カタカナは同一視されないこと",
        ),
        ("empty_strings", "", "", "空文字列同士の比較"),
    ];

    for (name, a, b, summary) in cmp_cases {
        reg.add(
            NS_COLLECTIONS,
            "System.Collections.AsciiIgnoreCase.CompareHash",
            name,
            CompareMode::Exact,
            summary,
            |w| {
                w.write_str(a);
                w.write_str(b);
            },
        );
    }

    // NonAsciiAndOrdDiff (Changed)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.AsciiIgnoreCase.NonAsciiAndOrdDiff",
        "non_ascii_latin_extended_not_folded",
        CompareMode::Changed,
        "非ASCIIラテン文字 'café' vs 'CAFÉ': dotrsはASCII規則固定で非変換",
        |w| {
            w.write_u8(0);
            w.write_str("café");
            w.write_str("CAFÉ");
        },
        verify_ascii_ic_non_ascii_diff,
    );

    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.AsciiIgnoreCase.NonAsciiAndOrdDiff",
        "fullwidth_latin_not_folded",
        CompareMode::Changed,
        "全角英字 'テストＡ' vs 'テストａ': dotrsはASCII規則固定(false) vs .NET OrdinalIgnoreCase(true)",
        |w| {
            w.write_u8(0);
            w.write_str("テストＡ");
            w.write_str("テストａ");
        },
        verify_ascii_ic_fullwidth_diff,
    );

    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.AsciiIgnoreCase.NonAsciiAndOrdDiff",
        "ord_symbol_vs_alpha_case_folding",
        CompareMode::Changed,
        "Ord比較 '_a' vs 'aa': dotrs小文字化比較 vs .NET大文字化比較",
        |w| {
            w.write_u8(1);
            w.write_str("_a");
            w.write_str("aa");
        },
        verify_ascii_ic_ord_diff,
    );

    // DictSetStrOps (Exact)
    reg.add(
        NS_COLLECTIONS,
        "System.Collections.AsciiIgnoreCase.DictSetStrOps",
        "preserve_original_case_and_crud",
        CompareMode::Exact,
        "初回表記保持・*_str検索・更新・削除",
        |w| {
            let inserts: &[(&str, i32)] = &[
                ("Content-Type", 1),
                ("content-type", 2),
                ("X-Header", 10),
                ("Accept-Encoding", 20),
            ];
            w.write_array(inserts, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_str("x-header");
            w.write_i32(999);
            w.write_str("ACCEPT-ENCODING");
            w.write_i32(5);
            let queries: &[&str] = &[
                "CONTENT-TYPE",
                "x-header",
                "accept-encoding",
                "missing",
            ];
            w.write_str_array(queries);
            w.write_str("X-HEADER");
        },
    );

    reg.add(
        NS_COLLECTIONS,
        "System.Collections.AsciiIgnoreCase.DictSetStrOps",
        "utf8_and_missing_queries",
        CompareMode::Exact,
        "日本語混在キーと不在キーの *_str 操作",
        |w| {
            let inserts: &[(&str, i32)] = &[("設定Key", 100), ("Token", 200)];
            w.write_array(inserts, |pw, (k, v)| {
                pw.write_str(k);
                pw.write_i32(*v);
            });
            w.write_str("設定new");
            w.write_i32(300);
            w.write_str("設定key");
            w.write_i32(50);
            let queries: &[&str] = &["設定KEY", "TOKEN", "設定NEW", "不在"];
            w.write_str_array(queries);
            w.write_str("不在削除");
        },
    );

    // DotrsApi (DotrsOnly)
    reg.add_with_verifier(
        NS_COLLECTIONS,
        "System.Collections.AsciiIgnoreCase.DotrsApi",
        "wrapper_methods_and_try_get_str",
        CompareMode::DotrsOnly,
        "const new / as_str / into_inner / 異種型比較 / try_get_str",
        |_| {},
        verify_dotrs_single_bool_true,
    );
}

fn verify_ascii_ic_non_ascii_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o = expect_ok_env("csharp", orig)?;
    let w_bytes = ensure_dotrs_three_ok(resp)?;

    let mut ro = PayloadReader::new(&o.payload);
    let o_eq = ro.read_bool()?;
    let _o_ord = ro.read_i32()?;
    ro.ensure_exhausted()?;

    let mut rw = PayloadReader::new(w_bytes);
    let w_eq = rw.read_bool()?;
    let _w_ord = rw.read_i32()?;
    rw.ensure_exhausted()?;

    if !o_eq {
        return Err(String::from("[csharp] OrdinalIgnoreCase で 'café' == 'CAFÉ' を期待しました"));
    }
    if w_eq {
        return Err(String::from("[dotrs] AsciiIgnoreCase で 'café' != 'CAFÉ' を期待しました"));
    }
    Ok(())
}

fn verify_ascii_ic_fullwidth_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o = expect_ok_env("csharp", orig)?;
    let w_bytes = ensure_dotrs_three_ok(resp)?;

    let mut ro = PayloadReader::new(&o.payload);
    let o_eq = ro.read_bool()?;
    let o_ord = ro.read_i32()?;
    ro.ensure_exhausted()?;

    let mut rw = PayloadReader::new(w_bytes);
    let w_eq = rw.read_bool()?;
    let w_ord = rw.read_i32()?;
    rw.ensure_exhausted()?;

    if !o_eq || o_ord != 0 {
        return Err(format!(
            "[csharp] OrdinalIgnoreCase で 'テストＡ' == 'テストａ' (true, 0) を期待しましたが ({o_eq}, {o_ord}) でした"
        ));
    }
    if w_eq || w_ord != -1 {
        return Err(format!(
            "[dotrs] AsciiIgnoreCase で 'テストＡ' != 'テストａ' (false, -1) を期待しましたが ({w_eq}, {w_ord}) でした"
        ));
    }
    Ok(())
}

fn verify_ascii_ic_ord_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o = expect_ok_env("csharp", orig)?;
    let w_bytes = ensure_dotrs_three_ok(resp)?;

    let mut ro = PayloadReader::new(&o.payload);
    let o_eq = ro.read_bool()?;
    let o_ord = ro.read_i32()?;
    ro.ensure_exhausted()?;

    let mut rw = PayloadReader::new(w_bytes);
    let w_eq = rw.read_bool()?;
    let w_ord = rw.read_i32()?;
    rw.ensure_exhausted()?;

    if o_eq || o_ord != 1 {
        return Err(format!(
            "[csharp] '_a' vs 'aa' は (false, +1) を期待しましたが ({o_eq}, {o_ord}) でした"
        ));
    }
    if w_eq || w_ord != -1 {
        return Err(format!(
            "[dotrs] '_a' vs 'aa' は (false, -1) を期待しましたが ({w_eq}, {w_ord}) でした"
        ));
    }
    Ok(())
}
