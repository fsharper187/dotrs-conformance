use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};
use crate::suites::conf_22_compression_streams_http::data_gen::{
    expected_bytes_payload, flip_bit, make_pseudo_random, make_repetitive_text,
    make_structured_json,
};
use crate::suites::conf_22_compression_streams_http::verify_lenient_orig_strict_dotrs;

/// Suite 01 (Deflate & ZLib): RFC 1951 / RFC 1950 双方向クロス・破損拒否・Adler32 テストです。
pub fn register(reg: &mut SuiteRegistry) {
    let empty: Vec<u8> = Vec::new();
    let one_byte: Vec<u8> = alloc::vec![0x5Au8];
    let rep_text = make_repetitive_text(4096);
    let json_data = make_structured_json(32);
    let rand_data = make_pseudo_random(8192, 0x1951_1950_DEAD_BEEFu64);
    let big_128k = make_repetitive_text(131_072);

    let datasets: [(&'static str, &Vec<u8>); 6] = [
        ("empty", &empty),
        ("one_byte", &one_byte),
        ("repetitive_4k", &rep_text),
        ("json_32", &json_data),
        ("random_8k", &rand_data),
        ("multi_block_128k", &big_128k),
    ];

    // .NET 11 圧縮 (NoCompression..SmallestSize) -> dotrs 3 環境解凍
    let dotnet_levels: [(u8, &'static str); 4] = [
        (0, "NoCompression"),
        (1, "Fastest"),
        (2, "Optimal"),
        (3, "SmallestSize"),
    ];
    for (tag, lname) in dotnet_levels {
        for (dname, data) in &datasets {
            let d = (*data).clone();
            let exp = expected_bytes_payload(&d);
            reg.add_cross_orig_to_dotrs(
                "System.IO.Compression",
                "Compression.Deflate.Decompress",
                format!("deflate_orig_to_dotrs_{lname}_{dname}"),
                CompareMode::Exact,
                format!(".NET DeflateStream({lname}) -> dotrs ({}B)", d.len()),
                "Compression.Deflate.Compress",
                |w| {
                    w.write_u8(tag);
                    w.write_u32(0);
                    w.write_bytes(&d);
                },
                |w| w.write_u32(0),
                Some(exp.clone()),
                None,
            );
            reg.add_cross_orig_to_dotrs(
                "System.IO.Compression",
                "Compression.ZLib.Decompress",
                format!("zlib_orig_to_dotrs_{lname}_{dname}"),
                CompareMode::Exact,
                format!(".NET ZLibStream({lname}) -> dotrs ({}B)", d.len()),
                "Compression.ZLib.Compress",
                |w| {
                    w.write_u8(tag);
                    w.write_u32(0);
                    w.write_bytes(&d);
                },
                |w| w.write_u32(0),
                Some(exp),
                None,
            );
        }
    }

    // dotrs 3 環境圧縮 (Lv 0..=9 全レベル) -> .NET 11 解凍（かつ dotrs 3 環境圧縮出力決定論一致）
    for lv in 0i32..=9i32 {
        let tag = u8::try_from(10 + lv).unwrap_or(10);
        for (dname, data) in &datasets {
            let d = (*data).clone();
            let exp = expected_bytes_payload(&d);
            reg.add_cross_dotrs_to_orig(
                "System.IO.Compression",
                "Compression.Deflate.Decompress",
                format!("deflate_dotrs_to_orig_lv{lv}_{dname}"),
                CompareMode::Exact,
                format!("dotrs Deflate Lv{lv} -> .NET ({}B)", d.len()),
                "Compression.Deflate.Compress",
                |w| {
                    w.write_u8(tag);
                    w.write_u32(0);
                    w.write_bytes(&d);
                },
                |w| w.write_u32(0),
                ProduceDeterminism::ByteIdentical,
                Some(exp.clone()),
                None,
            );
            reg.add_cross_dotrs_to_orig(
                "System.IO.Compression",
                "Compression.ZLib.Decompress",
                format!("zlib_dotrs_to_orig_lv{lv}_{dname}"),
                CompareMode::Exact,
                format!("dotrs ZLib Lv{lv} -> .NET ({}B)", d.len()),
                "Compression.ZLib.Compress",
                |w| {
                    w.write_u8(tag);
                    w.write_u32(0);
                    w.write_bytes(&d);
                },
                |w| w.write_u32(0),
                ProduceDeterminism::ByteIdentical,
                Some(exp),
                None,
            );
        }
    }

    // FlushMode::Sync 双方向 + 細切れ 17B 読み取り
    let sync_exp = expected_bytes_payload(&rep_text);
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Deflate.Decompress",
        "deflate_sync_flush_dotrs_to_orig",
        CompareMode::Exact,
        "DeflateEncoder FlushMode::Sync (256B 刻み) -> .NET 17B 読取",
        "Compression.Deflate.Compress",
        |w| {
            w.write_u8(16); // Lv 6
            w.write_u32(256);
            w.write_bytes(&rep_text);
        },
        |w| w.write_u32(17),
        ProduceDeterminism::ByteIdentical,
        Some(sync_exp.clone()),
        None,
    );
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.ZLib.Decompress",
        "zlib_sync_flush_dotrs_to_orig",
        CompareMode::Exact,
        "ZLibEncoder FlushMode::Sync (256B 刻み) -> .NET 17B 読取",
        "Compression.ZLib.Compress",
        |w| {
            w.write_u8(16);
            w.write_u32(256);
            w.write_bytes(&rep_text);
        },
        |w| w.write_u32(17),
        ProduceDeterminism::ByteIdentical,
        Some(sync_exp.clone()),
        None,
    );
    reg.add_cross_orig_to_dotrs(
        "System.IO.Compression",
        "Compression.ZLib.Decompress",
        "zlib_sync_flush_orig_to_dotrs",
        CompareMode::Exact,
        ".NET ZLibStream Flush (256B 刻み) -> dotrs 13B 読取",
        "Compression.ZLib.Compress",
        |w| {
            w.write_u8(2);
            w.write_u32(256);
            w.write_bytes(&rep_text);
        },
        |w| w.write_u32(13),
        Some(sync_exp),
        None,
    );

    // Error ケース（RFC 1951 / RFC 1950 破損検出）
    let bad_btype: &[u8] = &[0x07, 0x00]; // BFINAL=1, BTYPE=11 (予約不正)
    reg.add(
        "System.IO.Compression",
        "Compression.Deflate.Decompress",
        "err_deflate_reserved_btype",
        CompareMode::Error,
        "不正ブロック型 BTYPE=11",
        |w| {
            w.write_u32(0);
            w.write_bytes(bad_btype);
        },
    );

    let bad_nlen: &[u8] = &[0x01, 0x02, 0x00, 0x00, 0x00, 0x41, 0x42]; // LEN=2, NLEN=0 (!= !2)
    reg.add(
        "System.IO.Compression",
        "Compression.Deflate.Decompress",
        "err_deflate_stored_nlen_mismatch",
        CompareMode::Error,
        "Stored LEN != !NLEN",
        |w| {
            w.write_u32(0);
            w.write_bytes(bad_nlen);
        },
    );

    let truncated_deflate: &[u8] = &[0x00, 0x05, 0x00, 0xFA, 0xFF, 0x41, 0x42]; // 5B 中 2B しかない
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Deflate.Decompress",
        "err_deflate_truncated_eof",
        CompareMode::Changed,
        "途中切断 EOF（.NET 寛容 Ok / dotrs RFC 1951 厳格 UnexpectedEof）",
        |w| {
            w.write_u32(0);
            w.write_bytes(truncated_deflate);
        },
        verify_deflate_truncated_eof,
    );

    let bad_fcheck: &[u8] = &[0x78, 0x9D, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]; // (0x789D % 31 != 0)
    reg.add(
        "System.IO.Compression",
        "Compression.ZLib.Decompress",
        "err_zlib_fcheck_invalid",
        CompareMode::Error,
        "ZLib (CMF*256+FLG) % 31 != 0",
        |w| {
            w.write_u32(0);
            w.write_bytes(bad_fcheck);
        },
    );

    // CMF=0x78, FLG=0xBB -> (0x78BB = 30907, 30907 % 31 == 0, FDICT bit5 = 1)
    let fdict_no_dict: &[u8] = &[
        0x78, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.ZLib.Decompress",
        "err_zlib_fdict_missing",
        CompareMode::Error,
        "ZLib FDICT=1 辞書未指定",
        |w| {
            w.write_u32(0);
            w.write_bytes(fdict_no_dict);
        },
    );

    // 正常な空 ZLib の Adler32 末尾 1bit 改ざん
    let valid_empty_zlib: &[u8] = &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    let bad_adler = flip_bit(valid_empty_zlib, valid_empty_zlib.len() - 1, 0x01);
    reg.add(
        "System.IO.Compression",
        "Compression.ZLib.Decompress",
        "err_zlib_adler32_tampered",
        CompareMode::Error,
        "ZLib Adler32 トレーラー 1bit 改ざん",
        |w| {
            w.write_u32(0);
            w.write_bytes(&bad_adler);
        },
    );

    let trunc_zlib: &[u8] = &[0x78, 0x9C, 0x03, 0x00, 0x00];
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.ZLib.Decompress",
        "err_zlib_truncated_eof",
        CompareMode::Changed,
        "ZLib 途中切断 EOF（.NET 寛容 Ok / dotrs RFC 1950 厳格 UnexpectedEof）",
        |w| {
            w.write_u32(0);
            w.write_bytes(trunc_zlib);
        },
        verify_zlib_truncated_eof,
    );

    // DotrsOnly: Adler32 既知ベクタ ("Wikipedia" => 0x11E60398) と分割更新
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Deflate.Adler32",
        "adler32_wikipedia_split_3env",
        CompareMode::DotrsOnly,
        "Wikipedia 分割更新 (Wiki + pedi + a) == 0x11E60398",
        |w| {
            w.write_u32(1);
            w.write_bytes_array(&[b"Wiki".to_vec(), b"pedi".to_vec(), b"a".to_vec()]);
        },
        verify_adler32_wikipedia,
    );
}

fn verify_adler32_wikipedia(resp: &FourEnvResponses) -> Result<(), String> {
    let expected = 0x11E6_0398u32;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] ステータス不正: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let cur = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let fin = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let rst = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let one = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if cur != expected || fin != expected || rst != expected || one != expected {
            return Err(format!(
                "[{env}] Adler32 不一致: ({cur:#x},{fin:#x},{rst:#x},{one:#x}) != {expected:#x}"
            ));
        }
    }
    Ok(())
}

fn verify_deflate_truncated_eof(resp: &FourEnvResponses) -> Result<(), String> {
    verify_lenient_orig_strict_dotrs(resp, b"AB", "UnexpectedEof:")
}

fn verify_zlib_truncated_eof(resp: &FourEnvResponses) -> Result<(), String> {
    verify_lenient_orig_strict_dotrs(resp, b"", "UnexpectedEof:")
}
