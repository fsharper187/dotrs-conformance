use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};
use crate::suites::conf_22_compression_streams_http::data_gen::{
    expected_bytes_payload, flip_bit, make_pseudo_random, make_repetitive_text,
    make_structured_json,
};
use crate::suites::conf_22_compression_streams_http::verify_lenient_orig_strict_dotrs;

/// Suite 02 (GZip): RFC 1952 双方向・全ヘッダフラグ・マルチメンバー・破損拒否テストです。
pub fn register(reg: &mut SuiteRegistry) {
    let empty: Vec<u8> = Vec::new();
    let single = make_repetitive_text(4096);
    let json = make_structured_json(24);
    let rand_data = make_pseudo_random(4096, 0x1952_CAFE_BABEu64);

    // .NET 11 単一 -> dotrs 3 環境
    for (name, data) in [
        ("empty", &empty),
        ("repetitive_4k", &single),
        ("json_24", &json),
        ("random_4k", &rand_data),
    ] {
        let d = data.clone();
        let exp = expected_bytes_payload(&d);
        reg.add_cross_orig_to_dotrs(
            "System.IO.Compression",
            "Compression.GZip.Decompress",
            format!("gzip_orig_to_dotrs_single_{name}"),
            CompareMode::Exact,
            format!(".NET GZipStream -> dotrs ({}B)", d.len()),
            "Compression.GZip.Compress",
            |w| {
                w.write_u8(2);
                w.write_bytes_array(&[d]);
            },
            |w| w.write_u32(0),
            Some(exp),
            None,
        );
    }

    // .NET 11 連結マルチメンバー (2, 3) -> dotrs 3 環境（細切れ 19B 読取含む）
    let mut joined3 = Vec::new();
    joined3.extend_from_slice(b"Member-One:");
    joined3.extend_from_slice(&single);
    joined3.extend_from_slice(&json);
    let exp3 = expected_bytes_payload(&joined3);
    reg.add_cross_orig_to_dotrs(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "gzip_orig_to_dotrs_multimember_3_chunked",
        CompareMode::Exact,
        ".NET 連結 3 メンバー -> dotrs 19B 刻み読取",
        "Compression.GZip.Compress",
        |w| {
            w.write_u8(2);
            w.write_bytes_array(&[b"Member-One:".to_vec(), single.clone(), json.clone()]);
        },
        |w| w.write_u32(19),
        Some(exp3.clone()),
        None,
    );

    // dotrs 3 環境 単一 & マルチメンバー -> .NET 11
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "gzip_dotrs_to_orig_multimember_3",
        CompareMode::Exact,
        "dotrs 連結 3 メンバー -> .NET GZipStream",
        "Compression.GZip.Compress",
        |w| {
            w.write_u8(16); // Lv 6
            w.write_bytes_array(&[b"Member-One:".to_vec(), single.clone(), json.clone()]);
        },
        |w| w.write_u32(0),
        ProduceDeterminism::ByteIdentical,
        Some(exp3),
        None,
    );

    // dotrs 全フラグ GZipHeader (FNAME/FCOMMENT/FEXTRA/FHCRC/MTIME) -> .NET 11 解凍
    let hdr_payload = make_repetitive_text(1024);
    let hdr_exp = expected_bytes_payload(&hdr_payload);
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "gzip_full_header_dotrs_to_orig",
        CompareMode::Exact,
        "GZipHeader(FNAME/FCOMMENT/FEXTRA/FHCRC/MTIME) -> .NET",
        "Compression.GZip.CompressWithHeader",
        |w| {
            w.write_u8(16);
            w.write_option(Some(&"report-2026.txt"), |ww, s| ww.write_str(s));
            w.write_option(Some(&"dotrs conformance header"), |ww, s| ww.write_str(s));
            w.write_option(Some(&vec_extra()), |ww, b| ww.write_bytes(b));
            w.write_option(Some(&1_735_689_600i64), |ww, s| ww.write_i64(*s));
            w.write_bool(true);
            w.write_bytes(&hdr_payload);
        },
        |w| w.write_u32(0),
        ProduceDeterminism::ByteIdentical,
        Some(hdr_exp),
        None,
    );

    // DotrsOnly: GZipDecoder::header() 全フィールド検証
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.GZip.InspectHeader",
        "gzip_inspect_header_roundtrip_3env",
        CompareMode::DotrsOnly,
        "GZipHeader 全フラグ往復読取検証",
        "Compression.GZip.CompressWithHeader",
        |w| {
            w.write_u8(16);
            w.write_option(Some(&"sample.log"), |ww, s| ww.write_str(s));
            w.write_option(Some(&"comment-body"), |ww, s| ww.write_str(s));
            w.write_option(Some(&vec_extra()), |ww, b| ww.write_bytes(b));
            w.write_option(Some(&1_700_000_000i64), |ww, s| ww.write_i64(*s));
            w.write_bool(true);
            w.write_bytes(b"hello-gzip-header");
        },
        |_| {},
        ProduceDeterminism::ByteIdentical,
        None,
        Some(verify_gzip_header_dotrs),
    );

    // 正常空 GZip メンバー (RFC 1952: 20 bytes)
    let valid_empty_gz: [u8; 20] = [
        0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_bad_magic",
        CompareMode::Error,
        "マジック不正 (0x1F 0x8C)",
        |w| {
            w.write_u32(0);
            w.write_bytes(&flip_bit(&valid_empty_gz, 1, 0x07));
        },
    );
    reg.add(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_reserved_flg",
        CompareMode::Error,
        "予約ビット ON (FLG=0x20)",
        |w| {
            w.write_u32(0);
            w.write_bytes(&flip_bit(&valid_empty_gz, 3, 0x20));
        },
    );
    // FHCRC 付きだが値不一致の 22B GZip
    let bad_fhcrc: [u8; 22] = [
        0x1F, 0x8B, 0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xDE, 0xAD, 0x03, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_fhcrc_tampered",
        CompareMode::Error,
        "FHCRC 改ざん",
        |w| {
            w.write_u32(0);
            w.write_bytes(&bad_fhcrc);
        },
    );
    reg.add(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_crc32_tampered",
        CompareMode::Error,
        "CRC32 トレーラー改ざん",
        |w| {
            w.write_u32(0);
            w.write_bytes(&flip_bit(&valid_empty_gz, 12, 0x01));
        },
    );
    reg.add(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_isize_mismatch",
        CompareMode::Error,
        "ISIZE 不一致",
        |w| {
            w.write_u32(0);
            w.write_bytes(&flip_bit(&valid_empty_gz, 16, 0x01));
        },
    );

    let mut trailing_garbage = valid_empty_gz.to_vec();
    trailing_garbage.extend_from_slice(b"NOT_GZIP_GARBAGE");
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_trailing_garbage",
        CompareMode::Changed,
        "メンバー末尾の非 GZip ゴミバイト付加（.NET 寛容 Ok / dotrs RFC 1952 厳格 CorruptData）",
        |w| {
            w.write_u32(0);
            w.write_bytes(&trailing_garbage);
        },
        verify_gzip_trailing_garbage,
    );

    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.GZip.Decompress",
        "err_gzip_empty_input_eof",
        CompareMode::Changed,
        "空入力 0 バイト EOF（.NET 寛容 Ok / dotrs RFC 1952 厳格 UnexpectedEof）",
        |w| {
            w.write_u32(0);
            w.write_bytes(&[]);
        },
        verify_gzip_empty_input_eof,
    );
}

fn vec_extra() -> Vec<u8> {
    alloc::vec![0x44u8, 0x52u8, 0x02u8, 0x00u8, 0x01u8, 0x02u8]
}

fn verify_gzip_header_dotrs(resp: &FourEnvResponses) -> Result<(), String> {
    let mut baseline: Option<&RpcOutcome> = None;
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
        let member_count = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let fname = r
            .read_option(|rr| rr.read_string())
            .map_err(|e| format!("[{env}] {e}"))?;
        let comment = r
            .read_option(|rr| rr.read_string())
            .map_err(|e| format!("[{env}] {e}"))?;
        let extra = r
            .read_option(|rr| rr.read_bytes().map(|s| s.to_vec()))
            .map_err(|e| format!("[{env}] {e}"))?;
        let mtime = r
            .read_option(|rr| rr.read_i64())
            .map_err(|e| format!("[{env}] {e}"))?;
        let fhcrc = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let body = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        if member_count != 1
            || fname.as_deref() != Some("sample.log")
            || comment.as_deref() != Some("comment-body")
            || extra.as_deref() != Some(vec_extra().as_slice())
            || mtime != Some(1_700_000_000i64)
            || !fhcrc
            || body != b"hello-gzip-header"
        {
            return Err(format!(
                "[{env}] GZipHeader 復元値不一致: count={member_count}, fname={fname:?}, comment={comment:?}, mtime={mtime:?}, fhcrc={fhcrc}"
            ));
        }
        if let Some(base) = baseline {
            if out.payload != base.payload {
                return Err(format!("[{env}] 3 環境間でヘッダ応答不一致"));
            }
        } else {
            baseline = Some(out);
        }
    }
    Ok(())
}

fn verify_gzip_trailing_garbage(resp: &FourEnvResponses) -> Result<(), String> {
    verify_lenient_orig_strict_dotrs(resp, b"", "CorruptData:")
}

fn verify_gzip_empty_input_eof(resp: &FourEnvResponses) -> Result<(), String> {
    verify_lenient_orig_strict_dotrs(resp, b"", "UnexpectedEof:")
}
