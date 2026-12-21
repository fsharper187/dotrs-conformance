use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};
use crate::suites::conf_22_compression_streams_http::data_gen::{
    expected_bytes_payload, make_structured_json,
};
use crate::suites::conf_22_compression_streams_http::verify_lenient_orig_strict_dotrs;

/// Suite 06 (Http): HttpClient ContentDecoder × .NET 11 圧縮ペイロード自動展開テストです。
pub fn register(reg: &mut SuiteRegistry) {
    let body_12k = make_structured_json(120);
    let exp = expected_bytes_payload(&body_12k);

    let enc_modes: [(u8, &'static str); 5] = [
        (0, "gzip"),
        (1, "deflate_zlib"),
        (2, "deflate_raw"),
        (3, "zstd"),
        (4, "gzip_then_zstd"),
    ];
    let deliveries: [(u32, u8, &'static str); 3] = [
        (0, 0, "fixed_sync"),
        (13, 1, "chunked13_stream"),
        (7, 2, "chunked7_async"),
    ];

    for (enc_tag, enc_name) in enc_modes {
        for (chunk_size, delivery_mode, del_name) in deliveries {
            let payload = body_12k.clone();
            reg.add_cross_orig_to_dotrs(
                "System.IO.Compression",
                "Net.Http.DecompressReference",
                format!("http_{enc_name}_{del_name}"),
                CompareMode::Exact,
                format!(".NET {enc_name} -> 127.0.0.1:0 ({del_name}) -> HttpClient 自動展開"),
                "Net.Http.CompressPayload",
                |w| {
                    w.write_u8(enc_tag);
                    w.write_bytes(&payload);
                },
                |w| {
                    w.write_u32(chunk_size);
                    w.write_u8(delivery_mode);
                },
                Some(exp.clone()),
                None,
            );
        }
    }

    // DotrsOnly エッジケース（Accept-Encoding 自動付与・ヘッダ除去・展開爆弾・破損・途中切断・auto_decompress=false・多段空/1B切断）
    for (case_id, name, desc) in [
        (
            0u8,
            "accept_encoding_and_header_strip",
            "Accept-Encoding 自動付与 & Content-Encoding/Length 除去",
        ),
        (
            1,
            "decompression_bomb_blocked",
            "max_body_bytes=4096 超過の即時遮断 (一括 & ストリーミング)",
        ),
        (2, "corrupt_body_rejected", "破損 gzip ボディ拒否"),
        (3, "truncated_body_rejected", "途中切断 gzip ストリーム拒否"),
        (
            4,
            "auto_decompress_disabled_raw",
            "auto_decompress(false) 時の生圧縮バイト列維持",
        ),
        (
            5,
            "empty_multi_stage_and_short_truncation",
            "多段 gzip,zstd の 0B 空復元(固定長/chunked/前段空) & 前段1B出力後EOF遮断",
        ),
    ] {
        reg.add_with_verifier(
            "System.IO.Compression",
            "Net.Http.DecoderEdgeCases",
            format!("http_edge_{name}"),
            CompareMode::DotrsOnly,
            desc,
            |w| w.write_u8(case_id),
            match case_id {
                0 => verify_all_bools_true_6,
                1 => verify_all_bools_true_2,
                4 => verify_all_bools_true_2,
                5 => verify_all_bools_true_4,
                _ => verify_all_bools_true_1,
            },
        );
    }

    // 4 環境突合: Content-Encoding 付き 0 バイト HTTP ボディの正常空復元
    let empty_cases: [(&str, &str, bool, u8, &str); 6] = [
        (
            "http_empty_0b_gzip_fixed",
            "gzip",
            false,
            0,
            "Content-Encoding: gzip + Content-Length: 0 (同期)",
        ),
        (
            "http_empty_0b_gzip_chunked",
            "gzip",
            true,
            2,
            "Content-Encoding: gzip + chunked 空ボディ (非同期)",
        ),
        (
            "http_empty_0b_deflate_fixed",
            "deflate",
            false,
            0,
            "Content-Encoding: deflate + Content-Length: 0 (同期)",
        ),
        (
            "http_empty_0b_deflate_chunked",
            "deflate",
            true,
            1,
            "Content-Encoding: deflate + chunked 空ボディ (ストリーム)",
        ),
        (
            "http_empty_0b_zstd_fixed",
            "zstd",
            false,
            0,
            "Content-Encoding: zstd + Content-Length: 0 (同期)",
        ),
        (
            "http_empty_0b_zstd_chunked",
            "zstd",
            true,
            2,
            "Content-Encoding: zstd + chunked 空ボディ (非同期)",
        ),
    ];
    for (name, ce, chunked, delivery_mode, desc) in empty_cases {
        reg.add_with_verifier(
            "System.IO.Compression",
            "Net.Http.DecompressHttpBody",
            name,
            CompareMode::Exact,
            desc,
            |w| {
                w.write_str(ce);
                w.write_bool(chunked);
                w.write_u8(delivery_mode);
                w.write_bytes(&[]);
            },
            verify_exact_empty_body,
        );
    }

    // 4 環境突合: Content-Encoding 付き 1 バイト途中切断 HTTP ボディのエラー遮断
    // (.NET 11 実測: gzip/deflate は寛容 Ok(0B)、zstd は ExpectedError。dotrs 3 環境は全種 UnexpectedEof 厳格拒否)
    let trunc_1b_cases: [(&str, &str, bool, u8, &[u8], CompareMode, &str); 6] = [
        (
            "http_trunc_1b_gzip_fixed",
            "gzip",
            false,
            0,
            &[0x1F],
            CompareMode::Changed,
            "Content-Encoding: gzip + 1B [0x1F] 固定長・同期（.NET 寛容 Ok(0B) / dotrs UnexpectedEof）",
        ),
        (
            "http_trunc_1b_gzip_chunked",
            "gzip",
            true,
            1,
            &[0x1F],
            CompareMode::Changed,
            "Content-Encoding: gzip + 1B [0x1F] chunked・ストリーム（.NET 寛容 Ok(0B) / dotrs UnexpectedEof）",
        ),
        (
            "http_trunc_1b_deflate_fixed",
            "deflate",
            false,
            0,
            &[0x78],
            CompareMode::Changed,
            "Content-Encoding: deflate + 1B [0x78] 固定長・同期（.NET 寛容 Ok(0B) / dotrs UnexpectedEof）",
        ),
        (
            "http_trunc_1b_deflate_chunked",
            "deflate",
            true,
            1,
            &[0x78],
            CompareMode::Changed,
            "Content-Encoding: deflate + 1B [0x78] chunked・ストリーム（.NET 寛容 Ok(0B) / dotrs UnexpectedEof）",
        ),
        (
            "http_trunc_1b_zstd_fixed",
            "zstd",
            false,
            0,
            &[0x28],
            CompareMode::Error,
            "Content-Encoding: zstd + 1B [0x28] 固定長・同期（4 環境すべてエラー拒否）",
        ),
        (
            "http_trunc_1b_zstd_chunked",
            "zstd",
            true,
            1,
            &[0x28],
            CompareMode::Error,
            "Content-Encoding: zstd + 1B [0x28] chunked・ストリーム（4 環境すべてエラー拒否）",
        ),
    ];
    for (name, ce, chunked, delivery_mode, body, mode, desc) in trunc_1b_cases {
        let verifier = if mode == CompareMode::Changed {
            verify_trunc_1b_lenient_orig_strict_dotrs
        } else {
            verify_trunc_1b_all_error_strict_dotrs
        };
        reg.add_with_verifier(
            "System.IO.Compression",
            "Net.Http.DecompressHttpBody",
            name,
            mode,
            desc,
            |w| {
                w.write_str(ce);
                w.write_bool(chunked);
                w.write_u8(delivery_mode);
                w.write_bytes(body);
            },
            verifier,
        );
    }
}

fn verify_trunc_1b_lenient_orig_strict_dotrs(resp: &FourEnvResponses) -> Result<(), String> {
    verify_lenient_orig_strict_dotrs(resp, b"", "UnexpectedEof:")
}

fn verify_trunc_1b_all_error_strict_dotrs(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Original 応答が欠落しています"))?;
    crate::engine::expect_expected_error("csharp", orig)?;

    let mut baseline: Option<&[u8]> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} でした",
                out.status
            ));
        }
        let msg = core::str::from_utf8(&out.payload)
            .map_err(|_| format!("[{env}] エラーペイロードが妥当な UTF-8 ではありません"))?;
        if !msg.starts_with("UnexpectedEof:") {
            return Err(format!(
                "[{env}] 期待するエラー種別 (UnexpectedEof:) ではありません: {msg}"
            ));
        }
        if let Some(base) = baseline {
            if out.payload.as_slice() != base {
                return Err(format!(
                    "[{env}] dotrs 3 環境間でエラー応答が不一致です: {msg}"
                ));
            }
        } else {
            baseline = Some(out.payload.as_slice());
        }
    }
    Ok(())
}

fn verify_exact_empty_body(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Original 応答が欠落しています"))?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            let detail = String::from_utf8_lossy(&out.payload);
            return Err(format!(
                "[{env}] Status=0 (Ok) の空ボディを期待しましたが {:?} でした: {detail}",
                out.status
            ));
        }
        let mut r = PayloadReader::new(&out.payload);
        let body = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !body.is_empty() {
            return Err(format!(
                "[{env}] 空ボディ 0B を期待しましたが {}B でした",
                body.len()
            ));
        }
    }
    Ok(())
}

fn verify_all_bools_true_1(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_bools(resp, 1)
}

fn verify_all_bools_true_2(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_bools(resp, 2)
}

fn verify_all_bools_true_4(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_bools(resp, 4)
}

fn verify_all_bools_true_6(resp: &FourEnvResponses) -> Result<(), String> {
    verify_n_bools(resp, 6)
}

fn verify_n_bools(resp: &FourEnvResponses, count: usize) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        for i in 0..count {
            let v = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
            if !v {
                return Err(format!("[{env}] 検証項目[{i}] が false でした"));
            }
        }
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    }
    Ok(())
}
