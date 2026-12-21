use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

/// Suite 00 (_Meta): 通信基盤疎通・全バイト往復・128 KiB・16 並列 200 リクエスト多重化負荷テストです。
pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        "System.IO.Compression",
        "_Meta.ServerInfo",
        "server_info_4env",
        CompareMode::OsSpecific,
        "4 環境のサーバー識別子と OS 種別を検証",
        |_| {},
        verify_server_info,
    );

    reg.add(
        "System.IO.Compression",
        "Compression._Meta.EchoRawBytes",
        "empty_0b",
        CompareMode::Exact,
        "空バイト列 (0 bytes)",
        |w| w.write_bytes(&[]),
    );

    let mut all_256 = Vec::with_capacity(256);
    for b in 0u16..=255u16 {
        all_256.push(b as u8);
    }
    reg.add(
        "System.IO.Compression",
        "Compression._Meta.EchoRawBytes",
        "all_256_bytes",
        CompareMode::Exact,
        "0x00..=0xFF 全 256 種生バイト",
        |w| w.write_bytes(&all_256),
    );

    let mut large_128k = Vec::with_capacity(131_072);
    for i in 0usize..131_072usize {
        large_128k.push(((i.wrapping_mul(131)).wrapping_add(i >> 8) & 0xFF) as u8);
    }
    reg.add(
        "System.IO.Compression",
        "Compression._Meta.EchoRawBytes",
        "payload_128kb",
        CompareMode::Exact,
        "131,072 bytes (128 KiB) バイナリ往復",
        |w| w.write_bytes(&large_128k),
    );

    reg.add(
        "System.IO.Compression",
        "Compression._Meta.EchoPrimitives",
        "boundaries_and_utf8",
        CompareMode::Exact,
        "bool/整数最小最大/f64/日本語絵文字 UTF-8/i32 配列",
        |w| {
            w.write_bool(true);
            w.write_u8(u8::MAX);
            w.write_i32(i32::MIN);
            w.write_u32(u32::MAX);
            w.write_i64(i64::MIN);
            w.write_u64(u64::MAX);
            w.write_i128(i128::MIN);
            w.write_f64(-9876.54321);
            w.write_str("適合検証🚀日本語CRLF\r\nOK");
            w.write_i32_array(&[i32::MIN, -1, 0, 1, i32::MAX]);
        },
    );

    for case_id in 0u32..200u32 {
        let len = ((case_id as usize).wrapping_mul(41) % 769).saturating_add(16);
        let mut payload = Vec::with_capacity(len);
        for j in 0..len {
            payload.push((((case_id as usize).wrapping_add(j.wrapping_mul(29))) & 0xFF) as u8);
        }
        reg.add(
            "System.IO.Compression",
            "Compression._Meta.ParallelStress",
            format!("parallel_stress_{case_id:03}"),
            CompareMode::Exact,
            format!("case_id={case_id}, payload={len}B"),
            |w| {
                w.write_u32(case_id);
                w.write_bytes(&payload);
                w.write_bool(false);
            },
        );
    }

    for err_id in 0u32..16u32 {
        let case_id = 5000u32.saturating_add(err_id);
        reg.add(
            "System.IO.Compression",
            "Compression._Meta.ParallelStress",
            format!("parallel_stress_err_{err_id:02}"),
            CompareMode::Error,
            format!("case_id={case_id}, expect_error=true"),
            |w| {
                w.write_u32(case_id);
                w.write_bytes(b"err-probe");
                w.write_bool(true);
            },
        );
    }
}

fn verify_server_info(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    check_info("csharp", orig, "csharp", "windows")?;
    check_info("dotrs-win", &resp.win, "dotrs-win", "windows")?;
    check_info("dotrs-glibc", &resp.glibc, "dotrs-glibc", "linux")?;
    check_info("dotrs-musl", &resp.musl, "dotrs-musl", "linux")?;
    Ok(())
}

fn check_info(
    env: &str,
    res: &Result<RpcOutcome, String>,
    expected_id: &str,
    expected_os: &str,
) -> Result<(), String> {
    let out = res
        .as_ref()
        .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
    if out.status != RpcStatus::Ok {
        return Err(format!("[{env}] ステータス不正: {:?}", out.status));
    }
    let mut r = PayloadReader::new(&out.payload);
    let sid = r.read_str().map_err(|e| format!("[{env}] sid: {e}"))?;
    let os = r.read_str().map_err(|e| format!("[{env}] os: {e}"))?;
    let ver = r.read_u32().map_err(|e| format!("[{env}] ver: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰: {e}"))?;
    if sid != expected_id || os != expected_os || ver != 1 {
        return Err(format!(
            "[{env}] 識別子不一致: ({sid}, {os}, {ver}) != ({expected_id}, {expected_os}, 1)"
        ));
    }
    Ok(())
}
