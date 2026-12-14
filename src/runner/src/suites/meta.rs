use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

/// ステップ 3 の基盤スモークテスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        "_Meta",
        "_Meta.ServerInfo",
        "server_info_4env",
        CompareMode::OsSpecific,
        "引数なし（4環境それぞれの識別子とOS名を確認）",
        |_| {},
        verify_server_info,
    );

    reg.add(
        "_Meta",
        "_Meta.EchoRawBytes",
        "empty_bytes",
        CompareMode::Exact,
        "空バイト列 (0 bytes)",
        |w| w.write_bytes(&[]),
    );

    let mut all_256 = Vec::with_capacity(256);
    for b in 0u16..=255u16 {
        all_256.push(b as u8);
    }
    reg.add(
        "_Meta",
        "_Meta.EchoRawBytes",
        "all_256_byte_values",
        CompareMode::Exact,
        "0x00..=0xFF 全256バイト値",
        |w| w.write_bytes(&all_256),
    );

    let ctrl_bytes: &[u8] = b"\r\n\n\r\x00\x1a\x04\xff\xfe\r\n";
    reg.add(
        "_Meta",
        "_Meta.EchoRawBytes",
        "newlines_and_control_bytes",
        CompareMode::Exact,
        "CR/LF/NUL/Ctrl+Z/Ctrl+D 制御バイト境界",
        |w| w.write_bytes(ctrl_bytes),
    );

    let mut large_64k = Vec::with_capacity(65_536);
    for idx in 0usize..65_536usize {
        let v = ((idx.wrapping_mul(131)).wrapping_add(idx >> 8) & 0xFF) as u8;
        large_64k.push(v);
    }
    reg.add(
        "_Meta",
        "_Meta.EchoRawBytes",
        "large_64kb_binary_chunk",
        CompareMode::Exact,
        "65536 bytes (64 KiB) バイナリ塊",
        |w| w.write_bytes(&large_64k),
    );

    reg.add(
        "_Meta",
        "_Meta.EchoPrimitives",
        "boundaries_min_multilingual",
        CompareMode::Exact,
        "bool=true, 最小値境界, 日本語・絵文字UTF-8, i32配列",
        |w| {
            w.write_bool(true);
            w.write_u8(0);
            w.write_i32(i32::MIN);
            w.write_u32(0);
            w.write_i64(i64::MIN);
            w.write_u64(0);
            w.write_i128(i128::MIN);
            w.write_f64(-12345.6789);
            w.write_str("適合テスト🚀日本語CRLF\r\nOK");
            w.write_i32_array(&[i32::MIN, -1, 0, 1, i32::MAX]);
        },
    );

    reg.add(
        "_Meta",
        "_Meta.EchoPrimitives",
        "boundaries_max_empty",
        CompareMode::Exact,
        "bool=false, 最大値境界, 空文字列, 空配列",
        |w| {
            w.write_bool(false);
            w.write_u8(u8::MAX);
            w.write_i32(i32::MAX);
            w.write_u32(u32::MAX);
            w.write_i64(i64::MAX);
            w.write_u64(u64::MAX);
            w.write_i128(i128::MAX);
            w.write_f64(0.0);
            w.write_str("");
            w.write_i32_array(&[]);
        },
    );

    for case_id in 0u32..200u32 {
        let len = ((case_id as usize).wrapping_mul(37) % 513).saturating_add(16);
        let mut payload = Vec::with_capacity(len);
        for j in 0..len {
            payload.push((((case_id as usize).wrapping_add(j.wrapping_mul(17))) & 0xFF) as u8);
        }
        reg.add(
            "_Meta",
            "_Meta.ParallelStress",
            format!("stress_ok_{case_id:03}"),
            CompareMode::Exact,
            format!("case_id={case_id}, payload={len} bytes, expect_error=false"),
            |w| {
                w.write_u32(case_id);
                w.write_bytes(&payload);
                w.write_bool(false);
            },
        );
    }

    for err_idx in 0u32..40u32 {
        let case_id = 1000u32.saturating_add(err_idx);
        reg.add(
            "_Meta",
            "_Meta.ParallelStress",
            format!("stress_err_{err_idx:02}"),
            CompareMode::Error,
            format!("case_id={case_id}, expect_error=true"),
            |w| {
                w.write_u32(case_id);
                w.write_bytes(b"stress-error");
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
    check_server_tuple("csharp", orig, "csharp", "windows")?;
    check_server_tuple("dotrs-win", &resp.win, "dotrs-win", "windows")?;
    check_server_tuple("dotrs-glibc", &resp.glibc, "dotrs-glibc", "linux")?;
    check_server_tuple("dotrs-musl", &resp.musl, "dotrs-musl", "linux")?;
    Ok(())
}

fn check_server_tuple(
    env: &str,
    res: &Result<RpcOutcome, String>,
    expected_id: &str,
    expected_os: &str,
) -> Result<(), String> {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
    };
    if out.status != RpcStatus::Ok {
        return Err(format!("[{env}] ステータス不正: {:?}", out.status));
    }
    let mut reader = PayloadReader::new(&out.payload);
    let sid = reader
        .read_str()
        .map_err(|e| format!("[{env}] server_id デコード失敗: {e}"))?;
    let os = reader
        .read_str()
        .map_err(|e| format!("[{env}] os_name デコード失敗: {e}"))?;
    let proto_ver = reader
        .read_u32()
        .map_err(|e| format!("[{env}] proto_ver デコード失敗: {e}"))?;
    reader
        .ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト検出: {e}"))?;

    if sid != expected_id {
        return Err(format!(
            "[{env}] server_id 不一致: actual={sid}, expected={expected_id}"
        ));
    }
    if os != expected_os {
        return Err(format!(
            "[{env}] os_name 不一致: actual={os}, expected={expected_os}"
        ));
    }
    if proto_ver != 1 {
        return Err(format!("[{env}] proto_ver 不一致: actual={proto_ver}"));
    }
    Ok(())
}
