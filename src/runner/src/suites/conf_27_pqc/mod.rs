mod part1_mlkem;
mod part2_mldsa;
mod part3_mldsa_prehash;
mod part3b_mldsa_err;
mod part4_slhdsa;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Convert;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::SuiteRegistry;

pub(super) const NS: &str = "System.Security.Cryptography";

// NIST CSOR OID 本体 (2.16.840.1.101.3.4.*)
pub(super) const OID_MLKEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
pub(super) const OID_MLDSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
pub(super) const OID_SLH_SHA2_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15];

/// v1.3 ユニット `conf_27`（耐量子暗号 PQC 全 18 パラメータセット適合テスト）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1_mlkem::register(reg);
    part2_mldsa::register(reg);
    part3_mldsa_prehash::register(reg);
    part3b_mldsa_err::register(reg);
    part4_slhdsa::register(reg);
}

pub(super) fn hex_bytes(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => Vec::new(),
    }
}

pub(super) fn seq_bytes(start: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(start.wrapping_add(i as u8));
    }
    out
}

pub(super) fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = i
                .wrapping_mul(37)
                .wrapping_add((seed as usize).wrapping_mul(19));
            (v & 0xFF) as u8
        })
        .collect()
}

pub(super) fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
        return;
    }
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|&&b| b == 0).count();
    if let Some(minimal) = be.get(skip..) {
        out.push(0x80 | (minimal.len() as u8));
        out.extend_from_slice(minimal);
    }
}

pub(super) fn build_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len().saturating_add(6));
    out.push(tag);
    push_der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// `AlgorithmIdentifier` に禁止された明示 `NULL` (`05 00`) を付与した SPKI DER を構築します。
pub(super) fn build_spki_with_null_param(oid_body: &[u8], raw_pk: &[u8]) -> Vec<u8> {
    let mut alg_inner = build_tlv(0x06, oid_body);
    alg_inner.push(0x05);
    alg_inner.push(0x00);
    let alg_seq = build_tlv(0x30, &alg_inner);

    let mut bs_body = Vec::with_capacity(raw_pk.len().saturating_add(1));
    bs_body.push(0x00);
    bs_body.extend_from_slice(raw_pk);
    let bs = build_tlv(0x03, &bs_body);

    let mut seq_body = Vec::with_capacity(alg_seq.len().saturating_add(bs.len()));
    seq_body.extend_from_slice(&alg_seq);
    seq_body.extend_from_slice(&bs);
    build_tlv(0x30, &seq_body)
}

/// `AlgorithmIdentifier` に禁止された明示 `NULL` (`05 00`) を付与した PKCS#8 DER を構築します。
pub(super) fn build_pkcs8_with_null_param(oid_body: &[u8], priv_octets: &[u8]) -> Vec<u8> {
    let ver = [0x02u8, 0x01, 0x00];
    let mut alg_inner = build_tlv(0x06, oid_body);
    alg_inner.push(0x05);
    alg_inner.push(0x00);
    let alg_seq = build_tlv(0x30, &alg_inner);
    let priv_tlv = build_tlv(0x04, priv_octets);

    let mut seq_body = Vec::with_capacity(
        ver.len()
            .saturating_add(alg_seq.len())
            .saturating_add(priv_tlv.len()),
    );
    seq_body.extend_from_slice(&ver);
    seq_body.extend_from_slice(&alg_seq);
    seq_body.extend_from_slice(&priv_tlv);
    build_tlv(0x30, &seq_body)
}

/// PKCS#8 v2 (`OneAsymmetricKey`, version=1) に不整合な公開鍵 `[1]` を付与した DER を構築します。
pub(super) fn build_pkcs8_v2_mismatched_pub(
    oid_body: &[u8],
    priv_octets: &[u8],
    wrong_pk: &[u8],
) -> Vec<u8> {
    let ver = [0x02u8, 0x01, 0x01];
    let alg_seq = build_tlv(0x30, &build_tlv(0x06, oid_body));
    let priv_tlv = build_tlv(0x04, priv_octets);
    let mut pub_bs = Vec::with_capacity(wrong_pk.len().saturating_add(1));
    pub_bs.push(0x00);
    pub_bs.extend_from_slice(wrong_pk);
    let pub_ctx1 = build_tlv(0x81, &pub_bs);

    let mut body = Vec::new();
    body.extend_from_slice(&ver);
    body.extend_from_slice(&alg_seq);
    body.extend_from_slice(&priv_tlv);
    body.extend_from_slice(&pub_ctx1);
    build_tlv(0x30, &body)
}

pub(super) fn expect_ok_outcome<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    let out = res
        .as_ref()
        .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
    if out.status != RpcStatus::Ok {
        let detail = String::from_utf8_lossy(&out.payload);
        return Err(format!(
            "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
            out.status
        ));
    }
    Ok(out)
}

pub(super) fn expect_err_outcome(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<(), String> {
    let out = res
        .as_ref()
        .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
    if out.status != RpcStatus::ExpectedError {
        return Err(format!(
            "[{env}] Status=1 (ExpectedError) を期待しましたが {:?} ({}B) でした",
            out.status,
            out.payload.len()
        ));
    }
    Ok(())
}

pub(super) fn read_single_bool(env: &str, out: &RpcOutcome) -> Result<bool, String> {
    let mut r = PayloadReader::new(&out.payload);
    let v = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    Ok(v)
}

pub(super) fn read_single_bytes(env: &str, out: &RpcOutcome) -> Result<Vec<u8>, String> {
    let mut r = PayloadReader::new(&out.payload);
    let v = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?.to_vec();
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    Ok(v)
}

pub(super) fn verify_all_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    verify_all_bool(resp, true)
}

pub(super) fn verify_all_bool_false(resp: &FourEnvResponses) -> Result<(), String> {
    verify_all_bool(resp, false)
}

fn verify_all_bool(resp: &FourEnvResponses, expected: bool) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let got = read_single_bool(env, expect_ok_outcome(env, res)?)?;
        if got != expected {
            return Err(format!(
                "[{env}] bool 不一致: actual={got}, expected={expected}"
            ));
        }
    }
    Ok(())
}

/// `dotrs` 3 環境の正常応答ペイロードが 1 ビット完全一致することを検証してスライスを返します。
pub(super) fn expect_dotrs_3env_identical<'a>(
    resp: &'a FourEnvResponses,
) -> Result<&'a [u8], String> {
    let w = expect_ok_outcome("dotrs-win", &resp.win)?;
    let g = expect_ok_outcome("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_outcome("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload || m.payload != w.payload {
        return Err(String::from("dotrs 3 環境間で出力ペイロードが一致しません"));
    }
    Ok(&w.payload)
}

/// C# 側が未対応 (`ExpectedError`) かつ `dotrs` 3 環境すべてが `ExpectedError` であることを検証します。
pub(super) fn verify_changed_all_err(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    expect_err_outcome("csharp", orig)?;
    expect_err_outcome("dotrs-win", &resp.win)?;
    expect_err_outcome("dotrs-glibc", &resp.glibc)?;
    expect_err_outcome("dotrs-musl", &resp.musl)?;
    Ok(())
}

/// `SlhDsa` 正常系：C# が `PlatformNotSupportedException`（または対応環境では同一 `Ok`）を返し、
/// `dotrs` 3 環境が 1 ビット完全一致することを検証してペイロードを返します。
pub(super) fn expect_slh_ok_payload<'a>(resp: &'a FourEnvResponses) -> Result<&'a [u8], String> {
    let dotrs_payload = expect_dotrs_3env_identical(resp)?;
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = orig
        .as_ref()
        .map_err(|e| format!("[csharp] 通信エラー: {e}"))?;
    match o_out.status {
        RpcStatus::ExpectedError => {
            if o_out.payload != b"PlatformNotSupportedException"
                && o_out.payload != b"SeedDerivationNotInDotNet11"
                && o_out.payload != b"DeterministicSignNotInDotNet11"
                && o_out.payload != b"InternalSignNotInDotNet11"
                && o_out.payload != b"SeedApiNotInDotNet11"
            {
                let detail = String::from_utf8_lossy(&o_out.payload);
                return Err(format!(
                    "[csharp] PlatformNotSupportedException を期待しましたが {detail} でした"
                ));
            }
        }
        RpcStatus::Ok => {
            if o_out.payload != dotrs_payload {
                return Err(String::from("[csharp] 対応時の出力が dotrs と一致しません"));
            }
        }
        RpcStatus::Fatal => {
            let detail = String::from_utf8_lossy(&o_out.payload);
            return Err(format!("[csharp] Fatal: {detail}"));
        }
    }
    Ok(dotrs_payload)
}
