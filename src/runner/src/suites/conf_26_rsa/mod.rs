mod part1_keys_and_params;
mod part2_signatures;
mod part3_encryption;
mod test_keys;

use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Convert;
use dotrs::System::Numerics::BigInteger;

use crate::engine::SuiteRegistry;

pub(super) const NS: &str = "System.Security.Cryptography";

/// v1.3 ユニット `conf_26`（RSA 4 環境適合テスト）を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1_keys_and_params::register(reg);
    part2_signatures::register(reg);
    part3_encryption::register(reg);
}

pub(super) fn hex_bytes(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => Vec::new(),
    }
}

pub(super) fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = i
                .wrapping_mul(31)
                .wrapping_add((seed as usize).wrapping_mul(17));
            (v & 0xFF) as u8
        })
        .collect()
}

/// SPKI DER から `(modulus, exponent)` を取り出します（検証用テストブロック生成専用）。
pub(super) fn extract_rsa_pub_from_spki(spki: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut pos = 0usize;
    let (_, body_start, body_end) = read_der_tlv(spki, pos)?;
    pos = body_start;
    let (alg_tag, _, alg_end) = read_der_tlv(spki, pos)?;
    if alg_tag != 0x30 || alg_end > body_end {
        return None;
    }
    let (bs_tag, bs_start, bs_end) = read_der_tlv(spki, alg_end)?;
    if bs_tag != 0x03 || bs_end != body_end || spki.get(bs_start).copied() != Some(0x00) {
        return None;
    }
    let pkcs1 = spki.get(bs_start.saturating_add(1)..bs_end)?;
    let (p_tag, p_start, p_end) = read_der_tlv(pkcs1, 0)?;
    if p_tag != 0x30 || p_end != pkcs1.len() {
        return None;
    }
    let (n_tag, n_start, n_end) = read_der_tlv(pkcs1, p_start)?;
    let (e_tag, e_start, e_end) = read_der_tlv(pkcs1, n_end)?;
    if n_tag != 0x02 || e_tag != 0x02 || e_end != p_end {
        return None;
    }
    let n_raw = trim_der_uint(pkcs1.get(n_start..n_end)?);
    let e_raw = trim_der_uint(pkcs1.get(e_start..e_end)?);
    Some((n_raw.to_vec(), e_raw.to_vec()))
}

fn trim_der_uint(bytes: &[u8]) -> &[u8] {
    if bytes.first().copied() == Some(0x00) && bytes.len() > 1 {
        bytes.get(1..).unwrap_or(bytes)
    } else {
        bytes
    }
}

fn read_der_tlv(buf: &[u8], start: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(start)?;
    let len0 = *buf.get(start.saturating_add(1))?;
    if (len0 & 0x80) == 0 {
        let len = len0 as usize;
        let v_start = start.saturating_add(2);
        let v_end = v_start.checked_add(len)?;
        return Some((tag, v_start, v_end));
    }
    let n_bytes = (len0 & 0x7F) as usize;
    let l_start = start.saturating_add(2);
    let l_end = l_start.checked_add(n_bytes)?;
    let len_slice = buf.get(l_start..l_end)?;
    let mut len = 0usize;
    for &b in len_slice {
        len = len.checked_mul(256)?.checked_add(b as usize)?;
    }
    let v_end = l_end.checked_add(len)?;
    Some((tag, l_end, v_end))
}

/// 公開鍵で生ブロック `em^e mod n` を計算します（不正パディング暗号文生成用）。
pub(super) fn raw_rsa_encrypt_em(spki: &[u8], em: &[u8]) -> Option<Vec<u8>> {
    let (n_be, e_be) = extract_rsa_pub_from_spki(spki)?;
    let k = n_be.len();
    let m = BigInteger::from_bytes_be(em, true);
    let e = BigInteger::from_bytes_be(&e_be, true);
    let n = BigInteger::from_bytes_be(&n_be, true);
    let c = BigInteger::mod_pow(&m, &e, &n).ok()?;
    let raw = c.to_bytes_be(true);
    if raw.len() > k {
        return None;
    }
    let mut out = vec![0u8; k];
    let offset = k.saturating_sub(raw.len());
    if let Some(dst) = out.get_mut(offset..) {
        dst.copy_from_slice(&raw);
    }
    Some(out)
}
