use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

pub(super) const NS: &str = "System.Security.Cryptography";

pub(super) const P256_ORDER_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

pub(super) const P256_G_X: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];

pub(super) const P256_G_Y: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

pub(super) const P256_RFC6979_SK: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
];

pub(super) const P256_RFC6979_QX: [u8; 32] = [
    0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
    0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
];

pub(super) const P256_RFC6979_QY: [u8; 32] = [
    0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
    0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];

pub(super) const P256_RFC6979_R: [u8; 32] = [
    0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
    0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
];

pub(super) const P256_RFC6979_S_HIGH: [u8; 32] = [
    0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
    0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
];

pub(super) const P256_RFC6979_S_LOW: [u8; 32] = [
    0x08, 0x34, 0xe3, 0x6a, 0xd2, 0x9a, 0x83, 0xbf, 0x2b, 0xc9, 0x38, 0x5e, 0x49, 0x1d, 0x60, 0x99,
    0xc8, 0xfd, 0xf9, 0xd1, 0xed, 0x67, 0xaa, 0x7e, 0xa5, 0xf5, 0x1f, 0x93, 0x78, 0x28, 0x57, 0xa9,
];

pub(super) const SECP256K1_ORDER_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

pub(super) const SECP256K1_G_X: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

pub(super) const SECP256K1_G_Y: [u8; 32] = [
    0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
    0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
];

// ASN.1 OID タグ+長+値
pub(super) const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub(super) const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub(super) const OID_SECP256K1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
pub(super) const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
pub(super) const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
pub(super) const OID_X25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x6e];
pub(super) const OID_RSA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];

pub(super) fn sec1_uncompressed(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(65);
    out.push(0x04);
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    out
}

pub(super) fn sec1_compressed(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let parity = y.get(31).copied().unwrap_or(0) & 1;
    let mut out = Vec::with_capacity(33);
    out.push(if parity == 0 { 0x02 } else { 0x03 });
    out.extend_from_slice(x);
    out
}

pub(super) fn concat_64(a: &[u8; 32], b: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

pub(super) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

pub(super) fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let mut idx = 0usize;
    while idx + 1 < bytes.len() && bytes.get(idx).copied() == Some(0) {
        idx += 1;
    }
    let trimmed = bytes.get(idx..).unwrap_or(&[0]);
    let needs_pad = trimmed.first().copied().unwrap_or(0) >= 0x80;
    let mut body = Vec::with_capacity(trimmed.len() + if needs_pad { 1 } else { 0 });
    if needs_pad {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

pub(super) fn der_ecdsa_sig(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut inner = der_integer_positive(r);
    inner.extend_from_slice(&der_integer_positive(s));
    der_tlv(0x30, &inner)
}

pub(super) fn der_ec_sec1_private(
    secret: &[u8; 32],
    curve_oid: Option<&[u8]>,
    pub_sec1: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend_from_slice(&der_tlv(0x04, secret));
    if let Some(oid) = curve_oid {
        body.extend_from_slice(&der_tlv(0xa0, oid));
    }
    if let Some(pk) = pub_sec1 {
        let mut bit_str = Vec::with_capacity(1 + pk.len());
        bit_str.push(0x00);
        bit_str.extend_from_slice(pk);
        body.extend_from_slice(&der_tlv(0xa1, &der_tlv(0x03, &bit_str)));
    }
    der_tlv(0x30, &body)
}

pub(super) fn der_ec_pkcs8(
    curve_oid: &[u8],
    inner_sec1: &[u8],
    v2_pub_sec1: Option<&[u8]>,
) -> Vec<u8> {
    let mut alg_id_body = Vec::from(OID_EC_PUBLIC_KEY);
    alg_id_body.extend_from_slice(curve_oid);
    let alg_id = der_tlv(0x30, &alg_id_body);

    let version = if v2_pub_sec1.is_some() { 1u8 } else { 0u8 };
    let mut body = vec![0x02, 0x01, version];
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&der_tlv(0x04, inner_sec1));
    if let Some(pk) = v2_pub_sec1 {
        let mut bit_str = Vec::with_capacity(1 + pk.len());
        bit_str.push(0x00);
        bit_str.extend_from_slice(pk);
        body.extend_from_slice(&der_tlv(0x81, &bit_str));
    }
    der_tlv(0x30, &body)
}

pub(super) fn der_ec_spki(curve_oid: &[u8], pub_sec1: &[u8]) -> Vec<u8> {
    let mut alg_id_body = Vec::from(OID_EC_PUBLIC_KEY);
    alg_id_body.extend_from_slice(curve_oid);
    let mut body = der_tlv(0x30, &alg_id_body);
    let mut bit_str = Vec::with_capacity(1 + pub_sec1.len());
    bit_str.push(0x00);
    bit_str.extend_from_slice(pub_sec1);
    body.extend_from_slice(&der_tlv(0x03, &bit_str));
    der_tlv(0x30, &body)
}

pub(super) fn der_curve25519_pkcs8(
    alg_oid: &[u8],
    key32: &[u8; 32],
    with_null_param: bool,
    v2_pub32: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut alg_id_body = Vec::from(alg_oid);
    if with_null_param {
        alg_id_body.extend_from_slice(&[0x05, 0x00]);
    }
    let alg_id = der_tlv(0x30, &alg_id_body);
    let inner_oct = der_tlv(0x04, key32);
    let version = if v2_pub32.is_some() { 1u8 } else { 0u8 };
    let mut body = vec![0x02, 0x01, version];
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&der_tlv(0x04, &inner_oct));
    if let Some(pk) = v2_pub32 {
        let mut bit_str = Vec::with_capacity(33);
        bit_str.push(0x00);
        bit_str.extend_from_slice(pk);
        body.extend_from_slice(&der_tlv(0x81, &bit_str));
    }
    der_tlv(0x30, &body)
}

pub(super) fn der_curve25519_spki(
    alg_oid: &[u8],
    pub32: &[u8; 32],
    with_null_param: bool,
    unused_bits: u8,
) -> Vec<u8> {
    let mut alg_id_body = Vec::from(alg_oid);
    if with_null_param {
        alg_id_body.extend_from_slice(&[0x05, 0x00]);
    }
    let mut body = der_tlv(0x30, &alg_id_body);
    let mut bit_str = Vec::with_capacity(33);
    bit_str.push(unused_bits);
    bit_str.extend_from_slice(pub32);
    body.extend_from_slice(&der_tlv(0x03, &bit_str));
    der_tlv(0x30, &body)
}

pub(super) fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::from(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut offset = 0usize;
    while offset < padded.len() {
        let mut w = [0u32; 64];
        for i in 0usize..16usize {
            let base = offset.saturating_add(i.saturating_mul(4));
            let b0 = padded.get(base).copied().unwrap_or(0);
            let b1 = padded.get(base.saturating_add(1)).copied().unwrap_or(0);
            let b2 = padded.get(base.saturating_add(2)).copied().unwrap_or(0);
            let b3 = padded.get(base.saturating_add(3)).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes([b0, b1, b2, b3]);
            }
        }
        for i in 16usize..64usize {
            let w15 = w.get(i - 15).copied().unwrap_or(0);
            let w2 = w.get(i - 2).copied().unwrap_or(0);
            let w16 = w.get(i - 16).copied().unwrap_or(0);
            let w7 = w.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let mut a = h.first().copied().unwrap_or(0);
        let mut b = h.get(1).copied().unwrap_or(0);
        let mut c = h.get(2).copied().unwrap_or(0);
        let mut d = h.get(3).copied().unwrap_or(0);
        let mut e = h.get(4).copied().unwrap_or(0);
        let mut f = h.get(5).copied().unwrap_or(0);
        let mut g = h.get(6).copied().unwrap_or(0);
        let mut hh = h.get(7).copied().unwrap_or(0);

        for i in 0usize..64usize {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let ki = K.get(i).copied().unwrap_or(0);
            let wi = w.get(i).copied().unwrap_or(0);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let vals = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(vals.iter()) {
            *slot = slot.wrapping_add(*delta);
        }
        offset = offset.saturating_add(64);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let bytes = word.to_be_bytes();
        let base = i.saturating_mul(4);
        for (j, byte) in bytes.iter().enumerate() {
            if let Some(slot) = out.get_mut(base.saturating_add(j)) {
                *slot = *byte;
            }
        }
    }
    out
}

pub(super) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let has_b1 = i + 1 < input.len();
        let has_b2 = i + 2 < input.len();
        let b1 = input.get(i + 1).copied().unwrap_or(0);
        let b2 = input.get(i + 2).copied().unwrap_or(0);

        let c0 = (b0 >> 2) as usize;
        let c1 = (((b0 & 0x03) << 4) | (b1 >> 4)) as usize;
        let c2 = (((b1 & 0x0f) << 2) | (b2 >> 6)) as usize;
        let c3 = (b2 & 0x3f) as usize;

        out.push(TABLE.get(c0).copied().unwrap_or(b'A') as char);
        out.push(TABLE.get(c1).copied().unwrap_or(b'A') as char);
        if has_b1 {
            out.push(TABLE.get(c2).copied().unwrap_or(b'A') as char);
        } else {
            out.push('=');
        }
        if has_b2 {
            out.push(TABLE.get(c3).copied().unwrap_or(b'A') as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub(super) fn build_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    let mut idx = 0usize;
    let bytes = b64.as_bytes();
    while idx < bytes.len() {
        let end = (idx + 64).min(bytes.len());
        if let Some(chunk) = bytes.get(idx..end) {
            if let Ok(line) = core::str::from_utf8(chunk) {
                out.push_str(line);
                out.push('\n');
            }
        }
        idx = end;
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(super) fn write_dotrs_ext_args(
    w: &mut PayloadWriter,
    op: &str,
    b1: &[u8],
    b2: &[u8],
    b3: &[u8],
) {
    w.write_str(op);
    w.write_bytes(b1);
    w.write_bytes(b2);
    w.write_bytes(b3);
}

pub(super) fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => Err(format!(
            "[{env}] Status=0 を期待しましたが {:?} ({}) でした",
            o.status,
            String::from_utf8_lossy(&o.payload)
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn verify_dotrs_3env_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if g.payload != w.payload {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win とペイロードが不一致です",
        ));
    }
    if m.payload != w.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-win とペイロードが不一致です",
        ));
    }
    Ok(())
}

pub(super) fn verify_dotrs_bool_true(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from(
            "dotrs 内部アサーションフラグが false を返しました",
        ));
    }
    Ok(())
}

pub(super) fn verify_dotrs_bool_and_32b(resp: &FourEnvResponses) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool()?;
    let bytes = r.read_bytes()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from(
            "dotrs 内部アサーションフラグが false を返しました",
        ));
    }
    if bytes.len() != 32 {
        return Err(format!(
            "32 バイト出力を期待しましたが {} bytes でした",
            bytes.len()
        ));
    }
    Ok(())
}

pub(super) fn verify_dotrs_error_kind(
    resp: &FourEnvResponses,
    expected_kind: &str,
) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = match res {
            Ok(o) => o,
            Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
        };
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] ExpectedError ({expected_kind}) を期待しましたが {:?} でした",
                out.status
            ));
        }
        let actual = core::str::from_utf8(&out.payload).unwrap_or("");
        if actual != expected_kind {
            return Err(format!(
                "[{env}] CryptoErrorKind 不一致: actual={actual}, expected={expected_kind}"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_dotrs_ok_bytes_match(
    resp: &FourEnvResponses,
    expected_bool_first: bool,
    expected_b1: &[u8],
    expected_b2: Option<&[u8]>,
) -> Result<(), String> {
    verify_dotrs_3env_ok(resp)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let mut r = PayloadReader::new(&w.payload);
    if expected_bool_first {
        let ok = r.read_bool()?;
        if !ok {
            return Err(String::from(
                "dotrs 内部アサーションフラグが false を返しました",
            ));
        }
    }
    let actual_b1 = r.read_bytes()?;
    if actual_b1 != expected_b1 {
        return Err(format!(
            "第 1 バイト列が仕様期待値と一致しません (actual={}B, expected={}B)",
            actual_b1.len(),
            expected_b1.len()
        ));
    }
    if let Some(exp2) = expected_b2 {
        let actual_b2 = r.read_bytes()?;
        if actual_b2 != exp2 {
            return Err(format!(
                "第 2 バイト列が仕様期待値と一致しません (actual={}B, expected={}B)",
                actual_b2.len(),
                exp2.len()
            ));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub(super) fn verify_four_env_exact_expected(
    resp: &FourEnvResponses,
    expected_payload: &[u8],
) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("Original 応答が欠落しています"))?;
    let o = expect_ok("csharp", orig)?;
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    for (env, out) in [
        ("csharp", o),
        ("dotrs-win", w),
        ("dotrs-glibc", g),
        ("dotrs-musl", m),
    ] {
        if out.payload != expected_payload {
            return Err(format!(
                "[{env}] 期待ペイロード不一致 (actual={}B, expected={}B)",
                out.payload.len(),
                expected_payload.len()
            ));
        }
    }
    Ok(())
}
