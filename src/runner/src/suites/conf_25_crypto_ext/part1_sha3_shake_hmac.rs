use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry, VerifyFn};

use super::{
    NS, decode_hex, expect_ok_outcome, make_pattern, make_seq, read_flagged_bytes,
    read_flagged_bytes_array,
};

const ALG_SHA3_256: u8 = 0;
const ALG_SHA3_384: u8 = 1;
const ALG_SHA3_512: u8 = 2;
const ALG_SHAKE128: u8 = 0;
const ALG_SHAKE256: u8 = 1;

fn verify_capabilities(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] Capabilities 応答欠落"))?;
    let o_out = expect_ok_outcome("csharp", orig)?;
    let mut or = PayloadReader::new(&o_out.payload);
    let mut caps = Vec::with_capacity(8);
    for _ in 0..8 {
        caps.push(or.read_bool().map_err(|e| format!("[csharp] {e}"))?);
    }
    or.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        for _ in 0..8 {
            let v = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
            if !v {
                return Err(format!(
                    "[{env}] SHA-3/SHAKE/HMAC-SHA3 が false を返しました"
                ));
            }
        }
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    }
    Ok(())
}

fn verify_flagged_bytes_with_kat(
    resp: &FourEnvResponses,
    expected_hex: Option<&str>,
    expected_len: usize,
) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_opt = read_flagged_bytes("csharp", expect_ok_outcome("csharp", orig)?)?;
    let w = read_flagged_bytes("dotrs-win", expect_ok_outcome("dotrs-win", &resp.win)?)?
        .ok_or_else(|| String::from("[dotrs-win] 非対応応答"))?;
    let g = read_flagged_bytes(
        "dotrs-glibc",
        expect_ok_outcome("dotrs-glibc", &resp.glibc)?,
    )?
    .ok_or_else(|| String::from("[dotrs-glibc] 非対応応答"))?;
    let m = read_flagged_bytes("dotrs-musl", expect_ok_outcome("dotrs-musl", &resp.musl)?)?
        .ok_or_else(|| String::from("[dotrs-musl] 非対応応答"))?;

    if g != w || m != w {
        return Err(String::from("dotrs 3 環境間で出力が一致しません"));
    }
    if w.len() != expected_len {
        return Err(format!(
            "出力長不一致: actual={}B, expected={}B",
            w.len(),
            expected_len
        ));
    }
    if let Some(hex) = expected_hex {
        let exp = decode_hex(hex).ok_or_else(|| format!("期待 Hex 不正: {hex}"))?;
        if w != exp {
            return Err(format!("NIST KAT 不一致 (len={})", w.len()));
        }
    }
    if let Some(o) = o_opt
        && o != w
    {
        return Err(format!(
            ".NET 11 と dotrs の出力が不一致 (dotrs={}B, csharp={}B)",
            w.len(),
            o.len()
        ));
    }
    Ok(())
}

fn verify_flagged_len<const LEN: usize>(resp: &FourEnvResponses) -> Result<(), String> {
    verify_flagged_bytes_with_kat(resp, None, LEN)
}

fn verify_flagged_array(resp: &FourEnvResponses, min_items: usize) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_opt = read_flagged_bytes_array("csharp", expect_ok_outcome("csharp", orig)?)?;
    let w = read_flagged_bytes_array("dotrs-win", expect_ok_outcome("dotrs-win", &resp.win)?)?
        .ok_or_else(|| String::from("[dotrs-win] 非対応応答"))?;
    let g = read_flagged_bytes_array(
        "dotrs-glibc",
        expect_ok_outcome("dotrs-glibc", &resp.glibc)?,
    )?
    .ok_or_else(|| String::from("[dotrs-glibc] 非対応応答"))?;
    let m = read_flagged_bytes_array("dotrs-musl", expect_ok_outcome("dotrs-musl", &resp.musl)?)?
        .ok_or_else(|| String::from("[dotrs-musl] 非対応応答"))?;
    if g != w || m != w || w.len() < min_items {
        return Err(String::from(
            "dotrs 3 環境間の配列出力不一致または要素数不足",
        ));
    }
    if let Some(o) = o_opt
        && o != w
    {
        return Err(String::from(".NET 11 と dotrs の配列出力が不一致"));
    }
    Ok(())
}

fn verify_flagged_hmac_verify_ok(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = expect_ok_outcome("csharp", orig)?;
    let mut or = PayloadReader::new(&o_out.payload);
    let _ = or.read_bool().map_err(|e| format!("[csharp] {e}"))?;
    or.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok_outcome(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok {
            return Err(format!("[{env}] HMAC-SHA3 verify が false を返しました"));
        }
    }
    Ok(())
}

fn verify_flagged_hmac_verify_err(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("[csharp] 応答欠落"))?;
    let o_out = orig
        .as_ref()
        .map_err(|e| format!("[csharp] 通信エラー: {e}"))?;
    if o_out.status == RpcStatus::Ok {
        let mut r = PayloadReader::new(&o_out.payload);
        let supported = r.read_bool().map_err(|e| format!("[csharp] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[csharp] {e}"))?;
        if supported {
            return Err(String::from("[csharp] 改ざんタグが Ok(true) になりました"));
        }
    } else if o_out.status != RpcStatus::ExpectedError {
        return Err(format!("[csharp] 予期しないステータス: {:?}", o_out.status));
    }
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res
            .as_ref()
            .map_err(|e| format!("[{env}] 通信エラー: {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] ExpectedError を期待しましたが {:?}",
                out.status
            ));
        }
    }
    Ok(())
}

pub(super) fn register(reg: &mut SuiteRegistry) {
    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Sha3.Capabilities",
        "sha3_capabilities_probe",
        CompareMode::OsSpecific,
        "ホスト .NET 11 の SHA-3/SHAKE/HMAC-SHA3 IsSupported 動的判定",
        |_| {},
        verify_capabilities,
    );

    register_sha3(reg);
    register_shake(reg);
    register_hmac_sha3(reg);
}

fn register_sha3(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Sha3.OneShot";
    let inc_id = "System.Security.Cryptography.Sha3.Incremental";

    // NIST FIPS 202 KAT（空・"abc"）
    let kats: [(&str, u8, &[u8], VerifyFn); 6] = [
        ("sha3_256_empty", ALG_SHA3_256, b"", |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
                32,
            )
        }),
        ("sha3_256_abc", ALG_SHA3_256, b"abc", |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
                32,
            )
        }),
        ("sha3_384_empty", ALG_SHA3_384, b"", |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some(
                    "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
                ),
                48,
            )
        }),
        ("sha3_384_abc", ALG_SHA3_384, b"abc", |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some(
                    "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
                ),
                48,
            )
        }),
        ("sha3_512_empty", ALG_SHA3_512, b"", |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some(
                    "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
                ),
                64,
            )
        }),
        ("sha3_512_abc", ALG_SHA3_512, b"abc", |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some(
                    "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
                ),
                64,
            )
        }),
    ];
    for &(name, alg, data, verifier) in &kats {
        reg.add_with_verifier(
            NS,
            one_id,
            name,
            CompareMode::Exact,
            format!("{name} (FIPS 202)"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(data);
            },
            verifier,
        );
    }

    // 各 rate 境界（71/72/73, 103/104/105, 135/136/137）とマルチブロック
    let boundary_lens = [1usize, 71, 72, 73, 103, 104, 105, 135, 136, 137, 272];
    for &(label, alg, verifier) in &[
        (
            "sha3_256",
            ALG_SHA3_256,
            verify_flagged_len::<32> as VerifyFn,
        ),
        ("sha3_384", ALG_SHA3_384, verify_flagged_len::<48>),
        ("sha3_512", ALG_SHA3_512, verify_flagged_len::<64>),
    ] {
        for &len in &boundary_lens {
            let payload = make_pattern(len, alg.wrapping_add(len as u8));
            reg.add_with_verifier(
                NS,
                one_id,
                format!("{label}_len_{len}b"),
                CompareMode::Exact,
                format!("{label} {len}B rate 境界"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(&payload);
                },
                verifier,
            );
        }
        reg.add_with_verifier(
            NS,
            inc_id,
            format!("{label}_incremental_split"),
            CompareMode::Exact,
            format!("{label} チャンク分割投入"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![
                    vec![0x11u8; 1],
                    Vec::new(),
                    vec![0x22u8; 71],
                    vec![0x33u8; 105],
                    vec![0x44u8; 137],
                ];
                w.write_bytes_array(&chunks);
                w.write_bool(false);
            },
            |r| verify_flagged_array(r, 1),
        );
        reg.add_with_verifier(
            NS,
            inc_id,
            format!("{label}_incremental_reset"),
            CompareMode::Exact,
            format!("{label} 分割+finalize_reset連続"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![
                    b"part-one-".to_vec(),
                    vec![0xAAu8; 136],
                    b"part-two-".to_vec(),
                    vec![0xBBu8; 72],
                ];
                w.write_bytes_array(&chunks);
                w.write_bool(true);
            },
            |r| verify_flagged_array(r, 2),
        );
    }
}

fn register_shake(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Shake.OneShot";
    let sq_id = "System.Security.Cryptography.Shake.StreamingSqueeze";
    let err_id = "System.Security.Cryptography.Shake.InvalidPostSqueeze";

    let kats: [(&str, u8, &[u8], u32, VerifyFn); 4] = [
        ("shake128_empty_32b", ALG_SHAKE128, b"", 32, |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
                32,
            )
        }),
        ("shake128_abc_32b", ALG_SHAKE128, b"abc", 32, |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
                32,
            )
        }),
        ("shake256_empty_64b", ALG_SHAKE256, b"", 64, |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some(
                    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
                ),
                64,
            )
        }),
        ("shake256_abc_64b", ALG_SHAKE256, b"abc", 64, |r| {
            verify_flagged_bytes_with_kat(
                r,
                Some(
                    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
                ),
                64,
            )
        }),
    ];
    for &(name, alg, data, out_len, verifier) in &kats {
        reg.add_with_verifier(
            NS,
            one_id,
            name,
            CompareMode::Exact,
            format!("{name} (FIPS 202)"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(data);
                w.write_u32(out_len);
            },
            verifier,
        );
    }

    for &(label, alg, in_lens) in &[
        ("shake128", ALG_SHAKE128, [167usize, 168, 169].as_slice()),
        ("shake256", ALG_SHAKE256, [135usize, 136, 137].as_slice()),
    ] {
        for &(out_len, verifier) in &[
            (0u32, verify_flagged_len::<0> as VerifyFn),
            (1, verify_flagged_len::<1>),
            (32, verify_flagged_len::<32>),
            (168, verify_flagged_len::<168>),
            (169, verify_flagged_len::<169>),
            (512, verify_flagged_len::<512>),
        ] {
            let msg = make_pattern(170, out_len as u8);
            reg.add_with_verifier(
                NS,
                one_id,
                format!("{label}_out_{out_len}b"),
                CompareMode::Exact,
                format!("{label} 出力長 {out_len}B"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(&msg);
                    w.write_u32(out_len);
                },
                verifier,
            );
        }
        for &in_len in in_lens {
            let msg = make_pattern(in_len, in_len as u8);
            reg.add_with_verifier(
                NS,
                one_id,
                format!("{label}_in_{in_len}b"),
                CompareMode::Exact,
                format!("{label} 入力 {in_len}B rate 境界"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(&msg);
                    w.write_u32(64);
                },
                |r| verify_flagged_bytes_with_kat(r, None, 64),
            );
        }
        reg.add_with_verifier(
            NS,
            sq_id,
            format!("{label}_streaming_multi_squeeze"),
            CompareMode::Exact,
            format!("{label} 分割吸収＋多段squeeze"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![vec![0x01u8; 3], vec![0x02u8; 167], vec![0x03u8; 50]];
                w.write_bytes_array(&chunks);
                let seg_lens: [u32; 7] = [0, 1, 3, 37, 136, 168, 169];
                w.write_u32(seg_lens.len() as u32);
                for &n in &seg_lens {
                    w.write_u32(n);
                }
            },
            |r| verify_flagged_array(r, 7),
        );
        reg.add(
            NS,
            err_id,
            format!("{label}_reject_post_squeeze_update"),
            CompareMode::Error,
            format!("{label} squeeze 後の追加入力拒否"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"seed");
                w.write_u32(16);
                w.write_bytes(b"late");
            },
        );
    }
}

fn register_hmac_sha3(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.HmacSha3.OneShot";
    let inc_id = "System.Security.Cryptography.HmacSha3.Incremental";
    let ver_id = "System.Security.Cryptography.HmacSha3.Verify";

    let k32 = make_seq(32);
    let k104 = make_seq(104);
    let k136 = make_seq(136);
    let nist_cases: [(&str, u8, &[u8], &[u8], &str, VerifyFn); 3] = [
        (
            "hmac_sha3_256_nist",
            ALG_SHA3_256,
            &k32,
            b"Sample message for keylen<blocklen",
            "4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205",
            |r| {
                verify_flagged_bytes_with_kat(
                    r,
                    Some("4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"),
                    32,
                )
            },
        ),
        (
            "hmac_sha3_384_nist",
            ALG_SHA3_384,
            &k104,
            b"Sample message for keylen=blocklen",
            "a27d24b592e8c8cbf6d4ce6fc5bf62d8fc98bf2d486640d9eb8099e24047837f5f3bffbe92dcce90b4ed5b1e7e44fa90",
            |r| {
                verify_flagged_bytes_with_kat(
                    r,
                    Some(
                        "a27d24b592e8c8cbf6d4ce6fc5bf62d8fc98bf2d486640d9eb8099e24047837f5f3bffbe92dcce90b4ed5b1e7e44fa90",
                    ),
                    48,
                )
            },
        ),
        (
            "hmac_sha3_512_nist",
            ALG_SHA3_512,
            &k136,
            b"Sample message for keylen>blocklen",
            "5f464f5e5b7848e3885e49b2c385f0694985d0e38966242dc4a5fe3fea4b37d46b65ceced5dcf59438dd840bab22269f0ba7febdb9fcf74602a35666b2a32915",
            |r| {
                verify_flagged_bytes_with_kat(
                    r,
                    Some(
                        "5f464f5e5b7848e3885e49b2c385f0694985d0e38966242dc4a5fe3fea4b37d46b65ceced5dcf59438dd840bab22269f0ba7febdb9fcf74602a35666b2a32915",
                    ),
                    64,
                )
            },
        ),
    ];

    for &(name, alg, key, msg, hex, verifier) in &nist_cases {
        reg.add_with_verifier(
            NS,
            one_id,
            name,
            CompareMode::Exact,
            format!("{name} (NIST CSRC)"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(key);
                w.write_bytes(msg);
            },
            verifier,
        );
        if let Some(tag_bytes) = decode_hex(hex) {
            reg.add_with_verifier(
                NS,
                ver_id,
                format!("{name}_verify_ok"),
                CompareMode::Exact,
                format!("{name} 正常タグ検証"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(key);
                    w.write_bytes(msg);
                    w.write_bytes(&tag_bytes);
                },
                verify_flagged_hmac_verify_ok,
            );
            let mut bad = tag_bytes;
            if let Some(first) = bad.get_mut(0) {
                *first ^= 0x01;
            }
            reg.add_with_verifier(
                NS,
                ver_id,
                format!("{name}_verify_tamper"),
                CompareMode::Error,
                format!("{name} 1bit改ざんタグ拒否"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(key);
                    w.write_bytes(msg);
                    w.write_bytes(&bad);
                },
                verify_flagged_hmac_verify_err,
            );
        }
    }

    for &(label, alg, rate, verifier) in &[
        (
            "hmac_sha3_256",
            ALG_SHA3_256,
            136usize,
            verify_flagged_len::<32> as VerifyFn,
        ),
        ("hmac_sha3_384", ALG_SHA3_384, 104, verify_flagged_len::<48>),
        ("hmac_sha3_512", ALG_SHA3_512, 72, verify_flagged_len::<64>),
    ] {
        for &klen in &[rate.saturating_sub(1), rate, rate.saturating_add(1)] {
            let key = make_seq(klen);
            reg.add_with_verifier(
                NS,
                one_id,
                format!("{label}_key_{klen}b"),
                CompareMode::Exact,
                format!("{label} 鍵長 {klen}B (rate境界)"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(&key);
                    w.write_bytes(b"hmac-sha3-rate-boundary");
                },
                verifier,
            );
        }
        let inc_key = make_seq(rate.saturating_add(5));
        reg.add_with_verifier(
            NS,
            inc_id,
            format!("{label}_incremental"),
            CompareMode::Exact,
            format!("{label} チャンク分割＋再利用"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(&inc_key);
                let chunks = vec![b"alpha-".to_vec(), vec![0x5Au8; rate], b"omega".to_vec()];
                w.write_bytes_array(&chunks);
            },
            |r| verify_flagged_array(r, 2),
        );
    }
}
