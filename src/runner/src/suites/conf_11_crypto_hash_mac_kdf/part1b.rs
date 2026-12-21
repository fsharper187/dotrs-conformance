use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

use super::{
    ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512, NS, verify_dotrs_bool_true,
    verify_dotrs_bytes_and_hex, verify_exact_and_hex,
};

pub fn register(reg: &mut SuiteRegistry) {
    register_sha_hashes(reg);
    register_ripemd160(reg);
}

fn register_sha_hashes(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Hash.OneShot";
    let fips_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let fips_112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let million_a = vec![b'a'; 1_000_000];

    // SHA-256 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_empty_nist",
        CompareMode::Exact,
        "SHA-256 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(b"");
        },
        |r| {
            verify_exact_and_hex(
                r,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_abc_nist",
        CompareMode::Exact,
        "SHA-256 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(b"abc");
        },
        |r| {
            verify_exact_and_hex(
                r,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_2block_nist",
        CompareMode::Exact,
        "SHA-256 56B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(fips_56);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            )
        },
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha256_million_a_nist",
        CompareMode::Exact,
        "SHA-256 100万回 'a' (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA256);
            w.write_bytes(&million_a);
        },
        |r| {
            verify_exact_and_hex(
                r,
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            )
        },
    );

    // SHA-384 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha384_empty_nist",
        CompareMode::Exact,
        "SHA-384 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha384_abc_nist",
        CompareMode::Exact,
        "SHA-384 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha384_2block_nist",
        CompareMode::Exact,
        "SHA-384 112B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA384);
            w.write_bytes(fips_112);
        },
        |r| verify_exact_and_hex(r, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"),
    );

    // SHA-512 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha512_empty_nist",
        CompareMode::Exact,
        "SHA-512 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha512_abc_nist",
        CompareMode::Exact,
        "SHA-512 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha512_2block_nist",
        CompareMode::Exact,
        "SHA-512 112B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA512);
            w.write_bytes(fips_112);
        },
        |r| verify_exact_and_hex(r, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
    );

    // SHA-1 NIST ベクタ
    reg.add_with_verifier(
        NS,
        one_id,
        "sha1_empty_nist",
        CompareMode::Exact,
        "SHA-1 空入力 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"");
        },
        |r| verify_exact_and_hex(r, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha1_abc_nist",
        CompareMode::Exact,
        "SHA-1 \"abc\" (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(b"abc");
        },
        |r| verify_exact_and_hex(r, "a9993e364706816aba3e25717850c26c9cd0d89d"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "sha1_2block_nist",
        CompareMode::Exact,
        "SHA-1 56B 2ブロック境界 (FIPS 180-4)",
        |w| {
            w.write_u8(ALG_SHA1);
            w.write_bytes(fips_56);
        },
        |r| verify_exact_and_hex(r, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
    );

    // ブロック境界長 (55/63/64/65, 111/127/128/129) と UTF-8 入力
    let utf8_sample = "日本語テスト🔐UTF-8ハッシュ境界".as_bytes();
    for (alg_name, alg) in [
        ("sha256", ALG_SHA256),
        ("sha384", ALG_SHA384),
        ("sha512", ALG_SHA512),
        ("sha1", ALG_SHA1),
    ] {
        for size in [55usize, 63, 64, 65, 111, 127, 128, 129] {
            let payload: Vec<u8> = (0..size).map(|i| (i & 0xFF) as u8).collect();
            reg.add(
                NS,
                one_id,
                format!("{alg_name}_boundary_{size}b"),
                CompareMode::Exact,
                format!("{alg_name} {size}バイト境界"),
                |w| {
                    w.write_u8(alg);
                    w.write_bytes(&payload);
                },
            );
        }
        reg.add(
            NS,
            one_id,
            format!("{alg_name}_utf8"),
            CompareMode::Exact,
            format!("{alg_name} マルチバイト UTF-8"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(utf8_sample);
            },
        );
    }

    // インクリメンタル分割・finalize_reset・reset・Clone 分岐
    let inc_id = "System.Security.Cryptography.Hash.Incremental";
    let rc_id = "System.Security.Cryptography.Hash.ResetAndClone";
    for (alg_name, alg) in [
        ("sha256", ALG_SHA256),
        ("sha384", ALG_SHA384),
        ("sha512", ALG_SHA512),
        ("sha1", ALG_SHA1),
    ] {
        reg.add(
            NS,
            inc_id,
            format!("{alg_name}_byte_by_byte_with_empty"),
            CompareMode::Exact,
            format!("{alg_name} 1バイト分割+空チャンク"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![
                    b"a".to_vec(),
                    Vec::new(),
                    b"b".to_vec(),
                    b"c".to_vec(),
                    Vec::new(),
                ];
                w.write_bytes_array(&chunks);
                w.write_bool(false);
            },
        );
        reg.add(
            NS,
            inc_id,
            format!("{alg_name}_cross_block_finalize_reset"),
            CompareMode::Exact,
            format!("{alg_name} ブロック跨ぎ分割+finalize_reset連続計算"),
            |w| {
                w.write_u8(alg);
                let chunks = vec![
                    vec![0x11u8; 63],
                    vec![0x22u8; 2],
                    vec![0x33u8; 129],
                    b"second-msg-".to_vec(),
                    b"tail".to_vec(),
                    vec![0x44u8; 70],
                ];
                w.write_bytes_array(&chunks);
                w.write_bool(true);
            },
        );
        reg.add(
            NS,
            rc_id,
            format!("{alg_name}_reset_and_clone_branch"),
            CompareMode::Exact,
            format!("{alg_name} reset破棄＋Clone中間分岐"),
            |w| {
                w.write_u8(alg);
                w.write_bytes(b"dirty-prefix-discarded-by-reset");
                w.write_bytes(&[0xABu8; 65]);
                w.write_bytes(b"-branch-alpha");
                w.write_bytes("-branch-beta-日本語".as_bytes());
            },
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Hash.ConstantsAndDebug",
        "hash_constants_const_new_debug_redacted",
        CompareMode::DotrsOnly,
        "BLOCK_SIZE/OUTPUT_SIZE・const new・Debug REDACTED 検証",
        |_| {},
        verify_dotrs_bool_true,
    );
}

fn verify_ripemd160_incremental(resp: &FourEnvResponses) -> Result<(), String> {
    let expected = decode_hex_checked("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")?;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = match res {
            Ok(o) => o,
            Err(e) => return Err(format!("[{env}] 通信エラー: {e}")),
        };
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] ステータス不正: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let d = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !ok || d != expected.as_slice() {
            return Err(format!("[{env}] RIPEMD-160 インクリメンタル検証失敗"));
        }
    }
    Ok(())
}

fn decode_hex_checked(hex: &str) -> Result<Vec<u8>, String> {
    super::decode_hex(hex).ok_or_else(|| format!("不正な Hex: {hex}"))
}

fn register_ripemd160(reg: &mut SuiteRegistry) {
    let one_id = "System.Security.Cryptography.Ripemd160.OneShot";
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_empty_iso",
        CompareMode::DotrsOnly,
        "空入力 (ISO/IEC 10118-3)",
        |w| w.write_bytes(b""),
        |r| verify_dotrs_bytes_and_hex(r, "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_a_iso",
        CompareMode::DotrsOnly,
        "\"a\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"a"),
        |r| verify_dotrs_bytes_and_hex(r, "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_abc_iso",
        CompareMode::DotrsOnly,
        "\"abc\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"abc"),
        |r| verify_dotrs_bytes_and_hex(r, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_message_digest_iso",
        CompareMode::DotrsOnly,
        "\"message digest\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"message digest"),
        |r| verify_dotrs_bytes_and_hex(r, "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_alpha_iso",
        CompareMode::DotrsOnly,
        "\"a..z\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"abcdefghijklmnopqrstuvwxyz"),
        |r| verify_dotrs_bytes_and_hex(r, "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_2block_iso",
        CompareMode::DotrsOnly,
        "56B 2ブロック境界 (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        |r| verify_dotrs_bytes_and_hex(r, "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
    );
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_alnum_iso",
        CompareMode::DotrsOnly,
        "\"A..Z a..z 0..9\" (ISO/IEC 10118-3)",
        |w| w.write_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
        |r| verify_dotrs_bytes_and_hex(r, "b0e20b6e3116640286ed3a87a5713079b21f5189"),
    );
    let digits80 =
        b"12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_80digits_iso",
        CompareMode::DotrsOnly,
        "\"1234567890\"×8 (ISO/IEC 10118-3)",
        |w| w.write_bytes(digits80),
        |r| verify_dotrs_bytes_and_hex(r, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    );
    let million_a = vec![b'a'; 1_000_000];
    reg.add_with_verifier(
        NS,
        one_id,
        "ripemd160_million_a_iso",
        CompareMode::DotrsOnly,
        "100万回 'a' (ISO/IEC 10118-3)",
        |w| w.write_bytes(&million_a),
        |r| verify_dotrs_bytes_and_hex(r, "52783243c1697bdbe16d37f97f68f08325dc1528"),
    );

    reg.add_with_verifier(
        NS,
        "System.Security.Cryptography.Ripemd160.Incremental",
        "ripemd160_incremental_reset_clone",
        CompareMode::DotrsOnly,
        "RIPEMD-160 分割update・finalize_reset・reset・Clone分岐",
        |w| {
            let chunks = vec![b"a".to_vec(), Vec::new(), b"b".to_vec(), b"c".to_vec()];
            w.write_bytes_array(&chunks);
            w.write_bytes(b"dirty-bytes");
            w.write_bytes(&[0x55u8; 65]);
            w.write_bytes(b"-left");
            w.write_bytes(b"-right");
        },
        verify_ripemd160_incremental,
    );
}
