use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::RpcStatus;

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};
use crate::suites::conf_22_compression_streams_http::data_gen::{
    expected_bytes_payload, flip_bit, make_json_dict_samples, make_pseudo_random,
    make_repetitive_text, make_structured_json,
};

/// Suite 03 (Zstandard): RFC 8878 Lv 1〜22 全 8 戦略・Skippable・FastCover 辞書相互運用テストです。
pub fn register(reg: &mut SuiteRegistry) {
    let empty: Vec<u8> = Vec::new();
    let one_byte: Vec<u8> = alloc::vec![0x7Eu8];
    let rle_100k: Vec<u8> = alloc::vec![b'Z'; 102_400];
    let json_mid = make_structured_json(64);
    let big_200k = make_repetitive_text(204_800);
    let rand_16k = make_pseudo_random(16_384, 0x8878_2026_1220_0001u64);

    // 1. .NET 11 ZstandardStream -> dotrs 3 環境解凍
    for quality in [1i32, 3, 9, 15] {
        for (chk, clabel) in [(true, "chk"), (false, "nochk")] {
            let exp = expected_bytes_payload(&json_mid);
            reg.add_cross_orig_to_dotrs(
                "System.IO.Compression",
                "Compression.Zstd.Decompress",
                format!("zstd_orig_to_dotrs_q{quality}_{clabel}"),
                CompareMode::Exact,
                format!(".NET ZstandardStream q={quality} {clabel} -> dotrs"),
                "Compression.Zstd.Compress",
                |w| {
                    w.write_i32(quality);
                    w.write_bool(chk);
                    w.write_bytes_array(&[json_mid.clone()]);
                },
                |w| w.write_u32(0),
                Some(exp),
                None,
            );
        }
    }

    // 連結マルチフレーム (.NET 11 -> dotrs 3 環境・細切れ 23B 読取)
    let mut multi_raw = Vec::new();
    multi_raw.extend_from_slice(&json_mid);
    multi_raw.extend_from_slice(b"SECOND-FRAME");
    multi_raw.extend_from_slice(&rand_16k);
    reg.add_cross_orig_to_dotrs(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "zstd_orig_to_dotrs_multiframe_3",
        CompareMode::Exact,
        ".NET 連結 3 フレーム -> dotrs 23B 読取",
        "Compression.Zstd.Compress",
        |w| {
            w.write_i32(3);
            w.write_bool(true);
            w.write_bytes_array(&[json_mid.clone(), b"SECOND-FRAME".to_vec(), rand_16k.clone()]);
        },
        |w| w.write_u32(23),
        Some(expected_bytes_payload(&multi_raw)),
        None,
    );

    // 2. dotrs 3 環境 全 8 戦略 (Lv 1,2,3,4,5,6,7,8,9,10,12,15,16,19,20,22) -> .NET 11 解凍
    let all_levels: [i32; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 16, 19, 20, 22];
    for lv in all_levels {
        let exp = expected_bytes_payload(&json_mid);
        reg.add_cross_dotrs_to_orig(
            "System.IO.Compression",
            "Compression.Zstd.Decompress",
            format!("zstd_dotrs_to_orig_lv{lv:02}_json"),
            CompareMode::Exact,
            format!("dotrs Zstd Lv{lv} -> .NET ZstandardStream (JSON)"),
            "Compression.Zstd.Compress",
            |w| {
                w.write_i32(lv);
                w.write_bool(true);
                w.write_bytes_array(&[json_mid.clone()]);
            },
            |w| w.write_u32(0),
            ProduceDeterminism::ByteIdentical,
            Some(exp),
            None,
        );
    }

    // 境界サイズ・RLE 100KB・200KB 複数ブロック・疑似乱数・DP 境界 4095/4096/4097/8191/8192/8193B
    for (bname, bdata, lv) in [
        ("empty", empty, 3i32),
        ("one_byte", one_byte, 3),
        ("rle_100k", rle_100k, 12),
        ("multiblock_200k", big_200k, 6),
        ("random_16k", rand_16k, 19),
    ] {
        let exp = expected_bytes_payload(&bdata);
        reg.add_cross_dotrs_to_orig(
            "System.IO.Compression",
            "Compression.Zstd.Decompress",
            format!("zstd_dotrs_to_orig_edge_{bname}_lv{lv}"),
            CompareMode::Exact,
            format!("dotrs Zstd Lv{lv} ({}B) -> .NET", bdata.len()),
            "Compression.Zstd.Compress",
            |w| {
                w.write_i32(lv);
                w.write_bool(true);
                w.write_bytes_array(&[bdata]);
            },
            |w| w.write_u32(0),
            ProduceDeterminism::ByteIdentical,
            Some(exp),
            None,
        );
    }

    for boundary in [4095usize, 4096, 4097, 8191, 8192, 8193] {
        let data = make_repetitive_text(boundary);
        let lv = if boundary < 5000 { 16i32 } else { 20i32 };
        let exp = expected_bytes_payload(&data);
        reg.add_cross_dotrs_to_orig(
            "System.IO.Compression",
            "Compression.Zstd.Decompress",
            format!("zstd_dotrs_to_orig_dp_boundary_{boundary}b_lv{lv}"),
            CompareMode::Exact,
            format!("DP チャンク境界 {boundary}B (Lv{lv}) -> .NET"),
            "Compression.Zstd.Compress",
            |w| {
                w.write_i32(lv);
                w.write_bool(true);
                w.write_bytes_array(&[data]);
            },
            |w| w.write_u32(0),
            ProduceDeterminism::ByteIdentical,
            Some(exp),
            None,
        );
    }

    // Skippable フレーム混在（dotrs -> .NET 11）
    let skip_p1 = make_repetitive_text(1024);
    let skip_p2 = make_structured_json(16);
    let mut skip_joined = Vec::new();
    skip_joined.extend_from_slice(&skip_p1);
    skip_joined.extend_from_slice(&skip_p2);
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "zstd_dotrs_to_orig_skippable_mixed",
        CompareMode::Exact,
        "標準フレーム + Skippable(0x184D2A55) + 標準フレーム -> .NET",
        "Compression.Zstd.CompressWithSkippable",
        |w| {
            w.write_i32(5);
            w.write_bytes(&skip_p1);
            w.write_bytes(b"SKIP-META-2026");
            w.write_bytes(&skip_p2);
        },
        |w| w.write_u32(0),
        ProduceDeterminism::ByteIdentical,
        Some(expected_bytes_payload(&skip_joined)),
        None,
    );

    // 3. 辞書相互運用（最重要）
    let samples = make_json_dict_samples(32);
    let target_json = r#"{"schema":"order.v2","tenant":"acme-jp","region":"tokyo","order_id":"ORD-2026-999999","status":"completed","currency":"JPY","total":48000,"note":"通常配送リクエスト"}"#.as_bytes().to_vec();

    // (a) dotrs FastCover 学習辞書圧縮 -> .NET 11 辞書解凍
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zstd.DecompressWithDict",
        "zstd_dict_fastcover_dotrs_to_orig",
        CompareMode::Exact,
        "ZstdDictionary::train (FastCover) 辞書圧縮 -> .NET 解凍",
        "Compression.Zstd.TrainAndCompressWithDict",
        |w| {
            w.write_u32(4096);
            w.write_i32(6);
            w.write_bytes_array(&samples);
            w.write_bytes(&target_json);
        },
        |_| {},
        ProduceDeterminism::ByteIdentical,
        Some(expected_bytes_payload(&target_json)),
        None,
    );

    // (b) dotrs FastCover 学習辞書 -> .NET 11 辞書圧縮 -> dotrs 3 環境辞書解凍
    reg.add_three_stage_dict(
        "System.IO.Compression",
        "Compression.Zstd.DecompressWithDict",
        "zstd_dict_fastcover_orig_to_dotrs",
        "ZstdDictionary::train -> .NET 辞書圧縮 -> dotrs 3 環境解凍",
        |w| {
            w.write_u32(4096);
            w.write_bytes_array(&samples);
        },
        3,
        target_json.clone(),
    );

    // (c) Raw 辞書双方向
    let raw_dict = samples.first().cloned().unwrap_or_default();
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zstd.DecompressWithDict",
        "zstd_dict_raw_dotrs_to_orig",
        CompareMode::Exact,
        "Raw 辞書 dotrs 圧縮 -> .NET SetPrefix 解凍",
        "Compression.Zstd.CompressWithDict",
        |w| {
            w.write_bytes(&raw_dict);
            w.write_bool(true);
            w.write_i32(3);
            w.write_bytes(&target_json);
        },
        |_| {},
        ProduceDeterminism::ByteIdentical,
        Some(expected_bytes_payload(&target_json)),
        None,
    );
    reg.add_cross_orig_to_dotrs(
        "System.IO.Compression",
        "Compression.Zstd.DecompressWithDict",
        "zstd_dict_raw_orig_to_dotrs",
        CompareMode::Exact,
        "Raw 辞書 .NET SetPrefix 圧縮 -> dotrs 3 環境解凍",
        "Compression.Zstd.CompressWithDict",
        |w| {
            w.write_bytes(&raw_dict);
            w.write_bool(true);
            w.write_i32(3);
            w.write_bytes(&target_json);
        },
        |_| {},
        Some(expected_bytes_payload(&target_json)),
        None,
    );

    // 4. Error ケース
    // チェックサム付き空 Zstd フレーム (Single_Segment=1, Content_Checksum=1, FCS=0, Raw Block len=0 last=1, XXH64(empty)=0xEF46DB3751D8E999 -> low32 LE: 99 e9 d8 51)
    let valid_empty_zstd: [u8; 13] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x24, 0x00, 0x01, 0x00, 0x00, 0x99, 0xE9, 0xD8, 0x51,
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "err_zstd_xxhash64_tampered",
        CompareMode::Error,
        "XxHash64 チェックサム 1bit 改ざん",
        |w| {
            w.write_u32(0);
            w.write_bytes(&flip_bit(&valid_empty_zstd, 12, 0x01));
        },
    );

    // Block_Header: Last=1, Type=3 (Reserved), Size=0 -> 0x07, 0x00, 0x00
    let reserved_block: [u8; 9] = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x07, 0x00, 0x00];
    reg.add(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "err_zstd_reserved_block_type",
        CompareMode::Error,
        "予約ブロック型 (Block_Type=3)",
        |w| {
            w.write_u32(0);
            w.write_bytes(&reserved_block);
        },
    );

    // Dictionary_ID_Flag=3 (4B ID=0x12345678) だが辞書未指定
    let dict_required_frame: [u8; 13] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x23, 0x78, 0x56, 0x34, 0x12, 0x00, 0x01, 0x00, 0x00,
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "err_zstd_missing_required_dict",
        CompareMode::Error,
        "辞書必須フレームで辞書欠落",
        |w| {
            w.write_u32(0);
            w.write_bytes(&dict_required_frame);
        },
    );

    // 辞書 ID 不一致 (frame=0x12345678, provided=raw dict id=0)
    reg.add(
        "System.IO.Compression",
        "Compression.Zstd.DecompressWithDict",
        "err_zstd_dict_id_mismatch",
        CompareMode::Error,
        "辞書 ID 不一致",
        |w| {
            w.write_bytes(b"wrong-raw-dict-content");
            w.write_bool(true);
            w.write_bytes(&dict_required_frame);
        },
    );

    // 不正 Compressed Block (Huffman/FSE ヘッダ破損)
    let corrupt_comp_block: [u8; 12] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x25, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "err_zstd_corrupt_compressed_header",
        CompareMode::Error,
        "不正 FSE/Huffman ヘッダ・途中切断",
        |w| {
            w.write_u32(0);
            w.write_bytes(&corrupt_comp_block);
        },
    );

    reg.add(
        "System.IO.Compression",
        "Compression.Zstd.Decompress",
        "err_zstd_truncated_eof",
        CompareMode::Error,
        "途中切断 EOF",
        |w| {
            w.write_u32(0);
            let cut = valid_empty_zstd.get(..7).unwrap_or(&[]);
            w.write_bytes(cut);
        },
    );

    // 5. Changed: Window_Descriptor が巨大 (256 MiB) なフレームを上限 1 MiB で即時遮断
    // FHD=0x00 (Single_Segment=0, FCS=0, Dict=0), Window_Descriptor=0x90 (exponent=18 -> 1<<(10+18) = 256 MiB)
    let huge_win_frame: [u8; 9] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x90, 0x01, 0x00, 0x00];
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zstd.DecompressWithWindowLimit",
        "changed_zstd_window_limit_exceeded",
        CompareMode::Changed,
        "256 MiB 要求フレームを上限 1 MiB で WindowLimitExceeded 遮断",
        |w| {
            w.write_u64(1024 * 1024);
            w.write_bytes(&huge_win_frame);
        },
        verify_window_limit_exceeded,
    );
}

fn verify_window_limit_exceeded(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] WindowLimitExceeded 拒否を期待しましたが {:?}",
                out.status
            ));
        }
        let msg = String::from_utf8_lossy(&out.payload);
        if !msg.contains("WindowLimitExceeded") {
            return Err(format!(
                "[{env}] エラー種別が WindowLimitExceeded ではありません: {msg}"
            ));
        }
    }
    Ok(())
}
