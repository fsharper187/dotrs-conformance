mod verifiers;

use alloc::format;
use alloc::string::String;
use dotrs::System::IO::Hashing::Crc32;
use dotrs_conformance_shared::PayloadWriter;

use self::verifiers::{
    verify_dotrs_rejected, verify_dotrs_restores_cp437, verify_dotrs_restores_jp_name,
    verify_legacy_dual, verify_method93, verify_quota_exceeded, verify_symlink_trap_blocked,
    verify_updated_zip, verify_x7075_fallback, verify_zip_nfd_composed, verify_zip_nfd_preserved,
};
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};
use crate::suites::conf_22_compression_streams_http::data_gen::{
    RawZipEntrySpec, build_raw_stored_zip, build_x7075_field, make_repetitive_text,
    make_structured_json,
};

/// Suite 04 (Zip): ZipArchive / ZipFile / ZIP64 / 5 段階文字化け根絶 / NFD 3 モード / セキュリティテストです。
pub fn register(reg: &mut SuiteRegistry) {
    let text_body = make_repetitive_text(2048);
    let json_body = make_structured_json(12);
    let nfd_name = "か\u{3099}き\u{3099}ハ\u{309A}_単独か゛_半角ｶﾞ.txt";
    let fixed_mtime: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z (MS-DOS 偶数秒で完全一致)

    // 1. Exact: .NET 11 ZipArchive 生成 -> dotrs 3 環境読取（Stored/Deflate/階層/日時/日本語/NFD Preserve）
    reg.add_cross_orig_to_dotrs(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "zip_orig_to_dotrs_mixed_utf8_nfd",
        CompareMode::Exact,
        ".NET ZipArchive(Stored/Deflate/階層/日本語/NFD/更新日時) -> dotrs 読取",
        "Compression.Zip.Create",
        |w| {
            w.write_u8(0); // UTF-8
            w.write_str("");
            w.write_u32(4);
            write_zip_spec(w, "docs/日本語/", &[], 0, 0, Some(fixed_mtime), "");
            write_zip_spec(
                w,
                "docs/日本語/メモ.txt",
                &text_body,
                0,
                0,
                Some(fixed_mtime),
                "",
            );
            write_zip_spec(
                w,
                "data/注文一覧.json",
                &json_body,
                8,
                2,
                Some(fixed_mtime),
                "",
            );
            write_zip_spec(
                w,
                nfd_name,
                b"nfd-preserve-body",
                8,
                2,
                Some(fixed_mtime),
                "",
            );
        },
        |w| {
            w.write_bool(false); // digest_mode
            w.write_bool(false); // include_comment
            w.write_bool(true); // include_mtime
        },
        None,
        None,
    );

    // 2. Exact: dotrs ZipArchive Create (ModernUtf8, Stored/Deflate/階層/日時) -> .NET 11 読取
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "zip_dotrs_to_orig_modern_utf8",
        CompareMode::Exact,
        "dotrs ZipArchive(ModernUtf8, Stored/Deflate/日本語) -> .NET 読取",
        "Compression.Zip.Create",
        |w| {
            w.write_u8(0); // ModernUtf8
            w.write_str("");
            w.write_u32(3);
            write_zip_spec(w, "report/日本語/", &[], 0, 0, Some(fixed_mtime), "");
            write_zip_spec(
                w,
                "report/日本語/概要.txt",
                &text_body,
                8,
                16,
                Some(fixed_mtime),
                "",
            );
            write_zip_spec(w, "raw/sample.bin", &json_body, 0, 0, Some(fixed_mtime), "");
        },
        |w| {
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(true);
        },
        ProduceDeterminism::ZipHostOsDiffOnly,
        None,
        None,
    );

    // 3. Exact: dotrs Update モード（既存削除＋追加）および 65,537 件 ZIP64 昇格 -> .NET 11 読取
    register_zip_update_and_zip64_cases(reg, fixed_mtime);

    // 4. Exact: LegacyJapaneseDual クロス証明（"報告書〜2026/データ一覧.txt"）
    let dual_name = "報告書〜2026/データ一覧.txt";
    let dual_body = b"LegacyJapaneseDual interoperability payload 2026";
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zip.VerifyLegacyDual",
        "zip_legacy_japanese_dual_cross",
        CompareMode::Exact,
        "dotrs LegacyJapaneseDual -> .NET CP932 ZipArchive & 0x7075 CRC32 照合",
        "Compression.Zip.Create",
        |w| {
            w.write_u8(1); // LegacyJapaneseDual
            w.write_str("");
            w.write_u32(1);
            write_zip_spec(w, dual_name, dual_body, 8, 16, Some(fixed_mtime), "");
        },
        |_| {},
        ProduceDeterminism::ZipHostOsDiffOnly,
        None,
        Some(verify_legacy_dual),
    );

    // 5. Exact: ZipFile ディレクトリ往復（.NET 11 と dotrs 3 環境で同一結果）
    let rt_paths = [
        String::from("readme.txt"),
        String::from("sub/日本語ファイル.txt"),
        String::from("sub/deep/data.bin"),
    ];
    let rt_payloads = [
        b"ZipFile root".to_vec(),
        json_body.clone(),
        text_body.clone(),
    ];
    reg.add(
        "System.IO.Compression",
        "Compression.Zip.DirectoryRoundTrip",
        "zipfile_directory_roundtrip_exact",
        CompareMode::Exact,
        "ZipFile ディレクトリ往復 (include_base_dir=false)",
        |w| {
            w.write_string_array(&rt_paths);
            w.write_bytes_array(&rt_payloads);
            w.write_bool(false);
        },
    );
    reg.add(
        "System.IO.Compression",
        "Compression.Zip.DirectoryRoundTrip",
        "zipfile_directory_roundtrip_with_base_dir",
        CompareMode::Exact,
        "ZipFile ディレクトリ往復 (include_base_dir=true)",
        |w| {
            w.write_string_array(&rt_paths);
            w.write_bytes_array(&rt_payloads);
            w.write_bool(true);
        },
    );

    // 6. Error ケース（CRC32 改ざん・EOCD 破損・暗号化ビット ON 拒否）
    let bad_crc_zip = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: b"tampered.txt",
        flags: 0,
        host_os: 0,
        extra: &[],
        data: b"original-data",
        corrupt_crc: true,
    }]);
    reg.add(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "err_zip_crc32_tampered",
        CompareMode::Error,
        "エントリ CRC32 改ざん",
        |w| {
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bytes(&bad_crc_zip);
        },
    );

    let bad_eocd = b"PK\x05\x06corrupt-eocd-bytes-only";
    reg.add(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "err_zip_corrupt_eocd",
        CompareMode::Error,
        "EOCD 破損",
        |w| {
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bytes(bad_eocd);
        },
    );

    let encrypted_zip = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: b"secret.txt",
        flags: 0x0001,
        host_os: 0,
        extra: &[],
        data: b"cipher-bytes",
        corrupt_crc: false,
    }]);
    reg.add(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "err_zip_encrypted_entry_rejected",
        CompareMode::Error,
        "暗号化ビット (Bit 0) ON エントリの拒否",
        |w| {
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
            w.write_bytes(&encrypted_zip);
        },
    );

    // 7. Changed / DotrsOnly: 5 段階文字化け根絶・NFD 3 モード・セキュリティ境界
    register_zip_encoding_nfd_security(reg, nfd_name);

    // 8. DotrsOnly: Method 93 (Zstandard 圧縮エントリ)
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.Method93RoundTrip",
        "zip_method93_zstd_3env",
        CompareMode::DotrsOnly,
        "ZIP Method 93 (Zstandard) エントリ作成・展開 3 環境一致",
        |w| {
            w.write_str("zstd_entry/日本語データ.json");
            w.write_bytes(&json_body);
        },
        verify_method93,
    );
}

fn register_zip_update_and_zip64_cases(reg: &mut SuiteRegistry, fixed_mtime: i64) {
    let initial_zip = build_raw_stored_zip(&[
        RawZipEntrySpec {
            raw_name: b"keep.txt",
            flags: 0,
            host_os: 0,
            extra: &[],
            data: b"keep-body",
            corrupt_crc: false,
        },
        RawZipEntrySpec {
            raw_name: b"remove.txt",
            flags: 0,
            host_os: 0,
            extra: &[],
            data: b"remove-body",
            corrupt_crc: false,
        },
    ]);
    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "zip_update_delete_and_add_dotrs_to_orig",
        CompareMode::Exact,
        "dotrs ZipArchive Update(remove.txt 削除 + added_日本語.txt 追加) -> .NET 読取",
        "Compression.Zip.Update",
        |w| {
            w.write_bytes(&initial_zip);
            w.write_string_array(&[String::from("remove.txt")]);
            w.write_str("added_日本語.txt");
            w.write_bytes(b"new-updated-body");
        },
        |w| {
            w.write_bool(false);
            w.write_bool(false);
            w.write_bool(false);
        },
        ProduceDeterminism::ZipHostOsDiffOnly,
        None,
        Some(verify_updated_zip),
    );

    let total_entries = 65_537u32;
    let mut exp_name_hash = 14_695_981_039_346_656_037u64;
    let mut exp_data_hash = 14_695_981_039_346_656_037u64;
    for i in 0..total_entries {
        let nm = format!("f{i}");
        exp_name_hash = mix_hash(exp_name_hash, nm.as_bytes());
        exp_data_hash = mix_hash(exp_data_hash, b"x");
    }
    let mut expected_w = PayloadWriter::new();
    expected_w.write_u32(total_entries);
    expected_w.write_u64(exp_name_hash);
    expected_w.write_u64(exp_data_hash);

    reg.add_cross_dotrs_to_orig(
        "System.IO.Compression",
        "Compression.Zip.Inspect",
        "zip64_65537_entries_dotrs_to_orig",
        CompareMode::Exact,
        "65,537 エントリ単一パス ZIP64 昇格 -> .NET ZipArchive 全件ハッシュ一致",
        "Compression.Zip.Create",
        |w| {
            w.write_u8(0);
            w.write_str("");
            w.write_u32(total_entries);
            for i in 0..total_entries {
                write_zip_spec(w, &format!("f{i}"), b"x", 0, 0, Some(fixed_mtime), "");
            }
        },
        |w| {
            w.write_bool(true);
            w.write_bool(false);
            w.write_bool(false);
        },
        ProduceDeterminism::ZipHostOsDiffOnly,
        Some(expected_w.into_vec()),
        None,
    );
}

fn register_zip_encoding_nfd_security(reg: &mut SuiteRegistry, nfd_name: &str) {
    let cp932_raw: [u8; 10] = [0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA, 0x2E, 0x74, 0x78, 0x74];
    let zip_cp932_off = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: &cp932_raw,
        flags: 0,
        host_os: 0,
        extra: &[],
        data: b"cp932",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.InspectDefaultEncoding",
        "changed_zip_cp932_bit11_off_auto",
        CompareMode::Changed,
        "Bit 11 OFF CP932 生バイト名 -> dotrs Auto 復元",
        |w| w.write_bytes(&zip_cp932_off),
        verify_dotrs_restores_jp_name,
    );

    let zip_broken_bit11 = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: &cp932_raw,
        flags: 0x0800,
        host_os: 0,
        extra: &[],
        data: b"cp932-broken-flag",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.InspectDefaultEncoding",
        "changed_zip_cp932_bit11_on_fraud_auto",
        CompareMode::Changed,
        "Bit 11 ON だが実体が CP932 -> dotrs 非破壊復元",
        |w| w.write_bytes(&zip_broken_bit11),
        verify_dotrs_restores_jp_name,
    );

    let eucjp_raw: [u8; 10] = [0xC6, 0xFC, 0xCB, 0xDC, 0xB8, 0xEC, 0x2E, 0x74, 0x78, 0x74];
    let zip_eucjp = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: &eucjp_raw,
        flags: 0,
        host_os: 0,
        extra: &[],
        data: b"eucjp",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.InspectDefaultEncoding",
        "changed_zip_eucjp_bit11_off_auto",
        CompareMode::Changed,
        "Bit 11 OFF EUC-JP 生バイト名 -> dotrs Auto 復元",
        |w| w.write_bytes(&zip_eucjp),
        verify_dotrs_restores_jp_name,
    );

    let cp437_raw: [u8; 8] = [0x63, 0x61, 0x66, 0x82, 0x2E, 0x74, 0x78, 0x74];
    let zip_cp437 = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: &cp437_raw,
        flags: 0,
        host_os: 0,
        extra: &[],
        data: b"cp437",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.InspectDefaultEncoding",
        "changed_zip_cp437_fallback_auto",
        CompareMode::Changed,
        "Bit 11 OFF CP437 生バイト名 -> café.txt 損失ゼロ復元",
        |w| w.write_bytes(&zip_cp437),
        verify_dotrs_restores_cp437,
    );

    let bad_x7075 = build_x7075_field(
        Crc32::hash_to_u32(b"fallback.txt") ^ 0xFFFF,
        "wrong_name.txt",
    );
    let zip_bad_7075 = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: b"fallback.txt",
        flags: 0,
        host_os: 0,
        extra: &bad_x7075,
        data: b"ok",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.InspectDefaultEncoding",
        "changed_zip_x7075_crc_mismatch_fallback",
        CompareMode::Changed,
        "0x7075 CRC 不一致時はメインヘッダ名 fallback.txt へフォールバック",
        |w| w.write_bytes(&zip_bad_7075),
        verify_x7075_fallback,
    );

    let zip_nfd_macos = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: nfd_name.as_bytes(),
        flags: 0x0800,
        host_os: 19,
        extra: &[],
        data: b"nfd-macos",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.ExtractNormalization",
        "dotrs_zip_nfd_auto_macos_origin",
        CompareMode::DotrsOnly,
        "macOS Host OS=19 NFD Auto 展開（結合対象のみ合成・単独濁点不変）",
        |w| {
            w.write_u8(0);
            w.write_bytes(&zip_nfd_macos);
        },
        verify_zip_nfd_composed,
    );
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.ExtractNormalization",
        "dotrs_zip_nfd_compose_explicit",
        CompareMode::DotrsOnly,
        "ComposeVoicedMarks 明示指定",
        |w| {
            w.write_u8(1);
            w.write_bytes(&zip_nfd_macos);
        },
        verify_zip_nfd_composed,
    );
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.ExtractNormalization",
        "dotrs_zip_nfd_preserve_explicit",
        CompareMode::DotrsOnly,
        "Preserve 明示指定（無変換維持）",
        |w| {
            w.write_u8(2);
            w.write_bytes(&zip_nfd_macos);
        },
        verify_zip_nfd_preserved,
    );

    for (case_label, evil_name) in [
        ("parent_traversal", "../evil.txt"),
        ("absolute_unix", "/etc/passwd"),
        ("drive_letter", "C:/Windows/win.ini"),
        ("reserved_con", "CON.txt"),
    ] {
        let evil_zip = build_raw_stored_zip(&[RawZipEntrySpec {
            raw_name: evil_name.as_bytes(),
            flags: 0x0800,
            host_os: 0,
            extra: &[],
            data: b"evil",
            corrupt_crc: false,
        }]);
        reg.add_with_verifier(
            "System.IO.Compression",
            "Compression.Zip.ExtractToTemp",
            format!("changed_zip_slip_{case_label}"),
            CompareMode::Changed,
            format!("Zip Slip / 予約名遮断: {evil_name}"),
            |w| w.write_bytes(&evil_zip),
            verify_dotrs_rejected,
        );
    }

    let trap_zip = build_raw_stored_zip(&[RawZipEntrySpec {
        raw_name: b"sub/escaped.txt",
        flags: 0x0800,
        host_os: 0,
        extra: &[],
        data: b"should-not-write",
        corrupt_crc: false,
    }]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.ExtractSymlinkParentTrap",
        "dotrs_zip_symlink_parent_trap_blocked",
        CompareMode::DotrsOnly,
        "親ディレクトリ Symlink 踏台時の UnsafePath 即遮断と外部未汚染",
        |w| w.write_bytes(&trap_zip),
        verify_symlink_trap_blocked,
    );

    let quota_zip = build_raw_stored_zip(&[
        RawZipEntrySpec {
            raw_name: b"a.txt",
            flags: 0,
            host_os: 0,
            extra: &[],
            data: &alloc::vec![b'A'; 4096],
            corrupt_crc: false,
        },
        RawZipEntrySpec {
            raw_name: b"b.txt",
            flags: 0,
            host_os: 0,
            extra: &[],
            data: &alloc::vec![b'B'; 4096],
            corrupt_crc: false,
        },
    ]);
    reg.add_with_verifier(
        "System.IO.Compression",
        "Compression.Zip.ExtractWithQuota",
        "dotrs_zip_quota_exceeded_cleanup",
        CompareMode::DotrsOnly,
        "ArchiveQuota max_total_size=2048 超過時の遮断と書きかけ削除",
        |w| {
            w.write_option(Some(&100u32), |ww, v| ww.write_u32(*v));
            w.write_option(None::<&u64>, |ww, v| ww.write_u64(*v));
            w.write_option(Some(&2048u64), |ww, v| ww.write_u64(*v));
            w.write_option(None::<&u32>, |ww, v| ww.write_u32(*v));
            w.write_bytes(&quota_zip);
        },
        verify_quota_exceeded,
    );
}

fn write_zip_spec(
    w: &mut PayloadWriter,
    name: &str,
    data: &[u8],
    method: u8,
    level_tag: u8,
    mtime_secs: Option<i64>,
    comment: &str,
) {
    w.write_str(name);
    w.write_bytes(data);
    w.write_u8(method);
    w.write_u8(level_tag);
    w.write_option(mtime_secs.as_ref(), |ww, v| ww.write_i64(*v));
    w.write_str(comment);
}

fn mix_hash(mut h: u64, data: &[u8]) -> u64 {
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(1_099_511_628_211u64);
    }
    h
}
