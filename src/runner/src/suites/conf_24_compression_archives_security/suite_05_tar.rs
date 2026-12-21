use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, PayloadWriter, RpcStatus};

use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, ProduceDeterminism, SuiteRegistry};
use crate::suites::conf_22_compression_streams_http::data_gen::{
    build_raw_pax_with_attr, build_raw_ustar_entry_block, finish_raw_tar, flip_bit,
    make_repetitive_text, make_structured_json,
};

/// Suite 05 (Tar): System::Formats::Tar USTAR/PAX/GNU・.tar.gz/.tar.zst・文字コード・NFD・セキュリティテストです。
pub fn register(reg: &mut SuiteRegistry) {
    let text_data = make_repetitive_text(2048);
    let json_data = make_structured_json(10);
    let long_dir = "very_long_directory_segment_".repeat(8); // > 220 bytes
    let long_path = format!("{long_dir}report_data.txt");
    let long_link = format!("target/{long_dir}dest.txt");
    let mtime_secs = 1_735_689_600i64;
    let mtime_nanos = 123_456_700u32; // 100ns (.NET Tick) 精度で完全一致

    // 1. Exact: .NET 11 TarWriter (Pax / Ustar / Gnu) -> dotrs 3 環境 TarReader
    for (fmt_tag, fmt_name) in [(0u8, "pax"), (1, "ustar"), (2, "gnu")] {
        for (wrap_tag, wrap_name) in [(0u8, "tar"), (1, "tar_gz"), (2, "tar_zst")] {
            let is_pax_or_gnu = fmt_tag != 1;
            let p_name = if is_pax_or_gnu {
                long_path.clone()
            } else {
                String::from("ustar_dir/file.txt")
            };
            let jp_name = if is_pax_or_gnu {
                String::from("日本語ディレクトリ/仕様書_2026.json")
            } else {
                String::from("ustar_dir/second.json")
            };
            let lk_target = if is_pax_or_gnu {
                long_link.clone()
            } else {
                String::from("ustar_dir/file.txt")
            };
            let nanos = if fmt_tag == 0 { mtime_nanos } else { 0u32 };

            reg.add_cross_orig_to_dotrs(
                "System.Formats.Tar",
                "Formats.Tar.Inspect",
                format!("tar_orig_to_dotrs_{fmt_name}_{wrap_name}"),
                CompareMode::Exact,
                format!(".NET TarWriter({fmt_name}) .{wrap_name} -> dotrs TarReader"),
                "Formats.Tar.Create",
                |w| {
                    w.write_u8(fmt_tag);
                    w.write_u8(wrap_tag);
                    w.write_u32(3);
                    write_tar_spec(
                        w, 0, &p_name, 0o644, 1000, 1000, mtime_secs, nanos, "", &text_data,
                    );
                    write_tar_spec(
                        w, 0, &jp_name, 0o640, 1001, 1002, mtime_secs, nanos, "", &json_data,
                    );
                    write_tar_spec(
                        w,
                        2,
                        "links/sym",
                        0o777,
                        1000,
                        1000,
                        mtime_secs,
                        nanos,
                        &lk_target,
                        &[],
                    );
                },
                |w| {
                    w.write_u8(wrap_tag);
                    w.write_bool(fmt_tag == 0);
                },
                None,
                None,
            );
        }
    }

    // 2. Exact: dotrs TarWriter (Pax 自動昇格 / Ustar) -> .NET 11 TarReader
    for (wrap_tag, wrap_name) in [(0u8, "tar"), (1, "tar_gz"), (2, "tar_zst")] {
        reg.add_cross_dotrs_to_orig(
            "System.Formats.Tar",
            "Formats.Tar.Inspect",
            format!("tar_dotrs_to_orig_pax_{wrap_name}"),
            CompareMode::Exact,
            format!("dotrs TarWriter(PAX 自動昇格) .{wrap_name} -> .NET TarReader"),
            "Formats.Tar.Create",
            |w| {
                w.write_u8(0); // Pax
                w.write_u8(wrap_tag);
                w.write_u32(3);
                write_tar_spec(
                    w,
                    0,
                    &long_path,
                    0o644,
                    1000,
                    1000,
                    mtime_secs,
                    mtime_nanos,
                    "",
                    &text_data,
                );
                write_tar_spec(
                    w,
                    0,
                    "日本語/報告データ.json",
                    0o644,
                    1000,
                    1000,
                    mtime_secs,
                    mtime_nanos,
                    "",
                    &json_data,
                );
                write_tar_spec(
                    w,
                    2,
                    "links/sym",
                    0o777,
                    1000,
                    1000,
                    mtime_secs,
                    mtime_nanos,
                    &long_link,
                    &[],
                );
            },
            |w| {
                w.write_u8(wrap_tag);
                w.write_bool(true);
            },
            ProduceDeterminism::ByteIdentical,
            None,
            None,
        );
    }

    reg.add_cross_dotrs_to_orig(
        "System.Formats.Tar",
        "Formats.Tar.Inspect",
        "tar_dotrs_to_orig_ustar",
        CompareMode::Exact,
        "dotrs TarWriter(USTAR) -> .NET TarReader",
        "Formats.Tar.Create",
        |w| {
            w.write_u8(1); // Ustar
            w.write_u8(0);
            w.write_u32(2);
            write_tar_spec(
                w,
                0,
                "dir/hello.txt",
                0o644,
                100,
                200,
                mtime_secs,
                0,
                "",
                b"ustar-body",
            );
            write_tar_spec(
                w,
                1,
                "dir/empty_sub/",
                0o755,
                100,
                200,
                mtime_secs,
                0,
                "",
                &[],
            );
        },
        |w| {
            w.write_u8(0);
            w.write_bool(false);
        },
        ProduceDeterminism::ByteIdentical,
        None,
        None,
    );

    // 3. Exact: TarFile ディレクトリ往復（.tar / .tar.gz / .tar.zst）
    let rt_paths = [String::from("root.txt"), String::from("nested/日本語.txt")];
    let rt_payloads = [b"tar-root".to_vec(), json_data.clone()];
    for (wrap_tag, ext) in [(0u8, "tar"), (1, "tar_gz"), (2, "tar_zst")] {
        reg.add(
            "System.Formats.Tar",
            "Formats.Tar.DirectoryRoundTrip",
            format!("tarfile_directory_roundtrip_{ext}"),
            CompareMode::Exact,
            format!("TarFile ディレクトリ往復 (.{ext})"),
            |w| {
                w.write_u8(wrap_tag);
                w.write_string_array(&rt_paths);
                w.write_bytes_array(&rt_payloads);
                w.write_bool(false);
            },
        );
    }

    // 4. Error ケース（USTAR チェックサム改ざん・不正 PAX レコード長・途中切断 EOF）
    let valid_tar = finish_raw_tar(build_raw_ustar_entry_block(
        b"ok.txt",
        b'0',
        &[],
        b"hello-tar",
    ));
    reg.add(
        "System.Formats.Tar",
        "Formats.Tar.Inspect",
        "err_tar_bad_checksum",
        CompareMode::Error,
        "USTAR チェックサム改ざん",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_bytes(&flip_bit(&valid_tar, 150, 0x01));
        },
    );

    let bad_pax_data = b"999 path=broken\n"; // 長さ宣言 999 != 実長
    let mut bad_pax_tar = build_raw_ustar_entry_block(b"PaxHeaders/bad", b'x', &[], bad_pax_data);
    bad_pax_tar.extend_from_slice(&build_raw_ustar_entry_block(b"file.txt", b'0', &[], b"x"));
    let bad_pax_tar = finish_raw_tar(bad_pax_tar);
    reg.add(
        "System.Formats.Tar",
        "Formats.Tar.Inspect",
        "err_tar_invalid_pax_length",
        CompareMode::Error,
        "不正 PAX レコード長",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            w.write_bytes(&bad_pax_tar);
        },
    );

    reg.add(
        "System.Formats.Tar",
        "Formats.Tar.Inspect",
        "err_tar_truncated_eof",
        CompareMode::Error,
        "途中切断 EOF",
        |w| {
            w.write_u8(0);
            w.write_bool(false);
            let cut = valid_tar.get(..256).unwrap_or(&[]);
            w.write_bytes(cut);
        },
    );

    // 5. Changed / DotrsOnly: 非 UTF-8 旧 TAR 復元、PAX macOS NFD Auto、SymlinkPolicy、Quota
    let cp932_name: [u8; 10] = [0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA, 0x2E, 0x74, 0x78, 0x74];
    let cp932_tar = finish_raw_tar(build_raw_ustar_entry_block(
        &cp932_name,
        b'0',
        &[],
        b"cp932",
    ));
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.InspectEncodingAndPax",
        "changed_tar_cp932_auto_decode",
        CompareMode::DotrsOnly,
        "旧 USTAR CP932 ファイル名の自動復元",
        |w| w.write_bytes(&cp932_tar),
        verify_tar_jp_name,
    );

    let eucjp_name: [u8; 10] = [0xC6, 0xFC, 0xCB, 0xDC, 0xB8, 0xEC, 0x2E, 0x74, 0x78, 0x74];
    let eucjp_tar = finish_raw_tar(build_raw_ustar_entry_block(
        &eucjp_name,
        b'0',
        &[],
        b"eucjp",
    ));
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.InspectEncodingAndPax",
        "changed_tar_eucjp_auto_decode",
        CompareMode::DotrsOnly,
        "旧 USTAR EUC-JP ファイル名の自動復元",
        |w| w.write_bytes(&eucjp_tar),
        verify_tar_jp_name,
    );

    let nfd_tar_name = "か\u{3099}き\u{3099}ハ\u{309A}.txt";
    let macos_pax_tar = build_raw_pax_with_attr(
        "LIBARCHIVE.xattr.com.apple.quarantine",
        "0081;00000000;Safari;",
        nfd_tar_name.as_bytes(),
        b"macos-pax-nfd",
    );
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.ExtractNormalization",
        "dotrs_tar_pax_macos_nfd_auto",
        CompareMode::DotrsOnly,
        "PAX com.apple.* シグネチャによる単一パス NFD Auto 正規化",
        |w| {
            w.write_u8(0); // Auto
            w.write_bytes(&macos_pax_tar);
        },
        verify_tar_nfd_composed,
    );

    let sym_tar = finish_raw_tar(build_raw_ustar_entry_block(
        b"evil_link",
        b'2',
        b"/etc/passwd",
        &[],
    ));
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.ExtractSecurity",
        "dotrs_tar_symlink_policy_reject",
        CompareMode::DotrsOnly,
        "SymlinkPolicy::Reject によるシンボリックリンク拒否",
        |w| {
            w.write_u8(0); // Reject
            w.write_option(None::<&u32>, |ww, v| ww.write_u32(*v));
            w.write_option(None::<&u64>, |ww, v| ww.write_u64(*v));
            w.write_bytes(&sym_tar);
        },
        verify_tar_symlink_rejected,
    );

    let quota_tar_blocks = {
        let mut b = build_raw_ustar_entry_block(b"a.bin", b'0', &[], &alloc::vec![b'A'; 4096]);
        b.extend_from_slice(&build_raw_ustar_entry_block(
            b"b.bin",
            b'0',
            &[],
            &alloc::vec![b'B'; 4096],
        ));
        finish_raw_tar(b)
    };
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.ExtractSecurity",
        "dotrs_tar_quota_exceeded_cleanup",
        CompareMode::DotrsOnly,
        "ArchiveQuota max_total_size=2048 超過遮断",
        |w| {
            w.write_u8(0);
            w.write_option(None::<&u32>, |ww, v| ww.write_u32(*v));
            w.write_option(Some(&2048u64), |ww, v| ww.write_u64(*v));
            w.write_bytes(&quota_tar_blocks);
        },
        verify_tar_quota_exceeded,
    );

    let trap_tar = finish_raw_tar(build_raw_ustar_entry_block(
        b"sub/escaped.txt",
        b'0',
        &[],
        b"trap",
    ));
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.ExtractSymlinkParentTrap",
        "dotrs_tar_symlink_parent_trap_blocked",
        CompareMode::DotrsOnly,
        "親ディレクトリ Symlink 踏台時の UnsafePath 即遮断",
        |w| w.write_bytes(&trap_tar),
        verify_tar_trap_blocked,
    );

    let slip_tar = finish_raw_tar(build_raw_ustar_entry_block(
        b"../escape.txt",
        b'0',
        &[],
        b"evil",
    ));
    reg.add_with_verifier(
        "System.Formats.Tar",
        "Formats.Tar.ExtractToTemp",
        "changed_tar_zip_slip_blocked",
        CompareMode::Changed,
        "TAR ../escape.txt Zip Slip 遮断",
        |w| w.write_bytes(&slip_tar),
        verify_tar_slip_rejected,
    );
}

fn write_tar_spec(
    w: &mut PayloadWriter,
    entry_type: u8,
    name: &str,
    mode: u32,
    uid: u64,
    gid: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    link_name: &str,
    data: &[u8],
) {
    w.write_u8(entry_type);
    w.write_str(name);
    w.write_u32(mode);
    w.write_u64(uid);
    w.write_u64(gid);
    w.write_i64(mtime_secs);
    w.write_u32(mtime_nanos);
    w.write_str(link_name);
    w.write_bytes(data);
}

fn verify_tar_jp_name(resp: &FourEnvResponses) -> Result<(), String> {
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
        let _is_macos = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let names = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if names.first().map(String::as_str) != Some("日本語.txt") {
            return Err(format!("[{env}] 復元名不一致: {names:?}"));
        }
    }
    Ok(())
}

fn verify_tar_nfd_composed(resp: &FourEnvResponses) -> Result<(), String> {
    let expected = "がぎパ.txt";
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
        let paths = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if paths.first().map(String::as_str) != Some(expected) {
            return Err(format!("[{env}] TAR NFD Auto 合成不一致: {paths:?}"));
        }
    }
    Ok(())
}

fn verify_tar_symlink_rejected(resp: &FourEnvResponses) -> Result<(), String> {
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
        let rejected = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let kind = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        if !rejected || kind != "UnsafePath" {
            return Err(format!(
                "[{env}] Symlink 拒否不一致: rejected={rejected}, kind={kind}"
            ));
        }
    }
    Ok(())
}

fn verify_tar_quota_exceeded(resp: &FourEnvResponses) -> Result<(), String> {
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
        let rejected = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let kind = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        if !rejected || kind != "QuotaExceeded" {
            return Err(format!(
                "[{env}] Quota 不一致: rejected={rejected}, kind={kind}"
            ));
        }
    }
    Ok(())
}

fn verify_tar_trap_blocked(resp: &FourEnvResponses) -> Result<(), String> {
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
        let kind = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        let created = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let intact = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        if !intact {
            return Err(format!("[{env}] 外部ディレクトリが汚染されました"));
        }
        if created && kind != "UnsafePath" {
            return Err(format!(
                "[{env}] TAR Symlink 踏台が UnsafePath で遮断されませんでした: {kind}"
            ));
        }
        if !created && env != "dotrs-win" {
            return Err(format!(
                "[{env}] Linux で symlink 作成に失敗しました: {kind}"
            ));
        }
    }
    Ok(())
}

fn verify_tar_slip_rejected(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] Zip Slip 遮断 (ExpectedError) を期待しましたが {:?} でした",
                out.status
            ));
        }
    }
    Ok(())
}
