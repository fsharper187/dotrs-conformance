use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    ArchiveQuota, ExtractOptions, UnicodeNameNormalization, ZipArchive, ZipFile,
};
use dotrs::System::IO::{Cursor, Directory, File, IoErrorKind, Read};

use crate::handlers::conf_22_compression_streams_http::common::{
    collect_dir_files_sorted, collect_dir_rel_paths_sorted, compression_err_outcome, with_temp_dir,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "Compression.Zip.InspectDefaultEncoding",
        handle_inspect_default_encoding,
    );
    reg.register(
        "Compression.Zip.ExtractNormalization",
        handle_extract_normalization,
    );
    reg.register("Compression.Zip.ExtractToTemp", handle_extract_to_temp);
    reg.register(
        "Compression.Zip.ExtractWithQuota",
        handle_extract_with_quota,
    );
    reg.register(
        "Compression.Zip.ExtractSymlinkParentTrap",
        handle_extract_symlink_parent_trap,
    );
}

fn handle_inspect_default_encoding(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut archive = match ZipArchive::open(Cursor::new(zip_bytes)) {
        Ok(a) => a,
        Err(e) => return compression_err_outcome(&e),
    };

    let is_macos = archive.is_macos_origin();
    let names: Vec<String> = archive
        .entries()
        .iter()
        .map(|m| m.name().to_string())
        .collect();
    let composed: Vec<String> = archive
        .entries()
        .iter()
        .map(|m| m.composed_name())
        .collect();
    let mut contents: Vec<Vec<u8>> = Vec::with_capacity(names.len());
    for idx in 0..names.len() {
        let mut er = match archive.open_entry(idx) {
            Ok(r) => r,
            Err(e) => return compression_err_outcome(&e),
        };
        let mut buf = Vec::new();
        if let Err(e) = er.read_to_end(&mut buf) {
            return RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind()));
        }
        contents.push(buf);
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(is_macos);
        w.write_string_array(&names);
        w.write_string_array(&composed);
        w.write_bytes_array(&contents);
    })
}

fn handle_extract_normalization(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let norm_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mode = match norm_tag {
        0 => UnicodeNameNormalization::Auto,
        1 => UnicodeNameNormalization::ComposeVoicedMarks,
        2 => UnicodeNameNormalization::Preserve,
        _ => return RpcOutcome::fatal("未知の UnicodeNameNormalization タグです"),
    };

    with_temp_dir(|dir| {
        let zip_path = dir.path().join("input.zip");
        let dst_dir = dir.path().join("out");
        Directory::create_all(&dst_dir).map_err(|e| format!("展開先作成失敗: {e}"))?;
        File::write_all_bytes(&zip_path, zip_bytes).map_err(|e| format!("ZIP 書込失敗: {e}"))?;

        let opts = ExtractOptions::new()
            .with_overwrite(true)
            .with_unicode_normalization(mode);
        ZipFile::extract_to_directory_with_options(&zip_path, &dst_dir, opts)
            .map_err(|e| format!("{:?}: {}", e.kind(), e.message()))?;

        let paths = collect_dir_rel_paths_sorted(dst_dir.as_path())
            .map_err(|e| format!("展開パス収集失敗: {e}"))?;
        Ok(RpcOutcome::ok_with(|w| w.write_string_array(&paths)))
    })
}

fn handle_extract_to_temp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let zip_path = dir.path().join("input.zip");
        let dst_dir = dir.path().join("out");
        Directory::create_all(&dst_dir).map_err(|e| format!("展開先作成失敗: {e}"))?;
        File::write_all_bytes(&zip_path, zip_bytes).map_err(|e| format!("ZIP 書込失敗: {e}"))?;

        ZipFile::extract_to_directory_with_options(
            &zip_path,
            &dst_dir,
            ExtractOptions::new().with_overwrite(true),
        )
        .map_err(|e| format!("{:?}: {}", e.kind(), e.message()))?;

        let files = collect_dir_files_sorted(dst_dir.as_path())
            .map_err(|e| format!("展開結果収集失敗: {e}"))?;
        let out_paths: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
        let out_bytes: Vec<Vec<u8>> = files.into_iter().map(|(_, b)| b).collect();

        Ok(RpcOutcome::ok_with(|w| {
            w.write_string_array(&out_paths);
            w.write_bytes_array(&out_bytes);
        }))
    })
}

fn handle_extract_with_quota(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let max_entries = match reader.read_option(|r| r.read_u32()) {
        Ok(v) => v.map(|n| n as usize),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_entry_size = match reader.read_option(|r| r.read_u64()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_total_size = match reader.read_option(|r| r.read_u64()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_ratio = match reader.read_option(|r| r.read_u32()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let zip_path = dir.path().join("quota.zip");
        let dst_dir = dir.path().join("out");
        Directory::create_all(&dst_dir).map_err(|e| format!("展開先作成失敗: {e}"))?;
        File::write_all_bytes(&zip_path, zip_bytes).map_err(|e| format!("ZIP 書込失敗: {e}"))?;

        let quota = ArchiveQuota::new()
            .with_max_entries(max_entries)
            .with_max_entry_size(max_entry_size)
            .with_max_total_size(max_total_size)
            .with_max_compression_ratio(max_ratio);
        let opts = ExtractOptions::new().with_quota(quota);

        match ZipFile::extract_to_directory_with_options(&zip_path, &dst_dir, opts) {
            Ok(()) => Ok(RpcOutcome::ok_with(|w| {
                w.write_bool(false);
                w.write_str("succeeded");
                w.write_u32(0);
            })),
            Err(e) => {
                let leftovers = collect_dir_rel_paths_sorted(dst_dir.as_path()).unwrap_or_default();
                let leftover_count = u32::try_from(leftovers.len()).unwrap_or(u32::MAX);
                Ok(RpcOutcome::ok_with(|w| {
                    w.write_bool(true);
                    w.write_str(&format!("{:?}", e.kind()));
                    w.write_u32(leftover_count);
                }))
            }
        }
    })
}

fn handle_extract_symlink_parent_trap(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let zip_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let outside = dir.path().join("outside");
        let dst_dir = dir.path().join("out");
        let trap_link = dst_dir.join("sub");
        let zip_path = dir.path().join("trap.zip");
        Directory::create_all(&outside).map_err(|e| format!("outside 作成失敗: {e}"))?;
        Directory::create_all(&dst_dir).map_err(|e| format!("out 作成失敗: {e}"))?;
        File::write_all_bytes(&zip_path, zip_bytes).map_err(|e| format!("ZIP 書込失敗: {e}"))?;

        match Directory::create_symlink(&outside, &trap_link) {
            Ok(()) => {}
            Err(e) if e.kind() == IoErrorKind::PermissionDenied => {
                return Ok(RpcOutcome::ok_with(|w| {
                    w.write_str("permission_denied");
                    w.write_bool(false);
                    w.write_bool(true);
                }));
            }
            Err(e) => return Err(format!("symlink 作成失敗: {e}")),
        }

        let extract_res = ZipFile::extract_to_directory(&zip_path, &dst_dir);
        let rejected_kind = match extract_res {
            Ok(()) => String::from("accepted"),
            Err(e) => format!("{:?}", e.kind()),
        };
        let outside_files = collect_dir_rel_paths_sorted(outside.as_path()).unwrap_or_default();
        let outside_intact = outside_files.is_empty();

        Ok(RpcOutcome::ok_with(|w| {
            w.write_str(&rejected_kind);
            w.write_bool(true);
            w.write_bool(outside_intact);
        }))
    })
}
