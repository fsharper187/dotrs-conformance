use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::Formats::Tar::{TarFile, TarReader};
use dotrs::System::IO::Compression::{
    ArchiveQuota, ExtractOptions, SymlinkPolicy, UnicodeNameNormalization,
};
use dotrs::System::IO::{Cursor, Directory, File, IoErrorKind};

use crate::handlers::conf_22_compression_streams_http::common::{
    collect_dir_files_sorted, collect_dir_rel_paths_sorted, compression_err_outcome, with_temp_dir,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "Formats.Tar.InspectEncodingAndPax",
        handle_inspect_encoding_and_pax,
    );
    reg.register("Formats.Tar.ExtractToTemp", handle_extract_to_temp);
    reg.register(
        "Formats.Tar.ExtractNormalization",
        handle_extract_normalization,
    );
    reg.register("Formats.Tar.ExtractSecurity", handle_extract_security);
    reg.register(
        "Formats.Tar.ExtractSymlinkParentTrap",
        handle_extract_symlink_parent_trap,
    );
}

fn handle_inspect_encoding_and_pax(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let tar_bytes = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut tar_reader = TarReader::new(Cursor::new(tar_bytes));
    let mut names: Vec<String> = Vec::new();
    let mut composed: Vec<String> = Vec::new();
    let mut contents: Vec<Vec<u8>> = Vec::new();
    loop {
        match tar_reader.get_next_entry() {
            Ok(Some(entry)) => {
                names.push(entry.name().to_string());
                composed.push(entry.composed_name());
                contents.push(entry.into_data());
            }
            Ok(None) => break,
            Err(e) => return compression_err_outcome(&e),
        }
    }
    let is_macos = tar_reader.is_macos_origin();

    RpcOutcome::ok_with(|w| {
        w.write_bool(is_macos);
        w.write_string_array(&names);
        w.write_string_array(&composed);
        w.write_bytes_array(&contents);
    })
}

fn handle_extract_to_temp(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let tar_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let tar_path = dir.path().join("input.tar");
        let dst_dir = dir.path().join("out");
        Directory::create_all(&dst_dir).map_err(|e| format!("展開先作成失敗: {e}"))?;
        File::write_all_bytes(&tar_path, tar_bytes).map_err(|e| format!("TAR 書込失敗: {e}"))?;

        TarFile::extract_to_directory(&tar_path, &dst_dir)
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

fn handle_extract_normalization(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let norm_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tar_bytes = match reader.read_bytes() {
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
        let tar_path = dir.path().join("nfd.tar");
        let dst_dir = dir.path().join("out");
        Directory::create_all(&dst_dir).map_err(|e| format!("展開先作成失敗: {e}"))?;
        File::write_all_bytes(&tar_path, tar_bytes).map_err(|e| format!("TAR 書込失敗: {e}"))?;

        let opts = ExtractOptions::new()
            .with_overwrite(true)
            .with_unicode_normalization(mode);
        TarFile::extract_to_directory_with_options(&tar_path, &dst_dir, opts)
            .map_err(|e| format!("{:?}: {}", e.kind(), e.message()))?;

        let paths = collect_dir_rel_paths_sorted(dst_dir.as_path())
            .map_err(|e| format!("展開パス収集失敗: {e}"))?;
        Ok(RpcOutcome::ok_with(|w| w.write_string_array(&paths)))
    })
}

fn handle_extract_security(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let symlink_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_entries = match reader.read_option(|r| r.read_u32()) {
        Ok(v) => v.map(|n| n as usize),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let max_total_size = match reader.read_option(|r| r.read_u64()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let tar_bytes = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let policy = match symlink_tag {
        0 => SymlinkPolicy::Reject,
        1 => SymlinkPolicy::Ignore,
        _ => return RpcOutcome::fatal("未知の SymlinkPolicy タグです"),
    };

    with_temp_dir(|dir| {
        let tar_path = dir.path().join("sec.tar");
        let dst_dir = dir.path().join("out");
        Directory::create_all(&dst_dir).map_err(|e| format!("展開先作成失敗: {e}"))?;
        File::write_all_bytes(&tar_path, tar_bytes).map_err(|e| format!("TAR 書込失敗: {e}"))?;

        let quota = ArchiveQuota::new()
            .with_max_entries(max_entries)
            .with_max_total_size(max_total_size);
        let opts = ExtractOptions::new()
            .with_symlink_policy(policy)
            .with_quota(quota);

        match TarFile::extract_to_directory_with_options(&tar_path, &dst_dir, opts) {
            Ok(()) => {
                let paths = collect_dir_rel_paths_sorted(dst_dir.as_path()).unwrap_or_default();
                Ok(RpcOutcome::ok_with(|w| {
                    w.write_bool(false);
                    w.write_str("succeeded");
                    w.write_string_array(&paths);
                }))
            }
            Err(e) => {
                let paths = collect_dir_rel_paths_sorted(dst_dir.as_path()).unwrap_or_default();
                Ok(RpcOutcome::ok_with(|w| {
                    w.write_bool(true);
                    w.write_str(&format!("{:?}", e.kind()));
                    w.write_string_array(&paths);
                }))
            }
        }
    })
}

fn handle_extract_symlink_parent_trap(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let tar_bytes = match reader.read_bytes() {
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
        let tar_path = dir.path().join("trap.tar");
        Directory::create_all(&outside).map_err(|e| format!("outside 作成失敗: {e}"))?;
        Directory::create_all(&dst_dir).map_err(|e| format!("out 作成失敗: {e}"))?;
        File::write_all_bytes(&tar_path, tar_bytes).map_err(|e| format!("TAR 書込失敗: {e}"))?;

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

        let res = TarFile::extract_to_directory(&tar_path, &dst_dir);
        let rejected_kind = match res {
            Ok(()) => String::from("accepted"),
            Err(e) => format!("{:?}", e.kind()),
        };
        let outside_files = collect_dir_rel_paths_sorted(outside.as_path()).unwrap_or_default();
        Ok(RpcOutcome::ok_with(|w| {
            w.write_str(&rejected_kind);
            w.write_bool(true);
            w.write_bool(outside_files.is_empty());
        }))
    })
}
