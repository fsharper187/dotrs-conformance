mod ext;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Formats::Tar::{
    TarCompression, TarCreateOptions, TarEntry, TarEntryType, TarFile, TarFormat, TarReader,
    TarWriter,
};
use dotrs::System::IO::Compression::{
    CompressionLevel, CompressionMode, GZipStream, ZstandardStream,
};
use dotrs::System::IO::{Cursor, Read};
use dotrs::System::UtcDateTime;

use crate::handlers::conf_22_compression_streams_http::common::{
    collect_dir_files_sorted, compression_err_outcome, populate_dir_files, with_temp_dir,
};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// Suite 05 (Tar): System::Formats::Tar 相互運用・文字コード・NFD・セキュリティハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register("Formats.Tar.Create", handle_tar_create);
    reg.register("Formats.Tar.Inspect", handle_tar_inspect);
    reg.register(
        "Formats.Tar.DirectoryRoundTrip",
        handle_directory_round_trip,
    );
    ext::register(reg);
}

fn handle_tar_create(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let format_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let wrap_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let entry_count = match reader.read_u32() {
        Ok(v) => v as usize,
        Err(e) => return RpcOutcome::fatal(&e),
    };

    let mut entries = Vec::with_capacity(entry_count.min(4096));
    for _ in 0..entry_count {
        let type_tag = match reader.read_u8() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let name = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let mode = match reader.read_u32() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let uid = match reader.read_u64() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let gid = match reader.read_u64() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let mtime_secs = match reader.read_i64() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let mtime_nanos = match reader.read_u32() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let link_name = match reader.read_string() {
            Ok(v) => v,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let data = match reader.read_bytes() {
            Ok(v) => v.to_vec(),
            Err(e) => return RpcOutcome::fatal(&e),
        };

        let entry_type = match decode_entry_type(type_tag) {
            Ok(t) => t,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        let mut entry = match TarEntry::new(entry_type, name) {
            Ok(e) => e,
            Err(e) => return compression_err_outcome(&e),
        };
        entry.set_mode(mode);
        entry.set_uid_gid(uid, gid);
        let total_nanos = i128::from(mtime_secs)
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(mtime_nanos));
        entry.set_modified_time(Some(UtcDateTime::from_unix_nanos(total_nanos)));
        if matches!(
            entry_type,
            TarEntryType::SymbolicLink | TarEntryType::HardLink
        ) {
            if let Err(e) = entry.set_link_name(Some(link_name)) {
                return compression_err_outcome(&e);
            }
        } else if entry_type == TarEntryType::RegularFile {
            entry.set_data(data);
        }
        entries.push(entry);
    }
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let format = match format_tag {
        0 => TarFormat::Pax,
        1 => TarFormat::Ustar,
        _ => return RpcOutcome::fatal("未知の TAR format タグです"),
    };

    let mut writer = TarWriter::with_format(Vec::new(), format);
    for entry in &entries {
        if let Err(e) = writer.write_entry(entry) {
            return compression_err_outcome(&e);
        }
    }
    let raw_tar = match writer.finish() {
        Ok(b) => b,
        Err(e) => return compression_err_outcome(&e),
    };

    let wrapped = match wrap_tag {
        0 => Ok(raw_tar),
        1 => {
            let mut gz = GZipStream::with_level(Vec::new(), CompressionLevel::Optimal);
            match dotrs::System::IO::Write::write_all(&mut gz, &raw_tar) {
                Ok(()) => gz.finish(),
                Err(e) => return RpcOutcome::expected_error(&format!("GZip ラップ書込失敗: {e}")),
            }
        }
        2 => {
            let mut zs = ZstandardStream::with_level(Vec::new(), CompressionLevel::Level(3));
            match dotrs::System::IO::Write::write_all(&mut zs, &raw_tar) {
                Ok(()) => zs.finish(),
                Err(e) => return RpcOutcome::expected_error(&format!("Zstd ラップ書込失敗: {e}")),
            }
        }
        _ => return RpcOutcome::fatal("未知の TAR wrap タグです"),
    };

    match wrapped {
        Ok(bytes) => RpcOutcome::ok_with(|w| w.write_bytes(&bytes)),
        Err(e) => compression_err_outcome(&e),
    }
}

fn handle_tar_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let wrap_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_subsec = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let archive_bytes = match reader.read_bytes() {
        Ok(v) => v.to_vec(),
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let raw_tar = match unwrap_tar_bytes(wrap_tag, archive_bytes) {
        Ok(b) => b,
        Err(out) => return out,
    };

    let mut tar_reader = TarReader::new(Cursor::new(raw_tar));
    let mut entries = Vec::new();
    loop {
        match tar_reader.get_next_entry() {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => break,
            Err(e) => return compression_err_outcome(&e),
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_u32(u32::try_from(entries.len()).unwrap_or(u32::MAX));
        for entry in &entries {
            let mtime = entry.modified_time().unwrap_or(UtcDateTime::UNIX_EPOCH);
            let mtime_secs = mtime.unix_secs();
            let mtime_nanos = if include_subsec {
                mtime.subsec_nanos()
            } else {
                0
            };
            let data = if entry.entry_type() == TarEntryType::RegularFile {
                entry.data()
            } else {
                &[]
            };
            w.write_str(entry.name());
            w.write_u8(encode_entry_type(entry.entry_type()));
            w.write_u64(data.len() as u64);
            w.write_u32(entry.mode());
            w.write_u64(entry.uid());
            w.write_u64(entry.gid());
            w.write_i64(mtime_secs);
            w.write_u32(mtime_nanos);
            w.write_str(entry.link_name().unwrap_or(""));
            w.write_bytes(data);
        }
    })
}

fn handle_directory_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let wrap_tag = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let rel_paths = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let payloads = match reader.read_bytes_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let include_base_dir = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let (ext_name, compression) = match wrap_tag {
        0 => ("archive.tar", TarCompression::None),
        1 => ("archive.tar.gz", TarCompression::GZip),
        2 => ("archive.tar.zst", TarCompression::Zstandard),
        _ => return RpcOutcome::fatal("未知の TAR wrap タグです"),
    };

    with_temp_dir(|dir| {
        let src_dir = dir.path().join("src_data");
        let arc_path = dir.path().join(ext_name);
        let dst_dir = dir.path().join("dst_data");
        populate_dir_files(src_dir.as_path(), &rel_paths, &payloads)?;

        let opts = TarCreateOptions::new()
            .with_compression(compression)
            .with_include_base_dir(include_base_dir);
        TarFile::create_from_directory_with_options(&src_dir, &arc_path, opts)
            .map_err(|e| format!("{:?}: {}", e.kind(), e.message()))?;

        TarFile::extract_to_directory(&arc_path, &dst_dir)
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

fn unwrap_tar_bytes(wrap_tag: u8, archive_bytes: Vec<u8>) -> Result<Vec<u8>, RpcOutcome> {
    match wrap_tag {
        0 => Ok(archive_bytes),
        1 => {
            let mut gz = GZipStream::new(Cursor::new(archive_bytes), CompressionMode::Decompress);
            let mut out = Vec::new();
            gz.read_to_end(&mut out)
                .map_err(|e| RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())))?;
            Ok(out)
        }
        2 => {
            let mut zs =
                ZstandardStream::new(Cursor::new(archive_bytes), CompressionMode::Decompress);
            let mut out = Vec::new();
            zs.read_to_end(&mut out)
                .map_err(|e| RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())))?;
            Ok(out)
        }
        _ => Err(RpcOutcome::fatal("未知の TAR wrap タグです")),
    }
}

fn decode_entry_type(tag: u8) -> Result<TarEntryType, String> {
    match tag {
        0 => Ok(TarEntryType::RegularFile),
        1 => Ok(TarEntryType::Directory),
        2 => Ok(TarEntryType::SymbolicLink),
        3 => Ok(TarEntryType::HardLink),
        4 => Ok(TarEntryType::Fifo),
        _ => Err(format!("未知の TarEntryType タグです: {tag}")),
    }
}

fn encode_entry_type(t: TarEntryType) -> u8 {
    match t {
        TarEntryType::RegularFile => 0,
        TarEntryType::Directory => 1,
        TarEntryType::SymbolicLink => 2,
        TarEntryType::HardLink => 3,
        TarEntryType::Fifo => 4,
        TarEntryType::CharacterDevice => 5,
        TarEntryType::BlockDevice => 6,
        TarEntryType::Other(_) => 255,
    }
}
