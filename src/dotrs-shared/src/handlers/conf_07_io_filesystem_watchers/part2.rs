use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, AsyncWrite, Directory, File, FileType, IoErrorKind};
use dotrs::System::Threading::block_on;
use dotrs::System::UtcDateTime;

use super::{file_type_code, with_temp_dir};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.IO.File.MetadataAndAttributes",
        handle_metadata_and_attributes,
    );
    reg.register("System.IO.File.SetReadOnly", handle_set_readonly);
    reg.register("System.IO.File.SetModified", handle_set_modified);
    reg.register(
        "System.IO.File.MetadataNotFoundError",
        handle_metadata_not_found_error,
    );
    reg.register(
        "System.IO.File.MetadataTimestampsJst",
        handle_metadata_timestamps_jst,
    );
    reg.register("System.IO.File.CopyRenameDelete", handle_copy_rename_delete);
    reg.register(
        "System.IO.File.CopyRenameDeleteErrors",
        handle_copy_rename_delete_errors,
    );
    reg.register("System.IO.File.DeleteMissing", handle_delete_missing);
    reg.register("System.IO.File.HardLink", handle_hard_link);
    reg.register(
        "System.IO.File.SymlinkAndReadLink",
        handle_symlink_and_read_link,
    );
    reg.register("System.IO.File.AsyncAllOps", handle_async_all_ops);
    reg.register(
        "System.IO.File.AsyncReadTextInvalidUtf8Error",
        handle_async_read_text_invalid_utf8_error,
    );
    reg.register(
        "System.IO.File.AsyncStreamsAndAtomic",
        handle_async_streams_and_atomic,
    );
}

fn handle_metadata_and_attributes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let content = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let file_path = dir.path().join("meta.bin");
        let sub_dir_path = dir.path().join("subdir");
        File::write_all_bytes(&file_path, content)?;
        Directory::create(&sub_dir_path)?;

        let fm = File::metadata(&file_path)?;
        let dm = File::metadata(&sub_dir_path)?;

        Ok(RpcOutcome::ok_with(|w| {
            w.write_u8(file_type_code(fm.file_type()));
            w.write_bool(fm.is_file());
            w.write_bool(fm.is_dir());
            w.write_bool(fm.is_symlink());
            w.write_u64(fm.len());
            w.write_bool(fm.is_empty());
            w.write_bool(fm.is_readonly());
            w.write_bool(fm.modified().is_some());
            w.write_u8(file_type_code(dm.file_type()));
            w.write_bool(dm.is_file());
            w.write_bool(dm.is_dir());
            w.write_bool(dm.is_symlink());
            w.write_bool(dm.modified().is_some());
        }))
    })
}

fn handle_set_readonly(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("ro.txt");
        File::write_all_text(&path, "ro")?;

        File::set_readonly(&path, true)?;
        let after_true = File::metadata(&path)?.is_readonly();

        File::set_readonly(&path, false)?;
        let after_false = File::metadata(&path)?.is_readonly();

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(after_true);
            w.write_bool(after_false);
        }))
    })
}

fn handle_set_modified(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let unix_secs = match reader.read_i64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("mtime.txt");
        File::write_all_text(&path, "time")?;
        let utc = UtcDateTime::from_unix_secs(unix_secs);
        File::set_modified(&path, utc)?;

        let meta = File::metadata(&path)?;
        let has_modified = meta.modified().is_some();
        let actual_secs = meta.modified().map(|dt| dt.unix_secs()).unwrap_or(0);

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(has_modified);
            w.write_i64(actual_secs);
        }))
    })
}

fn handle_metadata_not_found_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let missing = dir.path().join("missing_meta.txt");
        match op {
            0 => {
                let _ = File::metadata(&missing)?;
            }
            1 => {
                File::set_readonly(&missing, true)?;
            }
            2 => {
                File::set_modified(&missing, UtcDateTime::UNIX_EPOCH)?;
            }
            _ => return Ok(RpcOutcome::fatal("不明な操作コードです")),
        }
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_metadata_timestamps_jst(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("jst_meta.txt");
        File::write_all_text(&path, "jst")?;
        if let Some(utc) = UtcDateTime::from_ymd_hms(2025, 3, 15, 12, 34, 56) {
            File::set_modified(&path, utc)?;
        }
        let meta = File::metadata(&path)?;
        let Some(mod_utc) = meta.modified() else {
            return Ok(RpcOutcome::expected_error("modified() が None でした"));
        };
        let Some(mod_jst) = meta.modified_jst() else {
            return Ok(RpcOutcome::expected_error("modified_jst() が None でした"));
        };
        if mod_jst.to_utc() != mod_utc {
            return Ok(RpcOutcome::expected_error(
                "modified_jst と modified が一致しません",
            ));
        }
        if meta.created().is_some() != meta.created_jst().is_some() {
            return Ok(RpcOutcome::expected_error(
                "created と created_jst の有無が不一致です",
            ));
        }
        if let (Some(c_utc), Some(c_jst)) = (meta.created(), meta.created_jst())
            && c_jst.to_utc() != c_utc
        {
            return Ok(RpcOutcome::expected_error(
                "created_jst と created が一致しません",
            ));
        }
        Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
    })
}

fn handle_copy_rename_delete(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let src = dir.path().join("src.txt");
        let dst = dir.path().join("dst.txt");
        let moved = dir.path().join("moved.txt");

        File::write_all_text(&src, "V1")?;
        File::write_all_text(&dst, "OLD")?;

        let overwrite_false_errored = match File::copy(&src, &dst, false) {
            Err(e) => e.kind() == IoErrorKind::AlreadyExists,
            Ok(()) => false,
        };

        File::write_all_text(&src, "V2_UTF8_日本語")?;
        File::copy(&src, &dst, true)?;
        let copied_text = File::read_all_text(&dst)?;

        File::rename(&dst, &moved)?;
        let dst_exists_after_rename = File::exists(&dst);
        let moved_exists_after_rename = File::exists(&moved);
        let renamed_text = File::read_all_text(&moved)?;

        File::delete(&moved)?;
        let exists_after_delete = File::exists(&moved);

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(overwrite_false_errored);
            w.write_str(&copied_text);
            w.write_bool(dst_exists_after_rename);
            w.write_bool(moved_exists_after_rename);
            w.write_str(&renamed_text);
            w.write_bool(exists_after_delete);
        }))
    })
}

fn handle_copy_rename_delete_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let missing = dir.path().join("nope.txt");
        let other = dir.path().join("other.txt");
        match op {
            0 => File::copy(&missing, &other, true)?,
            1 => File::rename(&missing, &other)?,
            _ => return Ok(RpcOutcome::fatal("不明な操作コードです")),
        }
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_delete_missing(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let missing = dir.path().join("nope_del.txt");
        File::delete(&missing)?;
        Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
    })
}

fn handle_hard_link(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let orig = dir.path().join("orig.txt");
        let hard = dir.path().join("hard.txt");
        let missing = dir.path().join("missing_orig.txt");

        File::write_all_text(&orig, "HARD_LINK_DATA_日本語")?;
        File::create_hard_link(&orig, &hard)?;

        let dup_err = File::create_hard_link(&orig, &hard)
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::AlreadyExists);
        let missing_err = File::create_hard_link(&missing, dir.path().join("h2.txt"))
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::NotFound);

        File::delete(&orig)?;
        let content = File::read_all_text(&hard)?;
        if !dup_err || !missing_err || content != "HARD_LINK_DATA_日本語" {
            return Ok(RpcOutcome::expected_error("ハードリンク検証に失敗しました"));
        }

        Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
    })
}

fn handle_symlink_and_read_link(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let target = dir.path().join("target.txt");
        let link = dir.path().join("sym.txt");
        let broken_link = dir.path().join("broken.txt");
        let missing_target = dir.path().join("missing_target.txt");
        File::write_all_text(&target, "SYM_BODY")?;

        match File::create_symlink(&target, &link) {
            Ok(()) => {}
            Err(e) if e.kind() == IoErrorKind::PermissionDenied => {
                return Ok(RpcOutcome::ok_with(|w| {
                    w.write_str("permission_denied");
                    w.write_bool(false);
                    w.write_bool(false);
                    w.write_bool(false);
                    w.write_u8(0);
                    w.write_bool(false);
                    w.write_bool(false);
                    w.write_bool(false);
                    w.write_bool(false);
                }));
            }
            Err(e) => return Err(e),
        }

        let link_exists = File::exists(&link);
        let meta = File::metadata(&link)?;
        let meta_is_file = meta.is_file();
        let meta_is_symlink = meta.is_symlink();
        let sym_meta = File::symlink_metadata(&link)?;
        let sym_file_type = file_type_code(sym_meta.file_type());
        let sym_is_symlink = sym_meta.is_symlink() && sym_meta.file_type() == FileType::Symlink;
        let read_link_matches = File::read_link(&link)? == target;

        File::create_symlink(&missing_target, &broken_link)?;
        let broken_sym = File::symlink_metadata(&broken_link)?;
        let broken_sym_ok =
            broken_sym.is_symlink() && File::read_link(&broken_link)? == missing_target;
        let broken_meta_not_found = File::metadata(&broken_link)
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::NotFound)
            && !File::exists(&broken_link);

        Ok(RpcOutcome::ok_with(|w| {
            w.write_str("ok");
            w.write_bool(link_exists);
            w.write_bool(meta_is_file);
            w.write_bool(meta_is_symlink);
            w.write_u8(sym_file_type);
            w.write_bool(sym_is_symlink);
            w.write_bool(read_link_matches);
            w.write_bool(broken_sym_ok);
            w.write_bool(broken_meta_not_found);
        }))
    })
}

fn handle_async_all_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let b1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b2 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let t1 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let t2 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let lines = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let bp = dir.path().join("async.bin");
        let tp = dir.path().join("async.txt");
        let lp = dir.path().join("async_lines.txt");

        let (bytes_out, text_out, lines_out) = block_on(async {
            File::write_all_bytes_async(&bp, b1).await?;
            File::append_all_bytes_async(&bp, b2).await?;
            let bo = File::read_all_bytes_async(&bp).await?;

            File::write_all_text_async(&tp, t1).await?;
            File::append_all_text_async(&tp, t2).await?;
            let to = File::read_all_text_async(&tp).await?;

            File::write_all_lines_async(&lp, &lines).await?;
            let lo = File::read_all_lines_async(&lp).await?;
            Ok::<(Vec<u8>, String, Vec<String>), dotrs::System::IO::IoError>((bo, to, lo))
        })?;

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bytes(&bytes_out);
            w.write_str(&text_out);
            w.write_string_array(&lines_out);
        }))
    })
}

fn handle_async_read_text_invalid_utf8_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("async_bad.txt");
        File::write_all_bytes(&path, raw)?;
        let _ = block_on(File::read_all_text_async(&path))?;
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_async_streams_and_atomic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let stream_path = dir.path().join("async_stream.txt");
        let atomic_bin = dir.path().join("atomic_async.bin");
        let atomic_txt = dir.path().join("atomic_async.txt");

        let ok = block_on(async {
            let mut fw = File::create_async(&stream_path).await?;
            let _ = fw.write_async(b"PART1_").await?;
            fw.write_all_async(b"PART2_UTF8_\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E")
                .await?;
            fw.flush_async().await?;
            drop(fw);

            let mut fr = File::open_async(&stream_path).await?;
            let mut head = [0u8; 6];
            fr.read_exact_async(&mut head).await?;
            let mut tail = String::new();
            let _ = fr.read_to_string_async(&mut tail).await?;
            drop(fr);

            let mut fr2 = File::open_async(&stream_path).await?;
            let mut one = [0u8; 1];
            let n = fr2.read_async(&mut one).await?;
            let mut rest = Vec::new();
            let _ = fr2.read_to_end_async(&mut rest).await?;
            drop(fr2);

            File::write_atomic_async(&atomic_bin, b"\x00\x01\x02\xFF").await?;
            File::write_atomic_text_async(&atomic_txt, "原子的非同期テキスト").await?;

            let b_out = File::read_all_bytes_async(&atomic_bin).await?;
            let t_out = File::read_all_text_async(&atomic_txt).await?;

            Ok::<bool, dotrs::System::IO::IoError>(
                &head == b"PART1_"
                    && tail == "PART2_UTF8_日本語"
                    && n == 1
                    && one.first().copied() == Some(b'P')
                    && rest.len() == "ART1_PART2_UTF8_日本語".len()
                    && b_out == b"\x00\x01\x02\xFF"
                    && t_out == "原子的非同期テキスト",
            )
        })?;

        if !ok {
            return Ok(RpcOutcome::expected_error(
                "非同期ストリーム・原子書込検証に失敗しました",
            ));
        }
        Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
    })
}
