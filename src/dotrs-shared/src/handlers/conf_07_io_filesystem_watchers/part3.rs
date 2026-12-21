use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::{Directory, File, FileType, IoErrorKind, WalkOptions};

use super::{file_type_code, rel_unix_path, with_temp_dir};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.IO.Directory.CreateDeleteLifecycle",
        handle_create_delete_lifecycle,
    );
    reg.register(
        "System.IO.Directory.CreateSingleConstraints",
        handle_create_single_constraints,
    );
    reg.register("System.IO.Directory.ErrorCases", handle_error_cases);
    reg.register("System.IO.Directory.ReadDirSorted", handle_read_dir_sorted);
    reg.register(
        "System.IO.Directory.DirEntryDetails",
        handle_dir_entry_details,
    );
    reg.register("System.IO.Directory.WalkDir", handle_walk_dir);
    reg.register(
        "System.IO.Directory.WalkSymlinkCycle",
        handle_walk_symlink_cycle,
    );
    reg.register("System.IO.Directory.CopyAll", handle_copy_all);
    reg.register("System.IO.Directory.SpaceInfo", handle_space_info);
    reg.register(
        "System.IO.Directory.SymlinkAndDeleteProtection",
        handle_symlink_and_delete_protection,
    );
}

fn handle_create_delete_lifecycle(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let single = dir.path().join("single_dir");
        Directory::create(&single)?;
        let created_exists = Directory::exists(&single);
        let file_exists_false = File::exists(&single);
        Directory::delete(&single)?;
        let deleted_exists_false = Directory::exists(&single);

        let nested = dir.path().join("a").join("b").join("c");
        Directory::create_all(&nested)?;
        Directory::create_all(&nested)?;
        let idempotent_create_all = Directory::exists(&nested);
        let nested_exists = idempotent_create_all;

        File::write_all_text(nested.join("leaf.txt"), "leaf")?;
        let top_a = dir.path().join("a");
        Directory::delete_all(&top_a)?;
        let deleted_all_exists_false = Directory::exists(&top_a);

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(created_exists);
            w.write_bool(file_exists_false);
            w.write_bool(deleted_exists_false);
            w.write_bool(nested_exists);
            w.write_bool(idempotent_create_all);
            w.write_bool(deleted_all_exists_false);
        }))
    })
}

fn handle_create_single_constraints(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let missing_parent_child = dir.path().join("no_parent").join("child");
        let missing_parent_errored = Directory::create(&missing_parent_child)
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::NotFound);

        let existing = dir.path().join("existing_dir");
        Directory::create(&existing)?;
        let existing_errored = Directory::create(&existing)
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::AlreadyExists);

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(missing_parent_errored);
            w.write_bool(existing_errored);
        }))
    })
}

fn handle_error_cases(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        match op {
            0 => {
                let non_empty = dir.path().join("non_empty");
                Directory::create(&non_empty)?;
                File::write_all_text(non_empty.join("item.txt"), "x")?;
                Directory::delete(&non_empty)?;
            }
            1 => {
                let missing = dir.path().join("missing_all");
                Directory::delete_all(&missing)?;
            }
            2 => {
                let missing = dir.path().join("missing_read");
                let _ = Directory::read_dir(&missing)?;
            }
            3 => {
                let file = dir.path().join("plain.txt");
                File::write_all_text(&file, "abc")?;
                let _ = Directory::read_dir(&file)?;
            }
            4 => {
                let missing = dir.path().join("missing_walk");
                let _ = Directory::walk_dir(&missing)?;
            }
            5 => {
                let file = dir.path().join("blocking_file");
                File::write_all_text(&file, "x")?;
                Directory::create_all(file.join("child"))?;
            }
            6 => {
                let missing_parent = dir.path().join("no_parent").join("child.txt");
                let _ = Directory::space_info(&missing_parent)?;
            }
            _ => return Ok(RpcOutcome::fatal("不明な操作コードです")),
        }
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_read_dir_sorted(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let empty_dir = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        if !empty_dir {
            File::write_all_text(dir.path().join("alpha.txt"), "a")?;
            File::write_all_text(dir.path().join("日本語.dat"), "jp")?;
            Directory::create(dir.path().join("sub_dir"))?;
        }

        let mut entries = Directory::read_dir(dir.path())?;
        for e in &entries {
            if e.file_name() == "." || e.file_name() == ".." {
                return Ok(RpcOutcome::expected_error(
                    "read_dir が . または .. を返しました",
                ));
            }
        }
        entries.sort_by(|a, b| a.file_name().cmp(b.file_name()));

        Ok(RpcOutcome::ok_with(|w| {
            w.write_array(&entries, |pw, entry| {
                pw.write_str(entry.file_name());
                pw.write_bool(entry.is_file());
                pw.write_bool(entry.is_dir());
                pw.write_bool(entry.is_symlink());
                pw.write_u8(file_type_code(entry.file_type()));
            });
        }))
    })
}

fn handle_dir_entry_details(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let f_path = dir.path().join("item.bin");
        File::write_all_bytes(&f_path, b"1234567")?;
        let entries = Directory::read_dir(dir.path())?;
        if entries.len() != 1 {
            return Ok(RpcOutcome::expected_error("エントリ数が 1 ではありません"));
        }
        let Some(entry) = entries.into_iter().next() else {
            return Ok(RpcOutcome::expected_error("先頭エントリが取得できません"));
        };
        let meta = entry.metadata()?;
        let sym_meta = entry.symlink_metadata()?;
        let path_matches = entry.path() == f_path.as_path();
        let pb = entry.into_path_buf();
        if !(path_matches
            && pb == f_path
            && meta.len() == 7
            && sym_meta.file_type() == FileType::File)
        {
            return Ok(RpcOutcome::expected_error(
                "DirEntry メソッド検証に失敗しました",
            ));
        }
        Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
    })
}

fn handle_walk_dir(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let max_depth = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let d1 = dir.path().join("d1");
        let d2 = d1.join("d2");
        Directory::create_all(&d2)?;
        File::write_all_text(dir.path().join("root_file.txt"), "r")?;
        File::write_all_text(d1.join("f1.txt"), "1")?;
        File::write_all_text(d2.join("f2.txt"), "2")?;

        let entries = if max_depth < 0 {
            Directory::walk_dir(dir.path())?
        } else {
            let mut opts = WalkOptions::new();
            opts.follow_symlinks = false;
            opts.max_depth = Some(max_depth as usize);
            Directory::walk_dir_with_options(dir.path(), opts)?
        };

        let mut rows: Vec<(String, u32, bool, bool)> = Vec::with_capacity(entries.len());
        for w in entries {
            let rel = rel_unix_path(dir.path(), w.entry.path());
            let d = u32::try_from(w.depth).unwrap_or(u32::MAX);
            rows.push((rel, d, w.entry.is_file(), w.entry.is_dir()));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));

        Ok(RpcOutcome::ok_with(|w| {
            w.write_array(&rows, |pw, item| {
                pw.write_str(&item.0);
                pw.write_u32(item.1);
                pw.write_bool(item.2);
                pw.write_bool(item.3);
            });
        }))
    })
}

fn handle_walk_symlink_cycle(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let d1 = dir.path().join("d1");
        let d2 = d1.join("d2");
        Directory::create_all(&d2)?;
        File::write_all_text(d2.join("item.txt"), "ok")?;
        let loop_link = d2.join("loop");

        match Directory::create_symlink(&d1, &loop_link) {
            Ok(()) => {}
            Err(e) if e.kind() == IoErrorKind::PermissionDenied => {
                return Ok(RpcOutcome::ok_with(|w| {
                    w.write_str("permission_denied");
                    w.write_u32(0);
                }));
            }
            Err(e) => return Err(e),
        }

        let opts = WalkOptions {
            follow_symlinks: true,
            max_depth: Some(16),
        };
        let walked = Directory::walk_dir_with_options(dir.path(), opts)?;
        let count = u32::try_from(walked.len()).unwrap_or(u32::MAX);

        Ok(RpcOutcome::ok_with(|w| {
            w.write_str("ok");
            w.write_u32(count);
        }))
    })
}

fn handle_copy_all(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| match case_kind {
        0 => {
            let src = dir.path().join("src");
            let dst = dir.path().join("dst");
            Directory::create_all(src.join("empty_sub"))?;
            Directory::create_all(src.join("sub"))?;
            File::write_all_text(src.join("root.txt"), "ROOT_V1")?;
            File::write_all_text(src.join("sub").join("日本語.txt"), "SUB_V1")?;

            Directory::copy_all(&src, &dst, false)?;
            if !Directory::exists(dst.join("empty_sub"))
                || File::read_all_text(dst.join("root.txt"))? != "ROOT_V1"
                || File::read_all_text(dst.join("sub").join("日本語.txt"))? != "SUB_V1"
            {
                return Ok(RpcOutcome::expected_error(
                    "copy_all の複製結果が一致しません",
                ));
            }

            let no_overwrite_err = Directory::copy_all(&src, &dst, false)
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::AlreadyExists);
            File::write_all_text(src.join("root.txt"), "ROOT_V2")?;
            Directory::copy_all(&src, &dst, true)?;
            let updated = File::read_all_text(dst.join("root.txt"))? == "ROOT_V2";

            if !(no_overwrite_err && updated) {
                return Ok(RpcOutcome::expected_error(
                    "copy_all の上書き制御に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        1 => {
            let src = dir.path().join("self_src");
            Directory::create_all(src.join("nested"))?;
            File::write_all_text(src.join("a.txt"), "a")?;

            let same_err = Directory::copy_all(&src, &src, false)
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let existing_sub_err = Directory::copy_all(&src, src.join("nested"), false)
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let uncreated_sub_err =
                Directory::copy_all(&src, src.join("new_sub").join("deep"), false)
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let empty_to_err = Directory::copy_all(&src, "", false)
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let file_from_err =
                Directory::copy_all(src.join("a.txt"), dir.path().join("out"), false)
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);

            if !(same_err && existing_sub_err && uncreated_sub_err && empty_to_err && file_from_err)
            {
                return Ok(RpcOutcome::expected_error(
                    "copy_all の自己配下・不正入力拒否検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        _ => Ok(RpcOutcome::fatal("未知の CopyAll case_kind です")),
    })
}

fn handle_space_info(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let info1 = Directory::space_info(dir.path())?;
        let uncreated = dir.path().join("not_created.txt");
        let info2 = Directory::space_info(&uncreated)?;

        Ok(RpcOutcome::ok_with(|w| {
            w.write_u64(info1.total_bytes);
            w.write_u64(info1.free_bytes);
            w.write_u64(info1.available_bytes);
            w.write_u64(info2.total_bytes);
            w.write_u64(info2.free_bytes);
            w.write_u64(info2.available_bytes);
        }))
    })
}

fn handle_symlink_and_delete_protection(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let real_dir = dir.path().join("real");
        let sub_container = dir.path().join("container");
        let link_dir = sub_container.join("alias");
        Directory::create(&real_dir)?;
        Directory::create(&sub_container)?;
        let real_file = real_dir.join("keep_me.txt");
        File::write_all_text(&real_file, "SAFE_DATA")?;

        match Directory::create_symlink(&real_dir, &link_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == IoErrorKind::PermissionDenied => {
                return Ok(RpcOutcome::ok_with(|w| {
                    w.write_str("permission_denied");
                    w.write_bool(false);
                    w.write_bool(false);
                }));
            }
            Err(e) => return Err(e),
        }

        let link_exists_before =
            Directory::exists(&link_dir) && File::exists(link_dir.join("keep_me.txt"));
        Directory::delete_all(&sub_container)?;
        let target_intact =
            File::exists(&real_file) && File::read_all_text(&real_file)? == "SAFE_DATA";

        Ok(RpcOutcome::ok_with(|w| {
            w.write_str("ok");
            w.write_bool(link_exists_before);
            w.write_bool(target_intact);
        }))
    })
}
