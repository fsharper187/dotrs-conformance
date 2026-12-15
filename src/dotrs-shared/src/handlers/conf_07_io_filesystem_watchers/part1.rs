use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use dotrs::System::IO::{
    Directory, File, IoErrorKind, Read, Seek, SeekFrom, Write,
};
use dotrs::System::Threading::{sleep_ms, spawn_thread};

use super::{io_err_outcome, with_temp_dir};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.IO.File.ReadWriteBytes", handle_read_write_bytes);
    reg.register("System.IO.File.ReadWriteText", handle_read_write_text);
    reg.register(
        "System.IO.File.ReadTextInvalidUtf8Default",
        handle_read_text_invalid_utf8_default,
    );
    reg.register(
        "System.IO.File.ReadTextInvalidUtf8Strict",
        handle_read_text_invalid_utf8_strict,
    );
    reg.register("System.IO.File.CreateNew", handle_create_new);
    reg.register("System.IO.File.StreamReadWriteSeek", handle_stream_read_write_seek);
    reg.register(
        "System.IO.File.StreamNegativeSeekError",
        handle_stream_negative_seek_error,
    );
    reg.register("System.IO.File.OpenNotFoundError", handle_open_not_found_error);
    reg.register(
        "System.IO.File.CreateTruncatesExisting",
        handle_create_truncates_existing,
    );
    reg.register("System.IO.File.AppendBytesAndText", handle_append_bytes_and_text);
    reg.register("System.IO.File.SetLen", handle_set_len);
    reg.register(
        "System.IO.File.SetLenReadOnlyHandleError",
        handle_set_len_readonly_handle_error,
    );
    reg.register("System.IO.File.LinesRoundTrip", handle_lines_round_trip);
    reg.register(
        "System.IO.File.LinesInvalidUtf8Error",
        handle_lines_invalid_utf8_error,
    );
    reg.register("System.IO.File.WriteAllLinesNewLine", handle_write_all_lines_new_line);
    reg.register("System.IO.File.WriteAtomic", handle_write_atomic);
    reg.register("System.IO.File.LockAndGuard", handle_lock_and_guard);
    reg.register(
        "System.IO.File.LockConflictComparison",
        handle_lock_conflict_comparison,
    );
}

fn handle_read_write_bytes(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let data = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("data.bin");
        File::write_all_bytes(&path, data)?;
        let exists = File::exists(&path);
        let read_back = File::read_all_bytes(&path)?;
        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(exists);
            w.write_bytes(&read_back);
        }))
    })
}

fn handle_read_write_text(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("text.txt");
        File::write_all_text(&path, text)?;
        let read_back = File::read_all_text(&path)?;
        Ok(RpcOutcome::ok_with(|w| w.write_str(&read_back)))
    })
}

fn handle_read_text_invalid_utf8_default(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("invalid_default.txt");
        File::write_all_bytes(&path, raw)?;
        match File::read_all_text(&path) {
            Ok(s) => Ok(RpcOutcome::ok_with(|w| w.write_str(&s))),
            Err(e) if e.kind() == IoErrorKind::InvalidUtf8 => Ok(io_err_outcome(&e)),
            Err(e) => Ok(RpcOutcome::fatal(&format!("InvalidUtf8 以外のエラーです: {e}"))),
        }
    })
}

fn handle_read_text_invalid_utf8_strict(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("invalid_strict.txt");
        File::write_all_bytes(&path, raw)?;
        match File::read_all_text(&path) {
            Ok(s) => Ok(RpcOutcome::ok_with(|w| w.write_str(&s))),
            Err(e) if e.kind() == IoErrorKind::InvalidUtf8 => Ok(io_err_outcome(&e)),
            Err(e) => Ok(RpcOutcome::fatal(&format!("InvalidUtf8 以外のエラーです: {e}"))),
        }
    })
}

fn handle_create_new(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let create_existing_first = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let content = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("unique.dat");
        if create_existing_first {
            File::write_all_bytes(&path, &[1, 2, 3])?;
        }

        let mut f = match File::create_new(&path) {
            Ok(file) => file,
            Err(e) => {
                if create_existing_first && e.kind() != IoErrorKind::AlreadyExists {
                    return Ok(RpcOutcome::fatal(&format!(
                        "create_new 重複時に AlreadyExists を期待しましたが {:?} でした",
                        e.kind()
                    )));
                }
                return Err(e);
            }
        };
        f.write_all(content)?;
        f.flush()?;
        drop(f);

        let read_back = File::read_all_bytes(&path)?;
        Ok(RpcOutcome::ok_with(|w| w.write_bytes(&read_back)))
    })
}

fn handle_stream_read_write_seek(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("stream.dat");
        let mut f = File::open_rw(&path)?;
        f.write_all(b"HELLO_WORLD")?;
        f.flush()?;

        let len = f.len()?;
        let is_empty = f.is_empty()?;

        let pos1 = f.seek(SeekFrom::Start(6))?;
        let mut tail1 = Vec::new();
        let _ = f.read_to_end(&mut tail1)?;

        let _ = f.seek(SeekFrom::End(-5))?;
        let pos2 = f.seek(SeekFrom::Current(1))?;
        let mut tail2 = [0u8; 4];
        f.read_exact(&mut tail2)?;

        f.rewind()?;
        let pos3 = f.stream_position()?;
        let mut full_text = String::new();
        let _ = f.read_to_string(&mut full_text)?;

        Ok(RpcOutcome::ok_with(|w| {
            w.write_u64(len);
            w.write_bool(is_empty);
            w.write_u64(pos1);
            w.write_bytes(&tail1);
            w.write_u64(pos2);
            w.write_bytes(&tail2);
            w.write_u64(pos3);
            w.write_str(&full_text);
        }))
    })
}

fn handle_stream_negative_seek_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("neg_seek.dat");
        File::write_all_bytes(&path, &[1, 2, 3])?;
        let mut f = File::open(&path)?;
        let _ = f.seek(SeekFrom::Current(-1))?;
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_open_not_found_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("missing.dat");
        let _ = File::open(&path)?;
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_create_truncates_existing(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("trunc.dat");
        File::write_all_bytes(&path, &[1, 2, 3, 4, 5, 6, 7, 8])?;
        let f = File::create(&path)?;
        let len = f.len()?;
        let is_empty = f.is_empty()?;
        Ok(RpcOutcome::ok_with(|w| {
            w.write_u64(len);
            w.write_bool(is_empty);
        }))
    })
}

fn handle_append_bytes_and_text(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let init = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let append1 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let append2 = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let append3 = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("append.dat");
        File::write_all_bytes(&path, init)?;
        File::append_all_bytes(&path, append1)?;
        File::append_all_text(&path, append2)?;
        let mut f = File::append(&path)?;
        f.write_all(append3)?;
        f.flush()?;
        drop(f);

        let final_bytes = File::read_all_bytes(&path)?;
        Ok(RpcOutcome::ok_with(|w| w.write_bytes(&final_bytes)))
    })
}

fn handle_set_len(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let init = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let seek_pos = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let shrink_len = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let expand_len = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("setlen.dat");
        File::write_all_bytes(&path, init)?;

        let mut f = File::open_rw(&path)?;
        let _ = f.seek(SeekFrom::Start(seek_pos))?;
        f.set_len(shrink_len)?;
        let pos_after_shrink = f.stream_position()?;
        f.set_len(expand_len)?;
        let pos_after_expand = f.stream_position()?;
        drop(f);

        let final_bytes = File::read_all_bytes(&path)?;
        Ok(RpcOutcome::ok_with(|w| {
            w.write_u64(pos_after_shrink);
            w.write_u64(pos_after_expand);
            w.write_bytes(&final_bytes);
        }))
    })
}

fn handle_set_len_readonly_handle_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("ro_handle.dat");
        File::write_all_bytes(&path, &[1, 2, 3, 4])?;
        let f = File::open(&path)?;
        f.set_len(1)?;
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_lines_round_trip(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let lines = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("lines.txt");
        File::write_all_lines(&path, &lines)?;
        let all_lines = File::read_all_lines(&path)?;
        let mut iter_lines = Vec::new();
        for line_res in File::read_lines(&path)? {
            iter_lines.push(line_res?);
        }

        Ok(RpcOutcome::ok_with(|w| {
            w.write_string_array(&all_lines);
            w.write_string_array(&iter_lines);
        }))
    })
}

fn handle_lines_invalid_utf8_error(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let raw = match reader.read_bytes() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("bad_lines.txt");
        File::write_all_bytes(&path, raw)?;
        let _ = File::read_all_lines(&path)?;
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_write_all_lines_new_line(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let lines = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("newlines.txt");
        File::write_all_lines(&path, &lines)?;
        let raw = File::read_all_bytes(&path)?;
        Ok(RpcOutcome::ok_with(|w| w.write_bytes(&raw)))
    })
}

fn handle_write_atomic(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        match case_kind {
            0 => {
                let path = dir.path().join("state.bin");
                File::write_atomic(&path, b"OLD_STATE")?;
                File::write_atomic(&path, b"NEW_STATE_0123456789")?;
                let bytes = File::read_all_bytes(&path)?;
                let entries = Directory::read_dir(dir.path())?;
                if bytes != b"NEW_STATE_0123456789" {
                    return Ok(RpcOutcome::expected_error("write_atomic の内容が一致しません"));
                }
                if entries.len() != 1 {
                    return Ok(RpcOutcome::expected_error(
                        "write_atomic 後に一時ファイルが残留しています",
                    ));
                }
                Ok(RpcOutcome::ok_with(|w| {
                    w.write_bool(true);
                    w.write_bytes(&bytes);
                    w.write_u32(entries.len() as u32);
                }))
            }
            1 => {
                let path = dir.path().join("config.json");
                File::write_atomic_text(&path, "{\"v\":1}")?;
                File::write_atomic_text(&path, "{\"v\":2,\"jp\":\"日本語🚀\"}")?;
                let text = File::read_all_text(&path)?;
                let entries = Directory::read_dir(dir.path())?;
                if text != "{\"v\":2,\"jp\":\"日本語🚀\"}" || entries.len() != 1 {
                    return Ok(RpcOutcome::expected_error("write_atomic_text の結果が不正です"));
                }
                Ok(RpcOutcome::ok_with(|w| {
                    w.write_bool(true);
                    w.write_bytes(text.as_bytes());
                    w.write_u32(entries.len() as u32);
                }))
            }
            2 => {
                let empty_err = File::write_atomic("", b"x")
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
                let missing_parent = dir.path().join("no_parent").join("cfg.bin");
                let not_found_err = File::write_atomic(&missing_parent, b"x")
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::NotFound);

                let target_dir = dir.path().join("existing_dir");
                Directory::create(&target_dir)?;
                let dir_replace_err = File::write_atomic(&target_dir, b"overwrite_dir").is_err();
                let entries = Directory::read_dir(dir.path())?;
                let no_stray = entries.len() == 1 && Directory::exists(&target_dir);

                if !(empty_err && not_found_err && dir_replace_err && no_stray) {
                    return Ok(RpcOutcome::expected_error(
                        "write_atomic 異常系チェックに失敗しました",
                    ));
                }
                Ok(RpcOutcome::ok_with(|w| {
                    w.write_bool(true);
                    w.write_bytes(&[]);
                    w.write_u32(entries.len() as u32);
                }))
            }
            _ => Ok(RpcOutcome::fatal("未知の WriteAtomic case_kind です")),
        }
    })
}

fn handle_lock_and_guard(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("lock_guard.dat");
        match case_kind {
            0 => {
                let f1 = File::open_rw(&path)?;
                let f2 = File::open_rw(&path)?;

                let guard = f1.lock_exclusive()?;
                if f2.try_lock_exclusive()?.is_some() {
                    return Ok(RpcOutcome::expected_error(
                        "排他ロック保持中に別ハンドルの try_lock_exclusive が成功してしまいました",
                    ));
                }
                guard.unlock()?;

                let guard2 = match f2.try_lock_exclusive()? {
                    Some(g) => g,
                    None => {
                        return Ok(RpcOutcome::expected_error(
                            "unlock 後の try_lock_exclusive に失敗しました",
                        ))
                    }
                };
                drop(guard2);

                let guard3 = match f1.try_lock_exclusive()? {
                    Some(g) => g,
                    None => {
                        return Ok(RpcOutcome::expected_error(
                            "Drop 解放後の try_lock_exclusive に失敗しました",
                        ))
                    }
                };
                drop(guard3);

                Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
            }
            1 => {
                File::write_all_bytes(&path, b"SHARED")?;
                let f1 = File::open_rw(&path)?;
                let f2 = File::open_rw(&path)?;

                let s1 = f1.try_lock_shared()?;
                let s2 = f2.try_lock_shared()?;
                if s1.is_none() || s2.is_none() {
                    return Ok(RpcOutcome::expected_error(
                        "共有ロックの複数同時取得に失敗しました",
                    ));
                }
                drop(s1);
                drop(s2);

                // 別スレッドで排他ロックを取得し、30ms 後に解放する
                let locked_flag = Arc::new(AtomicBool::new(false));
                let flag_bg = Arc::clone(&locked_flag);
                let path_bg = path.clone();
                let handle = spawn_thread(move || {
                    if let Ok(fb) = File::open_rw(&path_bg)
                        && let Ok(g) = fb.lock_exclusive()
                    {
                        flag_bg.store(true, Ordering::Release);
                        sleep_ms(35);
                        let _ = g.unlock();
                    }
                });

                let mut spins = 0u32;
                while !locked_flag.load(Ordering::Acquire) && spins < 200 {
                    sleep_ms(5);
                    spins = spins.saturating_add(1);
                }
                if !locked_flag.load(Ordering::Acquire) {
                    if let Some(h) = handle {
                        let _ = h.join();
                    }
                    return Ok(RpcOutcome::expected_error(
                        "サブスレッドの排他ロック取得待機がタイムアウトしました",
                    ));
                }

                // 排他ロック中は try_lock_shared が None になること
                if f1.try_lock_shared()?.is_some() {
                    if let Some(h) = handle {
                        let _ = h.join();
                    }
                    return Ok(RpcOutcome::expected_error(
                        "排他ロック中の try_lock_shared が成功してしまいました",
                    ));
                }

                // ブロッキング lock_shared はサブスレッド解放後に取得できる
                let shared_after = f1.lock_shared()?;
                if let Some(h) = handle {
                    let _ = h.join();
                }
                drop(shared_after);

                // 手動 File::unlock 検証
                if let Some(g) = f2.try_lock_exclusive()? {
                    core::mem::forget(g);
                    f2.unlock()?;
                }
                if f1.try_lock_exclusive()?.is_none() {
                    return Ok(RpcOutcome::expected_error(
                        "手動 File::unlock 後に排他ロックを再取得できませんでした",
                    ));
                }

                Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
            }
            _ => Ok(RpcOutcome::fatal("未知の LockAndGuard case_kind です")),
        }
    })
}

fn handle_lock_conflict_comparison(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let path = dir.path().join("lock.dat");
        let mut f1 = File::open_rw(&path)?;
        f1.write_all(&[1])?;
        f1.flush()?;
        let f2 = File::open_rw(&path)?;

        let guard = f1.lock_exclusive()?;
        let blocked = f2.try_lock_exclusive()?.is_none();
        guard.unlock()?;

        let acquired_after = f2.try_lock_exclusive()?.is_some();
        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(blocked);
            w.write_bool(acquired_after);
        }))
    })
}
