use alloc::string::String;
use dotrs::System::IO::{
    BufWriter, Directory, File, IoErrorKind, PollingWatcher, PollingWatcherOptions, Read, Seek,
    SeekFrom, TempDir, TempDirectory, TempFile, WatchEventKind, Write,
};
use dotrs::System::Threading::{CancellationTokenSource, Task, block_on, sleep_ms};
use dotrs::System::TimeSpan;

use super::with_temp_dir;
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.IO.TempFile.Operations", handle_temp_file_ops);
    reg.register(
        "System.IO.TempDirectory.Operations",
        handle_temp_directory_ops,
    );
    reg.register(
        "System.IO.PollingWatcher.Operations",
        handle_polling_watcher_ops,
    );
}

fn handle_temp_file_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| match case_kind {
        0 => {
            let saved_path;
            {
                let mut tmp = TempFile::create()?;
                saved_path = tmp.path().to_path_buf();
                if !File::exists(&saved_path) {
                    return Ok(RpcOutcome::expected_error("TempFile 作成後に存在しません"));
                }
                let wrote = tmp.write(b"HELLO_")?;
                tmp.write_all(b"TEMP_FILE")?;
                tmp.flush()?;
                let pos_end = tmp.stream_position()?;
                tmp.rewind()?;
                let mut head = [0u8; 6];
                tmp.read_exact(&mut head)?;
                let mut one = [0u8; 1];
                let n = tmp.read(&mut one)?;
                let _ = tmp.seek(SeekFrom::Start(6))?;
                let mut tail = String::new();
                let _ = tmp.read_to_string(&mut tail)?;

                if wrote == 0
                    || pos_end != 15
                    || &head != b"HELLO_"
                    || n != 1
                    || one.first().copied() != Some(b'T')
                    || tail != "TEMP_FILE"
                {
                    return Ok(RpcOutcome::expected_error(
                        "TempFile Read/Write/Seek 往復に失敗しました",
                    ));
                }
            }
            if File::exists(&saved_path) {
                return Ok(RpcOutcome::expected_error(
                    "TempFile が Drop 後に自動削除されませんでした",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        1 => {
            let target = dir.path().join("persisted.txt");
            let orig_path;
            {
                let mut tmp = TempFile::create_in(dir.path())?;
                orig_path = tmp.path().to_path_buf();
                {
                    let f_mut = tmp.as_file_mut()?;
                    let mut bw = BufWriter::new(f_mut);
                    bw.write_all(b"PERSIST_CONTENT")?;
                    bw.flush()?;
                }
                let f_ref = tmp.as_file()?;
                f_ref.sync_all()?;
                if f_ref.len()? != 15 {
                    return Ok(RpcOutcome::expected_error("as_file().len() が不正です"));
                }
                let saved = tmp.persist(&target)?;
                if saved != target {
                    return Ok(RpcOutcome::expected_error("persist 戻り値パスが不一致です"));
                }
            }
            if File::exists(&orig_path) || File::read_all_text(&target)? != "PERSIST_CONTENT" {
                return Ok(RpcOutcome::expected_error("persist 確定後の状態が不正です"));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        2 => {
            let tmp = TempFile::create_in(dir.path())?;
            let tmp_path = tmp.path().to_path_buf();
            let bad_target = dir.path().join("no_such_dir").join("out.bin");
            let persist_failed = tmp.persist(&bad_target).is_err();
            let cleaned_up = !File::exists(&tmp_path);
            if !(persist_failed && cleaned_up) {
                return Ok(RpcOutcome::expected_error(
                    "persist 失敗時の自動削除検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        3 => {
            let tmp = TempFile::with_prefix_suffix(dir.path(), "work_", ".json")?;
            let name_ok = tmp
                .path()
                .file_name()
                .is_some_and(|n| n.starts_with("work_") && n.ends_with(".json"));
            let slash_err = TempFile::with_prefix_suffix(dir.path(), "a/b", ".txt")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let backslash_err = TempFile::with_prefix_suffix(dir.path(), "pre_", "a\\b")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let nul_err = TempFile::with_prefix_suffix(dir.path(), "pre\0", ".txt")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let empty_dir_err = TempFile::create_in("")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let missing_dir_err = TempFile::create_in(dir.path().join("missing"))
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::NotFound);

            if !(name_ok
                && slash_err
                && backslash_err
                && nul_err
                && empty_dir_err
                && missing_dir_err)
            {
                return Ok(RpcOutcome::expected_error(
                    "TempFile with_prefix_suffix 検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        4 => {
            let mut tmp = TempFile::create_in(dir.path())?;
            tmp.write_all(b"KEPT_DATA")?;
            let kept = tmp.keep();
            let content = File::read_all_bytes(&kept)?;
            File::delete(&kept)?;
            if content != b"KEPT_DATA" || File::exists(&kept) {
                return Ok(RpcOutcome::expected_error("TempFile::keep 検証に失敗しました"));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        _ => Ok(RpcOutcome::fatal("未知の TempFile case_kind です")),
    })
}

fn handle_temp_directory_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|parent| match case_kind {
        0 => {
            let dir_path;
            {
                let td: TempDir = TempDirectory::create()?;
                dir_path = td.path().to_path_buf();
                let nested = td.path().join("sub").join("deep");
                Directory::create_all(&nested)?;
                File::write_all_text(nested.join("data.txt"), "hello")?;
                if !Directory::exists(&nested) {
                    return Ok(RpcOutcome::expected_error(
                        "ネストサブディレクトリの作成に失敗しました",
                    ));
                }
            }
            if Directory::exists(&dir_path) {
                return Ok(RpcOutcome::expected_error(
                    "TempDirectory が Drop 後に自動削除されませんでした",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        1 => {
            let child_in = TempDirectory::create_in(parent.path())?;
            let child_pref = TempDir::with_prefix(parent.path(), "build_")?;
            let exists_both = Directory::exists(child_in.path())
                && Directory::exists(child_pref.path())
                && child_pref
                    .path()
                    .file_name()
                    .is_some_and(|n| n.starts_with("build_"));
            let slash_err = TempDirectory::with_prefix(parent.path(), "a/b")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let backslash_err = TempDirectory::with_prefix(parent.path(), "a\\b")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let nul_err = TempDirectory::with_prefix(parent.path(), "a\0b")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let empty_dir_err = TempDirectory::create_in("")
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
            let missing_dir_err = TempDirectory::create_in(parent.path().join("missing"))
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::NotFound);

            if !(exists_both
                && slash_err
                && backslash_err
                && nul_err
                && empty_dir_err
                && missing_dir_err)
            {
                return Ok(RpcOutcome::expected_error(
                    "TempDirectory create_in/with_prefix 検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        2 => {
            let td = TempDirectory::create_in(parent.path())?;
            let file_path = td.path().join("keep.txt");
            File::write_all_text(&file_path, "retained")?;
            let kept = td.keep();
            let exists_after =
                Directory::exists(&kept) && File::read_all_text(&file_path)? == "retained";
            Directory::delete_all(&kept)?;
            if !exists_after || Directory::exists(&kept) {
                return Ok(RpcOutcome::expected_error(
                    "TempDirectory::keep 検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        _ => Ok(RpcOutcome::fatal("未知の TempDirectory case_kind です")),
    })
}

fn handle_polling_watcher_ops(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let case_kind = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| match case_kind {
        0 => {
            let opts = PollingWatcherOptions::new()
                .with_recursive(true)
                .with_max_depth(Some(8));
            let mut watcher = PollingWatcher::create(dir.path(), opts)?;
            if watcher.root() != dir.path() {
                return Ok(RpcOutcome::expected_error(
                    "PollingWatcher::root() が不一致です",
                ));
            }

            let f1 = dir.path().join("note.txt");
            let f2 = dir.path().join("renamed.txt");
            File::write_all_text(&f1, "v1")?;
            let ev_create = watcher.poll_events()?;
            let created_ok = ev_create.iter().any(|e| {
                e.kind == WatchEventKind::Created && e.path == f1 && e.old_path.is_none()
            });

            File::write_all_text(&f1, "v1_modified_longer")?;
            let ev_mod = watcher.poll_events()?;
            let mod_ok = ev_mod.iter().any(|e| {
                e.kind == WatchEventKind::Modified && e.path == f1 && e.old_path.is_none()
            });

            File::rename(&f1, &f2)?;
            let ev_ren = watcher.poll_events()?;
            let ren_rem = ev_ren
                .iter()
                .any(|e| e.kind == WatchEventKind::Removed && e.path == f1);
            let ren_cre = ev_ren
                .iter()
                .any(|e| e.kind == WatchEventKind::Created && e.path == f2);
            let no_renamed_kind = !ev_ren.iter().any(|e| e.kind == WatchEventKind::Renamed);

            File::delete(&f2)?;
            let ev_del = watcher.poll_events()?;
            let del_ok = ev_del
                .iter()
                .any(|e| e.kind == WatchEventKind::Removed && e.path == f2);

            if !(created_ok && mod_ok && ren_rem && ren_cre && no_renamed_kind && del_ok) {
                return Ok(RpcOutcome::expected_error(
                    "PollingWatcher 即時検出のイベント検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        1 => {
            let sub = dir.path().join("sub");
            Directory::create(&sub)?;
            let mut w_non_rec = PollingWatcher::create(
                dir.path(),
                PollingWatcherOptions::new().with_recursive(false),
            )?;
            let mut w_zero = PollingWatcher::create(
                dir.path(),
                PollingWatcherOptions::new().with_max_depth(Some(0)),
            )?;

            File::write_all_text(sub.join("deep.txt"), "deep")?;
            File::write_all_text(dir.path().join("top.txt"), "top")?;

            let ev_non_rec = w_non_rec.poll_events()?;
            let ev_zero = w_zero.poll_events()?;
            let non_rec_ok = ev_non_rec.len() == 1
                && ev_non_rec
                    .first()
                    .is_some_and(|e| e.path == dir.path().join("top.txt"));
            let zero_ok = ev_zero.is_empty();

            if !(non_rec_ok && zero_ok) {
                return Ok(RpcOutcome::expected_error(
                    "PollingWatcher recursive=false / max_depth=Some(0) 検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        2 => {
            let opts = PollingWatcherOptions::new()
                .with_settle_time(Some(TimeSpan::from_millis(30)));
            let mut watcher = PollingWatcher::create(dir.path(), opts)?;

            let p_keep = dir.path().join("settled.txt");
            let p_ephemeral = dir.path().join("ephemeral.txt");
            File::write_all_text(&p_keep, "draft")?;
            File::write_all_text(&p_ephemeral, "temp")?;

            let immediate = watcher.poll_events()?;
            if !immediate.is_empty() {
                return Ok(RpcOutcome::expected_error(
                    "settle_time 経過前にイベントが発火しました",
                ));
            }

            File::delete(&p_ephemeral)?;
            sleep_ms(45);
            let settled = watcher.poll_events()?;
            let keep_created = settled
                .iter()
                .any(|e| e.kind == WatchEventKind::Created && e.path == p_keep);
            let ephemeral_suppressed = !settled
                .iter()
                .any(|e| e.kind == WatchEventKind::Created && e.path == p_ephemeral);

            if !(keep_created && ephemeral_suppressed) {
                return Ok(RpcOutcome::expected_error(
                    "PollingWatcher settle_time 確定・抑止検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        3 => {
            let mut watcher = PollingWatcher::create(dir.path(), PollingWatcherOptions::new())?;
            let target = dir.path().join("async_item.txt");
            let target_bg = target.clone();

            let events = block_on(async {
                let writer = Task::run(move || {
                    sleep_ms(15);
                    let _ = File::write_all_text(&target_bg, "async");
                });
                let (ev_res, ()) = Task::when_all(
                    watcher.next_events_async(TimeSpan::from_millis(10)),
                    writer,
                )
                .await;
                ev_res
            })?;

            if !events
                .iter()
                .any(|e| e.kind == WatchEventKind::Created && e.path == target)
            {
                return Ok(RpcOutcome::expected_error(
                    "next_events_async で作成イベントを受信できませんでした",
                ));
            }

            let cts = CancellationTokenSource::new();
            let token = cts.token();
            cts.cancel_after_ms(20);
            let cancel_res = block_on(
                watcher.next_events_with_token_async(TimeSpan::from_millis(200), &token),
            );
            let canceled_ok = cancel_res
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled);

            if !canceled_ok {
                return Ok(RpcOutcome::expected_error(
                    "next_events_with_token_async のキャンセル検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        4 => {
            let missing_err =
                PollingWatcher::create(dir.path().join("missing"), PollingWatcherOptions::new())
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::NotFound);

            let plain = dir.path().join("plain.txt");
            File::write_all_text(&plain, "x")?;
            let file_err = PollingWatcher::create(&plain, PollingWatcherOptions::new())
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);

            let neg_settle_err = PollingWatcher::create(
                dir.path(),
                PollingWatcherOptions::new().with_settle_time(Some(TimeSpan::from_millis(-1))),
            )
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);

            let mut w = PollingWatcher::create(dir.path(), PollingWatcherOptions::new())?;
            let neg_interval_err = block_on(w.next_events_async(TimeSpan::from_millis(-5)))
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);

            if !(missing_err && file_err && neg_settle_err && neg_interval_err) {
                return Ok(RpcOutcome::expected_error(
                    "PollingWatcher 異常系検証に失敗しました",
                ));
            }
            Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
        }
        _ => Ok(RpcOutcome::fatal("未知の PollingWatcher case_kind です")),
    })
}
