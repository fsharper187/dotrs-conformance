use dotrs::System::Diagnostics::Stopwatch;
use dotrs::System::IO::{
    Directory, File, FileSystemWatcher, FileSystemWatcherOptions, IoErrorKind, WatchEventKind,
};
use dotrs::System::Threading::{CancellationTokenSource, block_on, sleep_ms, spawn_thread};
use dotrs::System::TimeSpan;

use super::{rel_unix_path, with_temp_dir};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.IO.FileSystemWatcher.WatchEvents",
        handle_fsw_watch_events,
    );
    reg.register(
        "System.IO.FileSystemWatcher.RecursiveDiff",
        handle_fsw_recursive_diff,
    );
    reg.register(
        "System.IO.FileSystemWatcher.CreateErrors",
        handle_fsw_create_errors,
    );
    reg.register(
        "System.IO.FileSystemWatcher.DotrsPullAndAsync",
        handle_fsw_dotrs_pull_and_async,
    );
}

fn wait_for_fsw_event(
    watcher: &mut FileSystemWatcher,
    root: dotrs::System::IO::Path<'_>,
    expected_kind: WatchEventKind,
    expected_rel: &str,
    expected_old_rel: Option<&str>,
    timeout_ms: i64,
) -> dotrs::System::IO::IoResult<bool> {
    let sw = Stopwatch::start_new();
    loop {
        let elapsed = sw.elapsed_millis();
        if elapsed >= timeout_ms {
            return Ok(false);
        }
        let rem = timeout_ms.saturating_sub(elapsed);
        let Some(ev) = watcher.next_event_timeout(TimeSpan::from_millis(rem))? else {
            return Ok(false);
        };
        if ev.kind != expected_kind {
            continue;
        }
        if rel_unix_path(root, ev.path.as_path()) != expected_rel {
            continue;
        }
        if let Some(old_expected) = expected_old_rel {
            let Some(old_p) = ev.old_path.as_ref() else {
                continue;
            };
            if rel_unix_path(root, old_p.as_path()) != old_expected {
                continue;
            }
        }
        return Ok(true);
    }
}

fn handle_fsw_watch_events(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let recursive = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let opts = FileSystemWatcherOptions::new().with_recursive(recursive);
        let mut watcher = FileSystemWatcher::create(dir.path(), opts)?;
        sleep_ms(25);

        let file_a = dir.path().join("watch_a.txt");
        let file_b = dir.path().join("watch_b.txt");

        File::write_all_text(&file_a, "init")?;
        let created_seen = wait_for_fsw_event(
            &mut watcher,
            dir.path(),
            WatchEventKind::Created,
            "watch_a.txt",
            None,
            2000,
        )?;

        sleep_ms(20);
        File::append_all_text(&file_a, "_updated_content")?;
        let modified_seen = wait_for_fsw_event(
            &mut watcher,
            dir.path(),
            WatchEventKind::Modified,
            "watch_a.txt",
            None,
            2000,
        )?;

        File::rename(&file_a, &file_b)?;
        let renamed_seen = wait_for_fsw_event(
            &mut watcher,
            dir.path(),
            WatchEventKind::Renamed,
            "watch_b.txt",
            Some("watch_a.txt"),
            2000,
        )?;

        File::delete(&file_b)?;
        let removed_seen = wait_for_fsw_event(
            &mut watcher,
            dir.path(),
            WatchEventKind::Removed,
            "watch_b.txt",
            None,
            2000,
        )?;

        watcher.close();

        Ok(RpcOutcome::ok_with(|w| {
            w.write_bool(created_seen);
            w.write_bool(modified_seen);
            w.write_bool(renamed_seen);
            w.write_bool(removed_seen);
        }))
    })
}

fn handle_fsw_recursive_diff(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let recursive = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let sub = dir.path().join("sub");
        Directory::create(&sub)?;

        let mut watcher = FileSystemWatcher::create(
            dir.path(),
            FileSystemWatcherOptions::new().with_recursive(recursive),
        )?;
        sleep_ms(25);

        File::write_all_text(sub.join("inner.txt"), "nested")?;
        let timeout_ms = if recursive { 2000 } else { 120 };
        let sub_created_seen = wait_for_fsw_event(
            &mut watcher,
            dir.path(),
            WatchEventKind::Created,
            "sub/inner.txt",
            None,
            timeout_ms,
        )?;
        watcher.close();

        Ok(RpcOutcome::ok_with(|w| w.write_bool(sub_created_seen)))
    })
}

fn handle_fsw_create_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let target = if op == 0 {
            dir.path().join("missing_watch_dir")
        } else if op == 1 {
            let f = dir.path().join("not_a_dir.txt");
            File::write_all_text(&f, "x")?;
            f
        } else {
            return Ok(RpcOutcome::fatal("不明な操作コードです"));
        };

        let _ = FileSystemWatcher::create(&target, FileSystemWatcherOptions::new())?;
        Ok(RpcOutcome::ok_with(|_| {}))
    })
}

fn handle_fsw_dotrs_pull_and_async(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    with_temp_dir(|dir| {
        let mut watcher = FileSystemWatcher::create(dir.path(), FileSystemWatcherOptions::new())?;
        if watcher.root() != dir.path() {
            return Ok(RpcOutcome::expected_error(
                "FileSystemWatcher::root() が不一致です",
            ));
        }

        if watcher.try_next_event()?.is_some() {
            return Ok(RpcOutcome::expected_error(
                "初期状態でイベントが存在しました",
            ));
        }
        if watcher.next_event_timeout(TimeSpan::ZERO)?.is_some() {
            return Ok(RpcOutcome::expected_error(
                "タイムアウト 0 でイベントが存在しました",
            ));
        }
        let neg_timeout_ok = watcher
            .next_event_timeout(TimeSpan::from_millis(-1))
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::InvalidInput);
        if !neg_timeout_ok {
            return Ok(RpcOutcome::expected_error(
                "負のタイムアウトが拒否されませんでした",
            ));
        }
        if watcher
            .next_event_timeout(TimeSpan::from_millis(15))?
            .is_some()
        {
            return Ok(RpcOutcome::expected_error(
                "無変更時のタイムアウトが None になりませんでした",
            ));
        }

        // next_event_timeout 待機＋別スレッド発火
        let sync_target = dir.path().join("sync_ev.txt");
        let sync_bg = sync_target.clone();
        let h1 = spawn_thread(move || {
            sleep_ms(20);
            let _ = File::write_all_text(&sync_bg, "sync");
        });
        let got_sync = wait_for_fsw_event(
            &mut watcher,
            dir.path(),
            WatchEventKind::Created,
            "sync_ev.txt",
            None,
            2000,
        )?;
        if let Some(h) = h1 {
            let _ = h.join();
        }
        if !got_sync {
            return Ok(RpcOutcome::expected_error(
                "next_event_timeout 作成イベントを検知できませんでした",
            ));
        }

        // next_event_async() 待機＋別スレッド発火（安全タイムアウトトークン付き）
        sleep_ms(20);
        while watcher.try_next_event()?.is_some() {}
        let async_target = dir.path().join("async_ev.txt");
        let async_bg = async_target.clone();
        let h2 = spawn_thread(move || {
            sleep_ms(20);
            let _ = File::write_all_text(&async_bg, "async");
        });
        let safety_cts = CancellationTokenSource::new();
        let safety_token = safety_cts.token();
        safety_cts.cancel_after_ms(2000);
        let got_async = block_on(async {
            let sw = Stopwatch::start_new();
            loop {
                if sw.elapsed_millis() >= 2000 {
                    break Ok::<bool, dotrs::System::IO::IoError>(false);
                }
                let ev = if sw.elapsed_millis() == 0 {
                    watcher.next_event_async().await?
                } else {
                    watcher.next_event_with_token_async(&safety_token).await?
                };
                if ev.kind == WatchEventKind::Created && ev.path == async_target {
                    break Ok(true);
                }
            }
        })?;
        if let Some(h) = h2 {
            let _ = h.join();
        }
        if !got_async {
            return Ok(RpcOutcome::expected_error(
                "next_event_async 検証に失敗しました",
            ));
        }

        // next_event() 直接呼び出し検証
        sleep_ms(20);
        while watcher.try_next_event()?.is_some() {}
        let direct_target = dir.path().join("direct_ev.txt");
        File::write_all_text(&direct_target, "direct")?;
        let mut got_direct = false;
        for _ in 0..8 {
            let ev = watcher.next_event()?;
            if ev.kind == WatchEventKind::Created && ev.path == direct_target {
                got_direct = true;
                break;
            }
        }
        if !got_direct {
            return Ok(RpcOutcome::expected_error(
                "next_event() 直接待機検証に失敗しました",
            ));
        }

        // キューを空にしてからキャンセルトークン検証
        sleep_ms(25);
        while watcher.try_next_event()?.is_some() {}

        let cts = CancellationTokenSource::new();
        let token = cts.token();
        cts.cancel_after_ms(20);
        let canceled_ok = block_on(watcher.next_event_with_token_async(&token))
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled);
        if !canceled_ok {
            return Ok(RpcOutcome::expected_error(
                "next_event_with_token_async キャンセル検証に失敗しました",
            ));
        }

        // close() 冪等呼び出し＆閉鎖後の OperationCanceled 検証
        while watcher.try_next_event()?.is_some() {}
        watcher.close();
        watcher.close();
        let closed_try = watcher
            .try_next_event()
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled);
        let closed_next = watcher
            .next_event()
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled);
        let closed_timeout = watcher
            .next_event_timeout(TimeSpan::from_millis(10))
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled);
        let closed_async = block_on(watcher.next_event_async())
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled);

        if !(closed_try && closed_next && closed_timeout && closed_async) {
            return Ok(RpcOutcome::expected_error(
                "close() 後の OperationCanceled 検証に失敗しました",
            ));
        }

        Ok(RpcOutcome::ok_with(|w| w.write_bool(true)))
    })
}
