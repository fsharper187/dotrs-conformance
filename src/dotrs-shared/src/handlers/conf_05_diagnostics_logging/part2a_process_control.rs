use alloc::format;
use alloc::string::String;
use dotrs::System::Diagnostics::{ExitStatus, Process, ProcessStartInfo, Stdio};
use dotrs::System::IO::IoErrorKind;
use dotrs::System::Threading::{CancellationTokenSource, block_on};
use dotrs::System::{Environment, TimeSpan};

use super::part2_process::{pipe_echo_command, shell_command};
use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Process` 後半（待機/強制終了/キャンセル/リソース計測）および `ProcessStartInfo` / `ExitStatus` のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Diagnostics.Process.ControlWaitKillTimeout",
        handle_process_control_wait_kill_timeout,
    );
    reg.register(
        "System.Diagnostics.Process.WaitOrKillTimeoutAndStdioVariants",
        handle_process_wait_or_kill_and_stdio_variants,
    );
    reg.register(
        "System.Diagnostics.Process.AsyncRunAndCancel",
        handle_process_async_run_and_cancel,
    );
    reg.register(
        "System.Diagnostics.Process.ResourceUsageAndIsRunning",
        handle_process_resource_usage_and_is_running,
    );
    reg.register(
        "System.Diagnostics.ProcessStartInfo.BuilderInspect",
        handle_process_start_info_builder_inspect,
    );
    reg.register(
        "System.Diagnostics.ExitStatus.Values",
        handle_exit_status_values,
    );
}

fn slow_wait_command() -> ProcessStartInfo {
    if Environment::is_windows() {
        ProcessStartInfo::new("cmd.exe")
            .args(["/c", "ping -n 6 127.0.0.1 >nul"])
            .create_no_window(true)
    } else {
        ProcessStartInfo::new("sh").args(["-c", "sleep 5"])
    }
}

fn handle_process_control_wait_kill_timeout(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let timeout_ms = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let info = pipe_echo_command()
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped);
    let mut child = match Process::start(&info) {
        Ok(c) => c,
        Err(e) => return RpcOutcome::expected_error(&format!("start 失敗: {e}")),
    };

    let pid = child.id();
    let running_before = match child.try_wait() {
        Ok(opt) => opt.is_none(),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return RpcOutcome::expected_error(&format!("try_wait 失敗: {e}"));
        }
    };
    let timed_out = match child.wait_timeout(TimeSpan::from_millis(i64::from(timeout_ms))) {
        Ok(opt) => opt.is_none(),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return RpcOutcome::expected_error(&format!("wait_timeout 失敗: {e}"));
        }
    };
    let still_running_after_timeout = match child.try_wait() {
        Ok(opt) => opt.is_none(),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return RpcOutcome::expected_error(&format!("try_wait 2回目失敗: {e}"));
        }
    };

    if let Err(e) = child.kill() {
        let _ = child.wait();
        return RpcOutcome::expected_error(&format!("kill 失敗: {e}"));
    }
    if let Err(e) = child.wait() {
        return RpcOutcome::expected_error(&format!("wait 失敗: {e}"));
    }
    let exited_after_kill = match child.try_wait() {
        Ok(opt) => opt.is_some(),
        Err(e) => return RpcOutcome::expected_error(&format!("try_wait 3回目失敗: {e}")),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(pid > 0);
        w.write_bool(running_before);
        w.write_bool(timed_out);
        w.write_bool(still_running_after_timeout);
        w.write_bool(exited_after_kill);
    })
}

fn handle_process_wait_or_kill_and_stdio_variants(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    // 1. Stdio::Inherit (出力を出さない exit 0 で安全確認) & Stdio::Null
    let inherit_child = match shell_command("exit 0").start() {
        Ok(mut c) => {
            let none_streams = c.stdin.is_none() && c.stdout.is_none() && c.stderr.is_none();
            let ok = c.wait().map(|s| s.success()).unwrap_or(false);
            none_streams && ok
        }
        Err(_) => false,
    };
    let null_child = match shell_command("echo ignored_out& echo ignored_err>&2")
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .start()
    {
        Ok(mut c) => {
            let none_streams = c.stdin.is_none() && c.stdout.is_none() && c.stderr.is_none();
            let ok = c.wait().map(|s| s.success()).unwrap_or(false);
            none_streams && ok
        }
        Err(_) => false,
    };

    // 2. wait_timeout(TimeSpan::ZERO) と 負値タイムアウト (InvalidInput)
    let mut c_zero = match pipe_echo_command()
        .stdin(Stdio::Piped)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .start()
    {
        Ok(c) => c,
        Err(e) => return RpcOutcome::expected_error(&format!("start 失敗: {e}")),
    };
    let zero_nonblocking = c_zero
        .wait_timeout(TimeSpan::ZERO)
        .map(|opt| opt.is_none())
        .unwrap_or(false);
    let neg_timeout_err = match c_zero.wait_timeout(TimeSpan::from_millis(-1)) {
        Ok(_) => false,
        Err(e) => e.kind() == IoErrorKind::InvalidInput,
    };
    let _ = c_zero.kill();
    let _ = c_zero.wait();

    // 3. wait_or_kill_timeout（stdin パイプを保持したままタイムアウト→自動 kill ＆ TimedOut）
    let mut c_kill = match pipe_echo_command()
        .stdin(Stdio::Piped)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .start()
    {
        Ok(c) => c,
        Err(e) => return RpcOutcome::expected_error(&format!("start 失敗: {e}")),
    };
    let held_stdin = c_kill.stdin.take();
    let neg_kill_err = match c_kill.wait_or_kill_timeout(TimeSpan::from_millis(-1)) {
        Ok(_) => false,
        Err(e) => e.kind() == IoErrorKind::InvalidInput,
    };
    let timed_out_killed = match c_kill.wait_or_kill_timeout(TimeSpan::from_millis(20)) {
        Ok(_) => false,
        Err(e) => e.kind() == IoErrorKind::TimedOut,
    };
    drop(held_stdin);

    RpcOutcome::ok_with(|w| {
        w.write_bool(inherit_child);
        w.write_bool(null_child);
        w.write_bool(zero_nonblocking);
        w.write_bool(neg_timeout_err);
        w.write_bool(neg_kill_err);
        w.write_bool(timed_out_killed);
    })
}

fn handle_process_async_run_and_cancel(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let ok = block_on(async {
        let run_ok = Process::run_async(&shell_command("exit 0").stdin(Stdio::Null))
            .await
            .map(|s| s.success())
            .unwrap_or(false);
        let psi_run_ok = shell_command("exit 0")
            .stdin(Stdio::Null)
            .run_async()
            .await
            .map(|s| s.success())
            .unwrap_or(false);

        let out_cmd = if Environment::is_windows() {
            "echo async_out"
        } else {
            "printf 'async_out'"
        };
        let out_ok = Process::output_async(&shell_command(out_cmd))
            .await
            .map(|o| {
                o.success()
                    && o.stdout_str()
                        .map(|s| s.trim() == "async_out")
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        let psi_out_ok = shell_command(out_cmd)
            .output_async()
            .await
            .map(|o| {
                o.success()
                    && o.stdout_str()
                        .map(|s| s.trim() == "async_out")
                        .unwrap_or(false)
            })
            .unwrap_or(false);

        // 事前キャンセル済みトークンで起動されないこと
        let pre_cts = CancellationTokenSource::new();
        pre_cts.cancel();
        let pre_run_canceled = matches!(
            Process::run_with_token_async(&slow_wait_command().stdin(Stdio::Null), &pre_cts.token()).await,
            Err(e) if e.kind() == IoErrorKind::OperationCanceled
        );
        let pre_out_canceled = matches!(
            slow_wait_command().output_with_token_async(&pre_cts.token()).await,
            Err(e) if e.kind() == IoErrorKind::OperationCanceled
        );

        // 実行中キャンセル (run_with_token_async / output_with_token_async)
        let cts1 = CancellationTokenSource::new();
        cts1.cancel_after_ms(20);
        let run_canceled = matches!(
            slow_wait_command().stdin(Stdio::Null).run_with_token_async(&cts1.token()).await,
            Err(e) if e.kind() == IoErrorKind::OperationCanceled
        );
        let cts2 = CancellationTokenSource::new();
        cts2.cancel_after_ms(20);
        let out_canceled = matches!(
            Process::output_with_token_async(&slow_wait_command(), &cts2.token()).await,
            Err(e) if e.kind() == IoErrorKind::OperationCanceled
        );

        // wait_with_token_async（キャンセル時は生かしたまま）
        let wait_token_ok = match pipe_echo_command()
            .stdin(Stdio::Piped)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .start()
        {
            Ok(mut c) => {
                let held = c.stdin.take();
                let cts = CancellationTokenSource::new();
                cts.cancel_after_ms(15);
                let canceled = matches!(
                    c.wait_with_token_async(&cts.token()).await,
                    Err(e) if e.kind() == IoErrorKind::OperationCanceled
                );
                let alive = c.try_wait().map(|opt| opt.is_none()).unwrap_or(false);
                let _ = c.kill();
                let _ = c.wait();
                drop(held);
                canceled && alive
            }
            Err(_) => false,
        };

        // wait_or_kill_async（キャンセル時に自動 kill）
        let wait_kill_ok = match pipe_echo_command()
            .stdin(Stdio::Piped)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .start()
        {
            Ok(mut c) => {
                let held = c.stdin.take();
                let cts = CancellationTokenSource::new();
                cts.cancel_after_ms(15);
                let canceled = matches!(
                    c.wait_or_kill_async(&cts.token()).await,
                    Err(e) if e.kind() == IoErrorKind::OperationCanceled
                );
                let exited = c.try_wait().map(|opt| opt.is_some()).unwrap_or(false);
                drop(held);
                canceled && exited
            }
            Err(_) => false,
        };

        // wait_with_output_or_kill_async
        let wait_out_kill_ok = match slow_wait_command()
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .start()
        {
            Ok(c) => {
                let cts = CancellationTokenSource::new();
                cts.cancel_after_ms(20);
                matches!(
                    c.wait_with_output_or_kill_async(&cts.token()).await,
                    Err(e) if e.kind() == IoErrorKind::OperationCanceled
                )
            }
            Err(_) => false,
        };

        [
            run_ok,
            psi_run_ok,
            out_ok,
            psi_out_ok,
            pre_run_canceled,
            pre_out_canceled,
            run_canceled,
            out_canceled,
            wait_token_ok,
            wait_kill_ok,
            wait_out_kill_ok,
        ]
    });

    RpcOutcome::ok_with(|w| {
        for flag in ok {
            w.write_bool(flag);
        }
    })
}

fn handle_process_resource_usage_and_is_running(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let usage = match Process::current_resource_usage() {
        Ok(u) => u,
        Err(e) => return RpcOutcome::expected_error(&format!("current_resource_usage 失敗: {e}")),
    };

    let self_pid = Environment::process_id();
    let self_match = usage.pid == self_pid;
    let ws_pos = usage.working_set_bytes > 0;
    let peak_ge_ws = usage.peak_working_set_bytes >= usage.working_set_bytes;
    let cpu_ok = !usage.user_cpu_time.is_negative()
        && !usage.system_cpu_time.is_negative()
        && !usage.total_cpu_time().is_negative()
        && usage.total_cpu_time() == (usage.user_cpu_time + usage.system_cpu_time);
    let zero_not_running = !Process::is_running(0);
    let self_running = Process::is_running(self_pid);
    let max_not_running = !Process::is_running(u32::MAX);

    if !(self_running && max_not_running) {
        return RpcOutcome::expected_error("Process::is_running の境界判定が不正です");
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(self_match);
        w.write_bool(ws_pos);
        w.write_bool(peak_ge_ws);
        w.write_bool(cpu_ok);
        w.write_bool(zero_not_running);
    })
}

fn handle_process_start_info_builder_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let info = ProcessStartInfo::new("git")
        .arg("status")
        .args(["--short", "--branch"])
        .raw_args("--raw-flag")
        .working_dir("/tmp/conf05_dummy")
        .create_no_window(true)
        .kill_on_parent_exit(true);

    let cloned = info.clone();
    let prog_ok = cloned.program() == "git";
    let args = cloned.get_args();
    let args_ok = args.len() == 3
        && args.first().map(String::as_str) == Some("status")
        && args.get(1).map(String::as_str) == Some("--short")
        && args.get(2).map(String::as_str) == Some("--branch");
    let wd_ok = cloned.get_working_dir().map(|p| p.as_str()) == Some("/tmp/conf05_dummy");

    RpcOutcome::ok_with(|w| {
        w.write_bool(prog_ok);
        w.write_bool(args_ok);
        w.write_bool(wd_ok);
    })
}

fn handle_exit_status_values(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    const OK_ST: ExitStatus = ExitStatus::from_raw(0);
    const ERR_ST: ExitStatus = ExitStatus::from_raw(42);
    const HI_ST: ExitStatus = ExitStatus::from_raw(0xC000_0005);

    let ok_valid = OK_ST.success() && OK_ST.code() == 0 && OK_ST.raw_code() == 0;
    let err_valid = !ERR_ST.success() && ERR_ST.code() == 42 && ERR_ST.raw_code() == 42;
    let hi_valid = !HI_ST.success()
        && HI_ST.raw_code() == 0xC000_0005
        && HI_ST.code() < 0
        && format!("{OK_ST}") == "ExitStatus(0)"
        && format!("{ERR_ST}") == "ExitStatus(42)";

    RpcOutcome::ok_with(|w| {
        w.write_bool(ok_valid);
        w.write_bool(err_valid);
        w.write_bool(hi_valid);
    })
}
