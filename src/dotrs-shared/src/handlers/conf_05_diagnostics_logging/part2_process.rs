use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::Diagnostics::{ExitStatus, Process, ProcessStartInfo, Stdio};
use dotrs::System::IO::{AsyncRead, AsyncWrite, IoErrorKind, Path, Read, TempDirectory, Write};
use dotrs::System::Threading::{CancellationTokenSource, block_on};
use dotrs::System::{Environment, TimeSpan};

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Process` および `ProcessStartInfo` / `ChildStreams` / `ProcessResourceUsage` のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Diagnostics.Process.RunExitCode",
        handle_process_run_exit_code,
    );
    reg.register(
        "System.Diagnostics.Process.RunNotFound",
        handle_process_run_not_found,
    );
    reg.register(
        "System.Diagnostics.Process.OutputCapture",
        handle_process_output_capture,
    );
    reg.register(
        "System.Diagnostics.Process.WorkingDirAndEnv",
        handle_process_working_dir_and_env,
    );
    reg.register(
        "System.Diagnostics.Process.StdioPipesAndChildStreamsSync",
        handle_process_stdio_pipes_sync,
    );
    reg.register(
        "System.Diagnostics.Process.ChildStreamsAsync",
        handle_process_child_streams_async,
    );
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

fn shell_command(cmd_line: &str) -> ProcessStartInfo {
    if Environment::is_windows() {
        ProcessStartInfo::new("cmd.exe")
            .args(["/c", cmd_line])
            .create_no_window(true)
    } else {
        ProcessStartInfo::new("sh").args(["-c", cmd_line])
    }
}

fn pipe_echo_command() -> ProcessStartInfo {
    if Environment::is_windows() {
        ProcessStartInfo::new("find")
            .args(["/v", ""])
            .create_no_window(true)
    } else {
        ProcessStartInfo::new("cat")
    }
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

fn handle_process_run_exit_code(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let code = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let info = shell_command(&format!("exit {code}"))
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null);
    match Process::run(&info) {
        Ok(status) => RpcOutcome::ok_with(|w| {
            w.write_bool(status.success());
            w.write_i32(status.code());
        }),
        Err(e) => RpcOutcome::expected_error(&format!("Process::run 失敗: {e}")),
    }
}

fn handle_process_run_not_found(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let program = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let info = ProcessStartInfo::new(&program)
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .create_no_window(true);
    match Process::run(&info) {
        Ok(status) => RpcOutcome::ok_with(|w| w.write_i32(status.code())),
        Err(e) => RpcOutcome::expected_error(&format!("{:?}: {e}", e.kind())),
    }
}

fn handle_process_output_capture(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let out_text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let err_text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let trim_output = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let cmd = if Environment::is_windows() {
        format!("echo {out_text}& echo {err_text}>&2")
    } else {
        format!("printf '%s\\n' '{out_text}'; printf '%s\\n' '{err_text}' >&2")
    };
    let info = shell_command(&cmd);
    let out = match Process::output(&info) {
        Ok(o) => o,
        Err(e) => return RpcOutcome::expected_error(&format!("Process::output 失敗: {e}")),
    };

    let stdout_raw = match out.stdout_str() {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(&format!("stdout_str 失敗: {e}")),
    };
    let stderr_raw = match out.stderr_str() {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(&format!("stderr_str 失敗: {e}")),
    };

    let stdout_str = if trim_output {
        stdout_raw.trim_end_matches(['\r', '\n'])
    } else {
        stdout_raw
    };
    let stderr_str = if trim_output {
        stderr_raw.trim_end_matches(['\r', '\n'])
    } else {
        stderr_raw
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(out.success());
        w.write_i32(out.exit_code());
        w.write_str(stdout_str);
        w.write_str(stderr_str);
    })
}

fn is_valid_ascii_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_system_auto_env_key(key: &str) -> bool {
    let auto_keys = [
        "PATH",
        "PWD",
        "SHLVL",
        "IFS",
        "OPTIND",
        "PPID",
        "PS1",
        "PS2",
        "PS4",
        "LINENO",
        "OLDPWD",
        "_",
        "SHELL",
        "RANDOM",
        "SECONDS",
        "MAILCHECK",
        "UID",
        "EUID",
        "COMSPEC",
        "SYSTEMROOT",
        "WINDIR",
        "PATHEXT",
        "PROMPT",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
    ];
    auto_keys.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn find_safe_probe_env_key() -> Option<String> {
    for (key, _) in Environment::vars() {
        if is_valid_ascii_env_key(&key) && !is_system_auto_env_key(&key) {
            return Some(key);
        }
    }
    None
}

fn handle_process_working_dir_and_env(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let temp_dir = match TempDirectory::create() {
        Ok(d) => d,
        Err(e) => return RpcOutcome::expected_error(&format!("TempDirectory 作成失敗: {e}")),
    };

    let info = if mode == "workdir" {
        let cmd = if Environment::is_windows() { "cd" } else { "pwd" };
        shell_command(cmd).working_dir(temp_dir.path())
    } else if mode == "env_merge_remove" {
        let base = if Environment::is_windows() {
            ProcessStartInfo::new("cmd.exe")
                .args([
                    "/V:ON",
                    "/c",
                    "if defined CONF05_B (echo BAD) else (echo [!CONF05_A!]:[])",
                ])
                .create_no_window(true)
        } else {
            ProcessStartInfo::new("sh").args([
                "-c",
                "printf '[%s]:[%s]' \"${CONF05_A:-}\" \"${CONF05_B:-}\"",
            ])
        };
        base.envs([("CONF05_A", "first"), ("CONF05_B", "temp")])
            .env("conf05_a", "overwritten")
            .env_remove("conf05_b")
    } else if mode == "env_clear" {
        let probe_key = find_safe_probe_env_key()
            .unwrap_or_else(|| String::from("CONF05_FALLBACK_PROBE"));
        let base = if Environment::is_windows() {
            let com_spec = Environment::get_var("ComSpec")
                .unwrap_or_else(|| String::from("C:\\Windows\\System32\\cmd.exe"));
            let win_cmd = format!(
                "if defined {probe_key} (echo LEAK) else (if defined CONF05_PRE_CLEAR (echo LEAK2) else (echo [!ONLY_VAR!]))"
            );
            ProcessStartInfo::new(com_spec)
                .args(["/V:ON", "/c", &win_cmd])
                .create_no_window(true)
        } else {
            let sh_cmd = format!(
                "if [ -n \"${{{probe_key}+x}}\" ]; then printf LEAK; elif [ -n \"${{CONF05_PRE_CLEAR+x}}\" ]; then printf LEAK2; else printf '[%s]' \"$ONLY_VAR\"; fi"
            );
            ProcessStartInfo::new("/bin/sh").args(["-c", &sh_cmd])
        };
        base.env("CONF05_PRE_CLEAR", "stale")
            .env_clear()
            .env("ONLY_VAR", "clean_ok")
    } else {
        return RpcOutcome::expected_error(&format!("未知の mode です: {mode}"));
    };

    let out = match info.output() {
        Ok(o) => o,
        Err(e) => return RpcOutcome::expected_error(&format!("output 失敗: {e}")),
    };
    let stdout = match out.stdout_str() {
        Ok(s) => s.trim_end_matches(['\r', '\n']),
        Err(e) => return RpcOutcome::expected_error(&format!("stdout_str 失敗: {e}")),
    };

    if mode == "workdir" {
        let actual_name = Path::new(stdout).file_name();
        let expected_name = temp_dir.path().file_name();
        let matched = match (actual_name, expected_name) {
            (Some(a), Some(e)) => {
                if Environment::is_windows() {
                    a.eq_ignore_ascii_case(e)
                } else {
                    a == e
                }
            }
            _ => false,
        };
        return RpcOutcome::ok_with(|w| {
            w.write_bool(out.success());
            w.write_bool(matched);
        });
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(out.success());
        w.write_str(stdout);
    })
}

fn handle_process_stdio_pipes_sync(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input_text = match reader.read_string() {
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

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(input_text.as_bytes()) {
            return RpcOutcome::expected_error(&format!("stdin write_all 失敗: {e}"));
        }
        if let Err(e) = stdin.flush() {
            return RpcOutcome::expected_error(&format!("stdin flush 失敗: {e}"));
        }
    } else {
        return RpcOutcome::expected_error("stdin パイプが None です");
    }

    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return RpcOutcome::expected_error(&format!("wait_with_output 失敗: {e}")),
    };
    let stdout = match out.stdout_str() {
        Ok(s) => s.replace("\r\n", "\n"),
        Err(e) => return RpcOutcome::expected_error(&format!("stdout_str 失敗: {e}")),
    };
    let stderr = match out.stderr_str() {
        Ok(s) => String::from(s),
        Err(e) => return RpcOutcome::expected_error(&format!("stderr_str 失敗: {e}")),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(out.success());
        w.write_str(&stdout);
        w.write_str(&stderr);
    })
}

fn handle_process_child_streams_async(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let input_text = match reader.read_string() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = block_on(async {
        // 1. AsyncWrite (write_async / write_all_async / flush_async) + wait_with_output_async
        let mut c1 = pipe_echo_command()
            .stdin(Stdio::Piped)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .start()?;
        if let Some(mut stdin) = c1.stdin.take() {
            let bytes = input_text.as_bytes();
            let first = bytes.get(..1).unwrap_or(&[]);
            let rest = bytes.get(1..).unwrap_or(&[]);
            if !first.is_empty() {
                let _ = stdin.write_async(first).await?;
            }
            if !rest.is_empty() {
                stdin.write_all_async(rest).await?;
            }
            stdin.flush_async().await?;
        }
        let out1 = c1.wait_with_output_async().await?;
        let s1 = out1.stdout_str()?.replace("\r\n", "\n");

        // 2. ChildStdout / ChildStderr の同期・非同期個別 read / read_to_end
        let cmd = if Environment::is_windows() {
            "echo sync_out& echo sync_err>&2"
        } else {
            "printf 'sync_out\\n'; printf 'sync_err\\n' >&2"
        };
        let mut c2 = shell_command(cmd)
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .start()?;
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        if let Some(mut stdout) = c2.stdout.take() {
            let mut first_chunk = [0u8; 4];
            let n = stdout.read(&mut first_chunk)?;
            if let Some(slice) = first_chunk.get(..n) {
                out_buf.extend_from_slice(slice);
            }
            let _ = stdout.read_to_end(&mut out_buf)?;
        }
        if let Some(mut stderr) = c2.stderr.take() {
            let mut first_chunk = [0u8; 4];
            let n = stderr.read(&mut first_chunk)?;
            if let Some(slice) = first_chunk.get(..n) {
                err_buf.extend_from_slice(slice);
            }
            let _ = stderr.read_to_end(&mut err_buf)?;
        }
        let st2 = c2.wait()?;

        // 3. ChildStdout / ChildStderr の AsyncRead (read_async / read_to_end_async)
        let cmd_async = if Environment::is_windows() {
            "echo async_out& echo async_err>&2"
        } else {
            "printf 'async_out\\n'; printf 'async_err\\n' >&2"
        };
        let mut c3 = shell_command(cmd_async)
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .start()?;
        let mut aout_buf = Vec::new();
        let mut aerr_buf = Vec::new();
        if let Some(mut stdout) = c3.stdout.take() {
            let mut chunk = [0u8; 4];
            let n = stdout.read_async(&mut chunk).await?;
            if let Some(slice) = chunk.get(..n) {
                aout_buf.extend_from_slice(slice);
            }
            let _ = stdout.read_to_end_async(&mut aout_buf).await?;
        }
        if let Some(mut stderr) = c3.stderr.take() {
            let mut chunk = [0u8; 4];
            let n = stderr.read_async(&mut chunk).await?;
            if let Some(slice) = chunk.get(..n) {
                aerr_buf.extend_from_slice(slice);
            }
            let _ = stderr.read_to_end_async(&mut aerr_buf).await?;
        }
        let st3 = c3.wait_async().await?;

        Ok::<_, dotrs::System::IO::IoError>((
            out1.success(),
            s1,
            st2.success(),
            String::from_utf8_lossy(&out_buf).trim_end_matches(['\r', '\n']).to_string(),
            String::from_utf8_lossy(&err_buf).trim_end_matches(['\r', '\n']).to_string(),
            st3.success(),
            String::from_utf8_lossy(&aout_buf).trim_end_matches(['\r', '\n']).to_string(),
            String::from_utf8_lossy(&aerr_buf).trim_end_matches(['\r', '\n']).to_string(),
        ))
    });

    match res {
        Ok((ok1, s1, ok2, so, se, ok3, ao, ae)) => RpcOutcome::ok_with(|w| {
            w.write_bool(ok1);
            w.write_str(&s1);
            w.write_bool(ok2);
            w.write_str(&so);
            w.write_str(&se);
            w.write_bool(ok3);
            w.write_str(&ao);
            w.write_str(&ae);
        }),
        Err(e) => RpcOutcome::expected_error(&format!("ChildStreamsAsync 失敗: {e}")),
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
            .map(|o| o.success() && o.stdout_str().map(|s| s.trim() == "async_out").unwrap_or(false))
            .unwrap_or(false);
        let psi_out_ok = shell_command(out_cmd)
            .output_async()
            .await
            .map(|o| o.success() && o.stdout_str().map(|s| s.trim() == "async_out").unwrap_or(false))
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
