use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::Diagnostics::{Process, ProcessStartInfo, Stdio};
use dotrs::System::Environment;
use dotrs::System::IO::{AsyncRead, AsyncWrite, Path, Read, TempDirectory, Write};
use dotrs::System::Threading::block_on;

use crate::protocol::{PayloadReader, RpcOutcome};
use crate::server::HandlerRegistry;

/// `Process` 前半（起動・入出力キャプチャ・環境・非同期ストリーム）のハンドラ群を登録します。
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
}

pub(super) fn shell_command(cmd_line: &str) -> ProcessStartInfo {
    if Environment::is_windows() {
        ProcessStartInfo::new("cmd.exe")
            .args(["/c", cmd_line])
            .create_no_window(true)
    } else {
        ProcessStartInfo::new("sh").args(["-c", cmd_line])
    }
}

pub(super) fn pipe_echo_command() -> ProcessStartInfo {
    if Environment::is_windows() {
        ProcessStartInfo::new("find")
            .args(["/v", ""])
            .create_no_window(true)
    } else {
        ProcessStartInfo::new("cat")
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
        let cmd = if Environment::is_windows() {
            "cd"
        } else {
            "pwd"
        };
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
        let probe_key =
            find_safe_probe_env_key().unwrap_or_else(|| String::from("CONF05_FALLBACK_PROBE"));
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
            String::from_utf8_lossy(&out_buf)
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            String::from_utf8_lossy(&err_buf)
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            st3.success(),
            String::from_utf8_lossy(&aout_buf)
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            String::from_utf8_lossy(&aerr_buf)
                .trim_end_matches(['\r', '\n'])
                .to_string(),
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
