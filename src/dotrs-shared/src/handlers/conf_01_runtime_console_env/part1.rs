use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::Diagnostics::{ProcessOutput, ProcessStartInfo, Stdio};
use dotrs::System::IO::{
    AsyncRead, AsyncWrite, Cursor, IoError, IoErrorKind, Read, TempDirectory, Write,
};
use dotrs::System::Threading::block_on;
use dotrs::System::{
    Console, ConsoleColor, Environment, KeyCode, KeyEvent, KeyModifiers, RawModeGuard, Stderr,
    Stdin, Stdout, TimeSpan,
};
use dotrs::runtime::{IntoExitCode, SystemAllocator, exit_process, now_micros};

use crate::protocol::{
    PayloadReader, PayloadWriter, RpcOutcome, RpcStatus, build_request_frame, parse_response_body,
    read_frame_body, write_frame_all,
};
use crate::server::HandlerRegistry;

/// `runtime`、`Console`、`Environment` の各ハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
    // runtime
    reg.register("runtime._ChildExit", handle_child_exit);
    reg.register("runtime.NowMicros", handle_now_micros);
    reg.register("runtime.SystemAllocator", handle_system_allocator);
    reg.register("runtime.IntoExitCode", handle_into_exit_code);
    reg.register("runtime.ExitProcessChild", handle_exit_process_child);

    // System.Console
    reg.register("System.Console.IsTerminal", handle_console_is_terminal);
    reg.register("System.Console.NonTtyQueries", handle_console_non_tty_queries);
    reg.register("System.Console.ConsoleColor", handle_console_color);
    reg.register("System.Console.KeyTypes", handle_console_key_types);
    reg.register("System._ChildConsoleOut", handle_child_console_out);
    reg.register("System.Console.ChildOutput", handle_console_child_output);
    reg.register("System._ChildStdinEof", handle_child_stdin_eof);
    reg.register("System.Console.ChildStdinEof", handle_console_child_stdin_eof);

    // System.Environment
    reg.register("System.Environment.NewLine", handle_env_new_line);
    reg.register("System.Environment.PlatformInfo", handle_env_platform_info);
    reg.register("System.Environment.SystemPathsAndCmd", handle_env_system_paths_and_cmd);
    reg.register("System.Environment.ParseArgs", handle_env_parse_args);
    reg.register("System._ChildEnvExpand", handle_child_env_expand);
    reg.register("System.Environment.ExpandVars", handle_env_expand_vars);
    reg.register("System.Environment.VarErrors", handle_env_var_errors);
    reg.register("System.Environment.SetCurrentDirErrors", handle_env_set_cwd_errors);
    reg.register("System._ChildEnvAndCwd", handle_child_env_and_cwd);
    reg.register("System.Environment.ChildEnvAndCwd", handle_env_child_env_and_cwd);
    reg.register("System.Environment.ChildEmptyEnvVar", handle_env_child_empty_env_var);
    reg.register("System.Environment.ExitChild", handle_env_exit_child);
}

fn run_self_with_frame(
    api_id: &str,
    args: &[u8],
    envs: &[(&str, &str)],
) -> Result<ProcessOutput, String> {
    let exe = Environment::current_exe().map_err(|e| format!("current_exe 失敗: {e}"))?;
    let mut info = ProcessStartInfo::new(exe.as_str())
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .create_no_window(true);
    for (k, v) in envs {
        info = info.env(*k, *v);
    }

    let mut child = info.start().map_err(|e| format!("子プロセス起動失敗: {e}"))?;
    let frame = build_request_frame(1, api_id, args)?;
    if let Some(mut stdin) = child.stdin.take() {
        write_frame_all(&mut stdin, &frame)
            .map_err(|e| format!("子プロセス stdin 書き込み失敗: {e}"))?;
        drop(stdin);
    }
    child
        .wait_with_output()
        .map_err(|e| format!("子プロセス待機失敗: {e}"))
}

fn decode_single_response(stdout_bytes: &[u8]) -> Result<RpcOutcome, String> {
    let mut cursor = Cursor::new(stdout_bytes);
    let body = read_frame_body(&mut cursor)
        .map_err(|e| format!("子プロセス応答フレーム読み取り失敗: {e}"))?
        .ok_or_else(|| String::from("子プロセスから応答フレームが返却されませんでした"))?;
    let (_, outcome) = parse_response_body(&body)?;
    Ok(outcome)
}

fn handle_child_exit(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let mode = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let code = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match mode {
        0 => exit_process(code as u32),
        1 => Environment::exit(code),
        2 => {
            let err: Result<(), IoError> = Err(IoError::new(IoErrorKind::InvalidInput, "入力不正テスト"));
            let exit_code = err.into_exit_code();
            let _ = Console::flush_error();
            exit_process(exit_code);
        }
        _ => RpcOutcome::fatal(&format!("不正な mode です: {mode}")),
    }
}

fn handle_now_micros(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let t1 = now_micros();
    let mut acc = 0u64;
    for i in 1..=500u64 {
        acc = acc.wrapping_add(i);
    }
    let _ = acc;
    let t2 = now_micros();
    RpcOutcome::ok_with(|w| {
        w.write_u64(t1);
        w.write_u64(t2);
    })
}

#[repr(align(64))]
struct Aligned64([u8; 64]);

fn handle_system_allocator(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let _alloc_marker: SystemAllocator = SystemAllocator;
    let zero_box = Box::new(());
    let empty_vec: Vec<u8> = Vec::new();
    let aligned_box = Box::new(Aligned64([0xA5; 64]));
    let mut big_vec: Vec<u8> = Vec::with_capacity(65_536);
    for idx in 0..65_536usize {
        big_vec.push((idx & 0xFF) as u8);
    }
    let mut text = String::from("SystemAllocator:");
    text.push_str("OK");

    let align_ok = aligned_box.0.first().copied() == Some(0xA5)
        && aligned_box.0.get(63).copied() == Some(0xA5);
    let big_ok = big_vec.len() == 65_536
        && big_vec.first().copied() == Some(0)
        && big_vec.get(255).copied() == Some(255)
        && big_vec.get(65_535).copied() == Some(255);
    let zero_ok = empty_vec.is_empty();
    let _ = zero_box;

    RpcOutcome::ok_with(|w| {
        w.write_bool(align_ok);
        w.write_bool(big_ok);
        w.write_bool(zero_ok);
        w.write_str(&text);
    })
}

fn handle_into_exit_code(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let c_unit = ().into_exit_code();
    let c_u32 = 7u32.into_exit_code();
    let c_i32 = 42i32.into_exit_code();
    let c_neg = (-1i32).into_exit_code();
    let c_ok = Ok::<u32, IoError>(3).into_exit_code();

    let mut arg_w = PayloadWriter::new();
    arg_w.write_u8(2);
    arg_w.write_i32(0);
    let child = match run_self_with_frame("runtime._ChildExit", arg_w.as_bytes(), &[]) {
        Ok(out) => out,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    let err_exit = child.status.raw_code();
    let stderr_text = String::from_utf8_lossy(&child.stderr).trim().to_string();

    RpcOutcome::ok_with(|w| {
        w.write_u32(c_unit);
        w.write_u32(c_u32);
        w.write_u32(c_i32);
        w.write_u32(c_neg);
        w.write_u32(c_ok);
        w.write_u32(err_exit);
        w.write_str(&stderr_text);
    })
}

fn handle_exit_process_child(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let code = match reader.read_u32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut arg_w = PayloadWriter::new();
    arg_w.write_u8(0);
    arg_w.write_i32(code as i32);
    let child = match run_self_with_frame("runtime._ChildExit", arg_w.as_bytes(), &[]) {
        Ok(out) => out,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    RpcOutcome::ok_with(|w| {
        w.write_i32(child.status.code());
        w.write_u32(child.status.raw_code());
        w.write_bool(child.status.success());
    })
}

fn handle_console_is_terminal(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| {
        w.write_bool(Console::is_stdin_terminal());
        w.write_bool(Console::is_stdout_terminal());
        w.write_bool(Console::is_stderr_terminal());
        w.write_bool(Console::is_terminal());
    })
}

fn handle_console_non_tty_queries(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let size_ok = match Console::terminal_size() {
        None => true,
        Some((cols, rows)) => cols >= 1 && rows >= 1,
    };
    let vt_ok = matches!(Console::enable_virtual_terminal(), Ok(false));
    let raw_err = match Console::enable_raw_mode() {
        Err(e) => e.kind() == IoErrorKind::InvalidInput,
        Ok(guard) => {
            let typed_guard: RawModeGuard = guard;
            drop(typed_guard);
            false
        }
    };
    let try_key_err = matches!(Console::try_read_key(), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let poll_zero_err =
        matches!(Console::poll_key(TimeSpan::ZERO), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let poll_neg_err = matches!(
        Console::poll_key(TimeSpan::from_millis(-5)),
        Err(e) if e.kind() == IoErrorKind::InvalidInput
    );
    let read_key_err = matches!(Console::read_key(), Err(e) if e.kind() == IoErrorKind::InvalidInput);

    RpcOutcome::ok_with(|w| {
        w.write_bool(size_ok);
        w.write_bool(vt_ok);
        w.write_bool(raw_err);
        w.write_bool(try_key_err);
        w.write_bool(poll_zero_err);
        w.write_bool(poll_neg_err);
        w.write_bool(read_key_err);
    })
}

fn handle_console_color(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let colors = [
        ConsoleColor::default(),
        ConsoleColor::Default,
        ConsoleColor::Black,
        ConsoleColor::Red,
        ConsoleColor::Green,
        ConsoleColor::Yellow,
        ConsoleColor::Blue,
        ConsoleColor::Magenta,
        ConsoleColor::Cyan,
        ConsoleColor::White,
        ConsoleColor::BrightBlack,
        ConsoleColor::BrightRed,
        ConsoleColor::BrightGreen,
        ConsoleColor::BrightYellow,
        ConsoleColor::BrightBlue,
        ConsoleColor::BrightMagenta,
        ConsoleColor::BrightCyan,
        ConsoleColor::BrightWhite,
        ConsoleColor::Ansi256(0),
        ConsoleColor::Ansi256(208),
        ConsoleColor::Ansi256(255),
        ConsoleColor::Rgb(0, 0, 0),
        ConsoleColor::Rgb(12, 34, 56),
        ConsoleColor::Rgb(255, 255, 255),
    ];

    let mut fg_out = String::new();
    let mut bg_out = String::new();
    for c in colors {
        c.write_fg_ansi(&mut fg_out);
        c.write_bg_ansi(&mut bg_out);
    }

    RpcOutcome::ok_with(|w| {
        w.write_str(&fg_out);
        w.write_str(&bg_out);
    })
}

fn handle_console_key_types(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let codes = [
        KeyCode::Char('a'),
        KeyCode::Char('🚀'),
        KeyCode::Enter,
        KeyCode::Escape,
        KeyCode::Backspace,
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Delete,
        KeyCode::Insert,
        KeyCode::Home,
        KeyCode::End,
        KeyCode::PageUp,
        KeyCode::PageDown,
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::F(1),
        KeyCode::F(12),
    ];
    let codes_ok = codes.len() == 19 && codes.first() != codes.get(1);

    let mut m = KeyModifiers::default();
    let empty_ok = m.is_empty() && m == KeyModifiers::NONE && m.bits() == 0;
    m |= KeyModifiers::SHIFT;
    m |= KeyModifiers::CONTROL;
    let combo = KeyModifiers::SHIFT | KeyModifiers::CONTROL;
    let contains_ok = m == combo
        && m.contains(KeyModifiers::NONE)
        && m.contains(KeyModifiers::SHIFT)
        && m.contains(combo)
        && !m.contains(KeyModifiers::ALT)
        && m.bits() == 0b011;
    let mut masked = m & (KeyModifiers::CONTROL | KeyModifiers::ALT);
    masked &= KeyModifiers::CONTROL;
    let mask_ok = masked == KeyModifiers::CONTROL && KeyModifiers::ALT.bits() == 4;

    let ev = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL);
    let ev_ok = ev.code == KeyCode::Char('q') && ev.modifiers == KeyModifiers::CONTROL;

    let inputs: [&[u8]; 18] = [
        b"a",
        b"\r",
        b"\t",
        b"\x7f",
        b"\x00",
        b"\x03",
        "あ".as_bytes(),
        "🚀".as_bytes(),
        b"\x1b",
        b"\x1ba",
        b"\x1b[A",
        b"\x1bOD",
        b"\x1b[Z",
        b"\x1bOP",
        b"\x1b[1;5C",
        b"\x1b[15;5~",
        b"\x1b[3~",
        b"\x1b[H",
    ];
    let mut parsed_summary = Vec::with_capacity(inputs.len());
    for raw in inputs {
        let label = match KeyEvent::parse_ansi_sequence(raw) {
            Some((k, n)) => format!("{:?}:{}:{n}", k.code, k.modifiers.bits()),
            None => String::from("NONE"),
        };
        parsed_summary.push(label);
    }

    let invalid_inputs: [&[u8]; 5] = [
        b"",
        &[0xE3, 0x81],
        b"\x1b[1;",
        &[0x80],
        &[0xFF],
    ];
    let mut invalid_all_none = true;
    for raw in invalid_inputs {
        if KeyEvent::parse_ansi_sequence(raw).is_some() {
            invalid_all_none = false;
        }
    }

    RpcOutcome::ok_with(|w| {
        w.write_bool(codes_ok);
        w.write_bool(empty_ok);
        w.write_bool(contains_ok);
        w.write_bool(mask_ok);
        w.write_bool(ev_ok);
        w.write_bool(invalid_all_none);
        w.write_string_array(&parsed_summary);
    })
}

fn handle_child_console_out(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match scenario {
        0 => {
            Console::write("A:");
            Console::write_line("こんにちは🚀");
            Console::write_error("ERR1:");
            Console::write_error_line("エラー行");
            let _ = Console::flush();
            let _ = Console::flush_error();
            exit_process(0);
        }
        1 => {
            let mut out = Console::stdout();
            let mut out2 = Stdout::new();
            let mut err = Console::stderr();
            let mut err2 = Stderr::new();
            let _ = out.write_str("OUT_STR|");
            let _ = out2.write_all(b"ALL|");
            let _ = block_on(async {
                let _ = out2.write_all_async(b"ASYNC").await;
                let _ = out2.flush_async().await;
            });
            let _ = out.flush();

            let _ = err.write_str("ERR_STR|");
            let _ = err2.write_all(b"ALL|");
            let _ = block_on(async {
                let _ = err2.write_all_async(b"ASYNC").await;
                let _ = err2.flush_async().await;
            });
            let _ = err.flush();
            exit_process(0);
        }
        2 => {
            Console::set_foreground_color(ConsoleColor::BrightGreen);
            Console::set_background_color(ConsoleColor::Rgb(1, 2, 3));
            Console::reset_color();
            Console::set_cursor_position(0, 0);
            Console::move_cursor_up(0);
            Console::move_cursor_up(2);
            Console::move_cursor_down(3);
            Console::move_cursor_right(4);
            Console::move_cursor_left(1);
            Console::set_cursor_visible(false);
            Console::set_cursor_visible(true);
            Console::clear_screen();
            Console::clear_line();
            Console::enter_alternate_screen();
            Console::leave_alternate_screen();
            let _ = Console::flush();
            exit_process(0);
        }
        _ => RpcOutcome::fatal(&format!("未知の scenario です: {scenario}")),
    }
}

fn handle_console_child_output(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let scenario = match reader.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut arg_w = PayloadWriter::new();
    arg_w.write_u8(scenario);
    let out = match run_self_with_frame("System._ChildConsoleOut", arg_w.as_bytes(), &[]) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(out.status.success());
        w.write_bytes(&out.stdout);
        w.write_bytes(&out.stderr);
    })
}

fn handle_child_stdin_eof(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let r1 = matches!(Console::read_line(), Ok(None));
    let r2 = matches!(block_on(Console::read_line_async()), Ok(None));
    let mut s1 = Stdin::new();
    let r3 = matches!(s1.read_line(), Ok(None));
    let mut buf = [0u8; 8];
    let r4 = matches!(s1.read(&mut buf), Ok(0));
    let mut s2 = Console::stdin();
    let r5 = matches!(block_on(s2.read_async(&mut buf)), Ok(0));
    let r6 = matches!(
        Console::read_password(None),
        Err(e) if e.kind() == IoErrorKind::UnexpectedEof
    );

    RpcOutcome::ok_with(|w| {
        w.write_bool(r1);
        w.write_bool(r2);
        w.write_bool(r3);
        w.write_bool(r4);
        w.write_bool(r5);
        w.write_bool(r6);
    })
}

fn handle_console_child_stdin_eof(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let out = match run_self_with_frame("System._ChildStdinEof", &[], &[]) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    if !out.status.success() {
        return RpcOutcome::expected_error(&format!("子プロセス異常終了: {}", out.status.code()));
    }
    match decode_single_response(&out.stdout) {
        Ok(resp) => resp,
        Err(e) => RpcOutcome::expected_error(&e),
    }
}

fn handle_env_new_line(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| {
        w.write_str(Environment::NEW_LINE);
        w.write_str(Environment::new_line());
    })
}

fn handle_env_platform_info(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    RpcOutcome::ok_with(|w| {
        w.write_str(Environment::os_name());
        w.write_str(Environment::arch_name());
        w.write_bool(Environment::is_windows());
        w.write_bool(Environment::is_linux());
        w.write_u32(u32::try_from(Environment::processor_count()).unwrap_or(u32::MAX));
        w.write_u32(Environment::process_id());
        w.write_bool(Environment::is_privileged_process());
        w.write_u64(Environment::tick_count64());
        w.write_i128(Environment::uptime().total_nanos());
    })
}

fn handle_env_system_paths_and_cmd(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let machine = match Environment::machine_name() {
        Ok(s) => s,
        Err(e) => return RpcOutcome::expected_error(&format!("machine_name 失敗: {e}")),
    };
    let cwd = match Environment::current_dir() {
        Ok(p) => String::from(p.as_str()),
        Err(e) => return RpcOutcome::expected_error(&format!("current_dir 失敗: {e}")),
    };
    let exe = match Environment::current_exe() {
        Ok(p) => String::from(p.as_str()),
        Err(e) => return RpcOutcome::expected_error(&format!("current_exe 失敗: {e}")),
    };
    let cmd_line = Environment::command_line();
    let args = Environment::args();
    let args_len = u32::try_from(args.len()).unwrap_or(u32::MAX);
    let args_first = args.first().cloned().unwrap_or_default();

    let home = Environment::home_dir().map(|p| String::from(p.as_str()));
    let config = Environment::config_dir().map(|p| String::from(p.as_str()));
    let data = Environment::data_dir().map(|p| String::from(p.as_str()));
    let cache = Environment::cache_dir().map(|p| String::from(p.as_str()));

    RpcOutcome::ok_with(|w| {
        w.write_str(&machine);
        w.write_str(&cwd);
        w.write_str(&exe);
        w.write_str(&cmd_line);
        w.write_u32(args_len);
        w.write_str(&args_first);
        w.write_option(home.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(config.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(data.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(cache.as_ref(), |pw, s| pw.write_str(s));
    })
}

fn handle_env_parse_args(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let cmd = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let parsed = Environment::parse_args(cmd);
    RpcOutcome::ok_with(|w| w.write_string_array(&parsed))
}

fn handle_child_env_expand(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let template = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let expanded = Environment::expand_vars(template);
    RpcOutcome::ok_with(|w| w.write_str(&expanded))
}

fn handle_env_expand_vars(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let template = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let use_child_env = match reader.read_bool() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    if !use_child_env {
        let expanded = Environment::expand_vars(template);
        return RpcOutcome::ok_with(|w| w.write_str(&expanded));
    }

    let mut arg_w = PayloadWriter::new();
    arg_w.write_str(template);
    let envs = [
        ("CONF01_X", "alpha"),
        ("CONF01_JP", "東京"),
        ("CONF01_EMPTY", ""),
    ];
    let out = match run_self_with_frame("System._ChildEnvExpand", arg_w.as_bytes(), &envs) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    if !out.status.success() {
        return RpcOutcome::expected_error(&format!("子プロセス異常終了: {}", out.status.code()));
    }
    match decode_single_response(&out.stdout) {
        Ok(resp) => resp,
        Err(e) => RpcOutcome::expected_error(&e),
    }
}

fn handle_env_var_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let g1 = Environment::get_var("").is_none();
    let g2 = Environment::get_var("A=B").is_none();
    let g3 = Environment::get_var("A\0B").is_none();
    let s1 = matches!(Environment::set_var("", "v"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let s2 = matches!(Environment::set_var("A=B", "v"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let s3 = matches!(Environment::set_var("A\0B", "v"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let s4 = matches!(Environment::set_var("CONF01_BADVAL", "a\0b"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let r1 = matches!(Environment::remove_var(""), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let r2 = matches!(Environment::remove_var("A=B"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let r3 = matches!(Environment::remove_var("A\0B"), Err(e) if e.kind() == IoErrorKind::InvalidInput);

    RpcOutcome::ok_with(|w| {
        w.write_bool(g1 && g2 && g3);
        w.write_bool(s1 && s2 && s3 && s4);
        w.write_bool(r1 && r2 && r3);
    })
}

fn handle_env_set_cwd_errors(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let before = match Environment::current_dir() {
        Ok(p) => String::from(p.as_str()),
        Err(e) => return RpcOutcome::expected_error(&format!("current_dir 失敗: {e}")),
    };
    let not_found_err = matches!(
        Environment::set_current_dir("__nonexistent_conf01_dir_12345__"),
        Err(e) if e.kind() == IoErrorKind::NotFound
    );
    let nul_err = matches!(
        Environment::set_current_dir("bad\0path"),
        Err(e) if e.kind() == IoErrorKind::InvalidInput
    );
    let empty_err = Environment::set_current_dir("").is_err();
    let after = match Environment::current_dir() {
        Ok(p) => String::from(p.as_str()),
        Err(e) => return RpcOutcome::expected_error(&format!("current_dir 失敗: {e}")),
    };

    RpcOutcome::ok_with(|w| {
        w.write_bool(not_found_err);
        w.write_bool(nul_err);
        w.write_bool(empty_err);
        w.write_bool(before == after);
    })
}

fn handle_child_env_and_cwd(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let inherited = Environment::get_var("CONF01_INHERITED");
    if let Err(e) = Environment::set_var("CONF01_ADDED", "val_123") {
        return RpcOutcome::expected_error(&format!("set_var 失敗: {e}"));
    }
    let added = Environment::get_var("CONF01_ADDED");
    let vars = Environment::vars();
    let found_in_vars = vars.iter().any(|(k, v)| k == "CONF01_ADDED" && v == "val_123");
    if let Err(e) = Environment::remove_var("CONF01_ADDED") {
        return RpcOutcome::expected_error(&format!("remove_var 失敗: {e}"));
    }
    let after_remove = Environment::get_var("CONF01_ADDED");
    let _ = Environment::remove_var("CONF01_NEVER_EXISTED_XYZ");

    let original_cwd = match Environment::current_dir() {
        Ok(p) => p,
        Err(e) => return RpcOutcome::expected_error(&format!("current_dir 失敗: {e}")),
    };
    let temp_dir = match TempDirectory::create() {
        Ok(d) => d,
        Err(e) => return RpcOutcome::expected_error(&format!("TempDirectory 作成失敗: {e}")),
    };
    let cwd_matched = match Environment::set_current_dir(temp_dir.path()) {
        Ok(()) => {
            let cur = Environment::current_dir()
                .map(|p| String::from(p.as_str()))
                .unwrap_or_default();
            let cur_trim = cur.trim_end_matches(['/', '\\']);
            let exp_trim = temp_dir.path().as_str().trim_end_matches(['/', '\\']);
            let eq = if Environment::is_windows() {
                cur_trim.eq_ignore_ascii_case(exp_trim)
            } else {
                cur_trim == exp_trim
            };
            let _ = Environment::set_current_dir(&original_cwd);
            eq
        }
        Err(_) => false,
    };
    drop(temp_dir);

    RpcOutcome::ok_with(|w| {
        w.write_option(inherited.as_ref(), |pw, s| pw.write_str(s));
        w.write_option(added.as_ref(), |pw, s| pw.write_str(s));
        w.write_bool(found_in_vars);
        w.write_option(after_remove.as_ref(), |pw, s| pw.write_str(s));
        w.write_bool(cwd_matched);
    })
}

fn handle_env_child_env_and_cwd(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let out = match run_self_with_frame(
        "System._ChildEnvAndCwd",
        &[],
        &[("CONF01_INHERITED", "hello_日本語")],
    ) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    if !out.status.success() {
        return RpcOutcome::expected_error(&format!("子プロセス異常終了: {}", out.status.code()));
    }
    match decode_single_response(&out.stdout) {
        Ok(resp) => resp,
        Err(e) => RpcOutcome::expected_error(&e),
    }
}

fn handle_env_child_empty_env_var(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    let out = match run_self_with_frame(
        "System._ChildEnvExpand",
        &{
            let mut w = PayloadWriter::new();
            w.write_str("[${CONF01_EMPTY}|${CONF01_EMPTY:-def}|%CONF01_EMPTY%]");
            w.into_vec()
        },
        &[("CONF01_EMPTY", "")],
    ) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    if !out.status.success() {
        return RpcOutcome::expected_error(&format!("子プロセス異常終了: {}", out.status.code()));
    }
    let expanded = match decode_single_response(&out.stdout) {
        Ok(resp) if resp.status == RpcStatus::Ok => {
            let mut r = PayloadReader::new(&resp.payload);
            let s = match r.read_string() {
                Ok(v) => v,
                Err(e) => return RpcOutcome::expected_error(&e),
            };
            s
        }
        Ok(resp) => return resp,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    RpcOutcome::ok_with(|w| w.write_str(&expanded))
}

fn handle_env_exit_child(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let code = match reader.read_i32() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut arg_w = PayloadWriter::new();
    arg_w.write_u8(1);
    arg_w.write_i32(code);
    let child = match run_self_with_frame("runtime._ChildExit", arg_w.as_bytes(), &[]) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(&e),
    };
    RpcOutcome::ok_with(|w| {
        w.write_i32(child.status.code());
        w.write_u32(child.status.raw_code());
        w.write_bool(child.status.success());
    })
}
