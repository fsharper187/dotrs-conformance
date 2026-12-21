use alloc::format;
use alloc::string::String;
use dotrs::System::Environment;
use dotrs::System::IO::{IoErrorKind, TempDirectory};

use super::part1::{decode_single_response, run_self_with_frame};
use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome, RpcStatus};
use crate::server::HandlerRegistry;

/// `System.Environment` の各ハンドラを登録します。
pub(super) fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Environment.NewLine", handle_env_new_line);
    reg.register("System.Environment.PlatformInfo", handle_env_platform_info);
    reg.register(
        "System.Environment.SystemPathsAndCmd",
        handle_env_system_paths_and_cmd,
    );
    reg.register("System.Environment.ParseArgs", handle_env_parse_args);
    reg.register("System._ChildEnvExpand", handle_child_env_expand);
    reg.register("System.Environment.ExpandVars", handle_env_expand_vars);
    reg.register("System.Environment.VarErrors", handle_env_var_errors);
    reg.register(
        "System.Environment.SetCurrentDirErrors",
        handle_env_set_cwd_errors,
    );
    reg.register("System._ChildEnvAndCwd", handle_child_env_and_cwd);
    reg.register(
        "System.Environment.ChildEnvAndCwd",
        handle_env_child_env_and_cwd,
    );
    reg.register(
        "System.Environment.ChildEmptyEnvVar",
        handle_env_child_empty_env_var,
    );
    reg.register("System.Environment.ExitChild", handle_env_exit_child);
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
    let s1 =
        matches!(Environment::set_var("", "v"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let s2 =
        matches!(Environment::set_var("A=B", "v"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let s3 = matches!(Environment::set_var("A\0B", "v"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let s4 = matches!(Environment::set_var("CONF01_BADVAL", "a\0b"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let r1 = matches!(Environment::remove_var(""), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let r2 =
        matches!(Environment::remove_var("A=B"), Err(e) if e.kind() == IoErrorKind::InvalidInput);
    let r3 =
        matches!(Environment::remove_var("A\0B"), Err(e) if e.kind() == IoErrorKind::InvalidInput);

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
    let found_in_vars = vars
        .iter()
        .any(|(k, v)| k == "CONF01_ADDED" && v == "val_123");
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
