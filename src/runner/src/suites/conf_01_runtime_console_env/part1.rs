use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers;

/// `runtime`、`System.Console`、`System.Environment` の適合テストケースを登録します。
pub(super) fn register(reg: &mut SuiteRegistry) {
    // --- runtime ---
    reg.add_with_verifier(
        "runtime",
        "runtime.NowMicros",
        "now_micros_monotonic_nonzero",
        CompareMode::DotrsOnly,
        "引数なし（単調増加マイクロ秒クロックの連続取得検証）",
        |_| {},
        verifiers::verify_runtime_now_micros,
    );

    reg.add_with_verifier(
        "runtime",
        "runtime.SystemAllocator",
        "system_allocator_zero_aligned_large",
        CompareMode::DotrsOnly,
        "引数なし（0B・64Bアライメント・64KiB確保解放検証）",
        |_| {},
        verifiers::verify_runtime_system_allocator,
    );

    reg.add_with_verifier(
        "runtime",
        "runtime.IntoExitCode",
        "into_exit_code_all_impls_and_err_stderr",
        CompareMode::DotrsOnly,
        "引数なし（()/u32/i32/Ok/Err 変換＋子プロセス stderr 出力検証）",
        |_| {},
        verifiers::verify_runtime_into_exit_code,
    );

    reg.add_with_verifier(
        "runtime",
        "runtime.ExitProcessChild",
        "exit_process_child_code_0",
        CompareMode::DotrsOnly,
        "code=0（子プロセス隔離 exit_process 終了コード検証）",
        |w| w.write_u32(0),
        verifiers::verify_runtime_exit_0,
    );

    reg.add_with_verifier(
        "runtime",
        "runtime.ExitProcessChild",
        "exit_process_child_code_42",
        CompareMode::DotrsOnly,
        "code=42（子プロセス隔離 exit_process 終了コード検証）",
        |w| w.write_u32(42),
        verifiers::verify_runtime_exit_42,
    );

    reg.add_with_verifier(
        "runtime",
        "runtime.ExitProcessChild",
        "exit_process_child_code_neg1_os_specific",
        CompareMode::DotrsOnly,
        "code=0xFFFFFFFF（Win=-1 / Linux=255 終了コード検証）",
        |w| w.write_u32(u32::MAX),
        verifiers::verify_runtime_exit_neg1,
    );

    // --- System.Console ---
    reg.add(
        "System",
        "System.Console.IsTerminal",
        "pipe_server_non_tty_all_false",
        CompareMode::Exact,
        "引数なし（パイプ接続サーバーでの stdin/stdout/stderr/both 非TTY判定）",
        |_| {},
    );

    reg.add_with_verifier(
        "System",
        "System.Console.NonTtyQueries",
        "non_tty_terminal_size_vt_raw_key_errors",
        CompareMode::DotrsOnly,
        "引数なし（非TTY時の terminal_size/VT/RawModeGuard/read_key エラー安全性）",
        |_| {},
        verifiers::verify_console_non_tty,
    );

    reg.add_with_verifier(
        "System",
        "System.Console.ConsoleColor",
        "console_color_all_variants_fg_bg_ansi",
        CompareMode::DotrsOnly,
        "引数なし（Default/16色/Ansi256/Rgb 全バリアント SGR 生成検証）",
        |_| {},
        verifiers::verify_console_color,
    );

    reg.add_with_verifier(
        "System",
        "System.Console.KeyTypes",
        "key_code_modifiers_event_and_ansi_parser",
        CompareMode::DotrsOnly,
        "引数なし（KeyCode全17種/KeyModifiers演算/KeyEvent::parse_ansi_sequence正常・異常）",
        |_| {},
        verifiers::verify_console_key_types,
    );

    reg.add_with_verifier(
        "System",
        "System.Console.ChildOutput",
        "child_console_write_line_utf8_and_error",
        CompareMode::DotrsOnly,
        "scenario=0（子プロセス隔離 write/write_line/write_error/write_error_line OS改行検証）",
        |w| w.write_u8(0),
        verifiers::verify_console_child_out_basic,
    );

    reg.add_with_verifier(
        "System",
        "System.Console.ChildOutput",
        "child_stdout_stderr_sync_async_write_flush",
        CompareMode::DotrsOnly,
        "scenario=1（子プロセス隔離 Stdout/Stderr 同期・非同期書き込み＆フラッシュ）",
        |w| w.write_u8(1),
        verifiers::verify_console_child_out_streams,
    );

    reg.add_with_verifier(
        "System",
        "System.Console.ChildOutput",
        "child_console_ansi_color_cursor_alt_screen",
        CompareMode::DotrsOnly,
        "scenario=2（子プロセス隔離 ANSI カラー・カーソル移動・代替スクリーン出力検証）",
        |w| w.write_u8(2),
        verifiers::verify_console_child_out_ansi,
    );

    reg.add_with_verifier(
        "System",
        "System.Console.ChildStdinEof",
        "child_stdin_eof_sync_async_password",
        CompareMode::DotrsOnly,
        "引数なし（閉じた stdin パイプでの Stdin/read_line/read_password EOF 検証）",
        |_| {},
        verifiers::verify_console_child_stdin_eof,
    );

    // --- System.Environment ---
    reg.add_with_verifier(
        "System",
        "System.Environment.NewLine",
        "new_line_const_and_fn_os_specific",
        CompareMode::OsSpecific,
        "引数なし（Windows CRLF / Linux LF 検証）",
        |_| {},
        verifiers::verify_env_new_line,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.PlatformInfo",
        "os_arch_pid_cpus_uptime_os_specific",
        CompareMode::OsSpecific,
        "引数なし（os_name/arch_name/is_windows/is_linux/processor_count/pid/uptime）",
        |_| {},
        verifiers::verify_env_platform_info,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.SystemPathsAndCmd",
        "machine_cwd_exe_cmd_args_special_folders",
        CompareMode::OsSpecific,
        "引数なし（machine_name/current_dir/current_exe/args/home/config/data/cache）",
        |_| {},
        verifiers::verify_env_system_paths_and_cmd,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.ParseArgs",
        "parse_args_empty_string",
        CompareMode::DotrsOnly,
        "cmd=\"\"（空文字列の引数分割）",
        |w| w.write_str(""),
        verifiers::verify_env_parse_args_empty,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.ParseArgs",
        "parse_args_quotes_escapes_utf8",
        CompareMode::DotrsOnly,
        "クォート・空白・日本語UTF-8・エスケープ文字を含むコマンドライン分割",
        |w| {
            w.write_str(
                "\"/opt/tools/dotrs app\" --flag \"日本語 引数\" \"a\\\"b\" \"sub\\\\dir\\\\\"",
            )
        },
        verifiers::verify_env_parse_args_complex,
    );

    reg.add(
        "System",
        "System.Environment.ExpandVars",
        "expand_vars_percent_and_missing_exact",
        CompareMode::Exact,
        "use_child_env=true, template=\"%CONF01_X%|%CONF01_JP%|%CONF01_MISSING%\"",
        |w| {
            w.write_str("%CONF01_X%|%CONF01_JP%|%CONF01_MISSING%");
            w.write_bool(true);
        },
    );

    reg.add(
        "System",
        "System.Environment.ExpandVars",
        "expand_vars_literal_no_placeholders_exact",
        CompareMode::Exact,
        "use_child_env=false, template=\"plain-literal-50%-and-$100\"",
        |w| {
            w.write_str("plain-literal-50%-and-$100");
            w.write_bool(false);
        },
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.ExpandVars",
        "expand_vars_posix_default_syntax_changed",
        CompareMode::Changed,
        "use_child_env=true, POSIX $VAR/${VAR}/${VAR:-def} 展開（.NET は未展開維持）",
        |w| {
            w.write_str("$CONF01_X|${CONF01_JP}|${CONF01_MISSING:-def}|${CONF01_EMPTY:-def2}|${CONF01_MISSING:-}|$100|50%");
            w.write_bool(true);
        },
        verifiers::verify_env_expand_vars_posix,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.ExpandVars",
        "expand_vars_mixed_percent_and_posix_changed",
        CompareMode::Changed,
        "use_child_env=true, %VAR% と $VAR/${MISSING} 混在展開",
        |w| {
            w.write_str("%CONF01_X%|$CONF01_X|%CONF01_MISSING%|${CONF01_MISSING}");
            w.write_bool(true);
        },
        verifiers::verify_env_expand_vars_mixed,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.VarErrors",
        "env_var_invalid_names_and_nul_rejected",
        CompareMode::DotrsOnly,
        "引数なし（空名・'='含む名・NULバイト含有時の get_var/set_var/remove_var 検証）",
        |_| {},
        verifiers::verify_env_var_errors,
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.SetCurrentDirErrors",
        "set_current_dir_not_found_nul_empty_errors",
        CompareMode::DotrsOnly,
        "引数なし（不在パス・NUL・空文字で set_current_dir エラー＆CWD不変検証）",
        |_| {},
        verifiers::verify_env_set_cwd_errors,
    );

    reg.add(
        "System",
        "System.Environment.ChildEnvAndCwd",
        "child_env_rw_vars_and_temp_cwd_exact",
        CompareMode::Exact,
        "引数なし（子プロセス隔離での環境変数継承・追加・削除・TempDir CWD変更検証）",
        |_| {},
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.ChildEmptyEnvVar",
        "child_empty_env_var_preserved_for_posix_default",
        CompareMode::DotrsOnly,
        "引数なし（空文字列環境変数の保持と ${EMPTY:-def} フォールバック検証）",
        |_| {},
        verifiers::verify_env_child_empty_var,
    );

    reg.add(
        "System",
        "System.Environment.ExitChild",
        "env_exit_child_code_0_exact",
        CompareMode::Exact,
        "code=0（子プロセス隔離 Environment.Exit(0) 検証）",
        |w| w.write_i32(0),
    );

    reg.add(
        "System",
        "System.Environment.ExitChild",
        "env_exit_child_code_42_exact",
        CompareMode::Exact,
        "code=42（子プロセス隔離 Environment.Exit(42) 検証）",
        |w| w.write_i32(42),
    );

    reg.add_with_verifier(
        "System",
        "System.Environment.ExitChild",
        "env_exit_child_code_neg1_os_specific",
        CompareMode::OsSpecific,
        "code=-1（Win=-1 / Linux=255 終了コード検証）",
        |w| w.write_i32(-1),
        verifiers::verify_env_exit_neg1,
    );
}
