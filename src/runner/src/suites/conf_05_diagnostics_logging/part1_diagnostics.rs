use crate::engine::{CompareMode, SuiteRegistry};

use super::verifiers::{
    verify_bools_1, verify_bools_3, verify_bools_4, verify_bools_6, verify_bools_7, verify_bools_8,
    verify_bools_11, verify_child_streams_async, verify_piped_empty_input_os_specific,
    verify_process_output_os_newline, verify_resource_usage_and_pid_check,
    verify_stopwatch_between_forward, verify_stopwatch_between_reverse,
    verify_stopwatch_constants_and_init, verify_stopwatch_start_new_and_measure,
    verify_stopwatch_timestamp_and_elapsed,
};

const NS: &str = "System.Diagnostics";

/// `System.Diagnostics` 名前空間の適合テストケース群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    // --- Stopwatch ---
    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Stopwatch.ConstantsAndInit",
        "constants_and_initial_zero",
        CompareMode::Changed,
        "FREQUENCY 固定値と Stopwatch::new / Default 初期状態",
        |_| {},
        verify_stopwatch_constants_and_init,
    );

    reg.add(
        NS,
        "System.Diagnostics.Stopwatch.Lifecycle",
        "state_transitions_and_idempotency",
        CompareMode::Exact,
        "new -> start(冪等) -> stop(冪等) -> restart -> reset 状態遷移",
        |_| {},
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Stopwatch.StartNewAndMeasure",
        "measure_stop_freeze_resume_reset_5ms",
        CompareMode::Changed,
        "sleep_ms=5: start_new, stop 後凍結, 再開累積, restart, reset",
        |w| w.write_i32(5),
        verify_stopwatch_start_new_and_measure,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Stopwatch.StartNewAndMeasure",
        "measure_stop_freeze_resume_reset_0ms",
        CompareMode::Changed,
        "sleep_ms=0: 境界値 0ms での停止凍結・リセット動作",
        |w| w.write_i32(0),
        verify_stopwatch_start_new_and_measure,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Stopwatch.TimestampAndElapsed",
        "monotonic_timestamp_5ms",
        CompareMode::Changed,
        "sleep_ms=5: get_timestamp 単調性および get_elapsed_time",
        |w| w.write_i32(5),
        verify_stopwatch_timestamp_and_elapsed,
    );

    reg.add(
        NS,
        "System.Diagnostics.Stopwatch.GetElapsedTimeBetween",
        "equal_timestamps_zero",
        CompareMode::Exact,
        "start=1_000_000_000, end=1_000_000_000 (同一値ゼロ境界)",
        |w| {
            w.write_i64(1_000_000_000);
            w.write_i64(1_000_000_000);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Stopwatch.GetElapsedTimeBetween",
        "forward_2500ms",
        CompareMode::Changed,
        "start=1_000_000_000, end=3_500_000_000 (+2500ms)",
        |w| {
            w.write_i64(1_000_000_000);
            w.write_i64(3_500_000_000);
        },
        verify_stopwatch_between_forward,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Stopwatch.GetElapsedTimeBetween",
        "reverse_non_panic_negative_2500ms",
        CompareMode::Changed,
        "start=3_500_000_000, end=1_000_000_000 (逆順非パニック・負 TimeSpan)",
        |w| {
            w.write_i64(3_500_000_000);
            w.write_i64(1_000_000_000);
        },
        verify_stopwatch_between_reverse,
    );

    // --- ShutdownSignal (非破壊経路) ---
    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ShutdownSignal.NonDestructive",
        "install_idempotent_timeout_and_token",
        CompareMode::DotrsOnly,
        "install べき等性, is_requested=false, wait_timeout(0/5ms/-1ms), cancellation_token",
        |_| {},
        verify_bools_8,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ShutdownSignal.WaitWithTokenCanceled",
        "wait_with_pre_canceled_token",
        CompareMode::DotrsOnly,
        "pre_canceled=true: 事前キャンセル済みトークンで OperationCanceled",
        |w| w.write_bool(true),
        verify_bools_1,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ShutdownSignal.WaitWithTokenCanceled",
        "wait_with_delayed_cancel_token",
        CompareMode::DotrsOnly,
        "pre_canceled=false: cancel_after_ms(15) による OperationCanceled",
        |w| w.write_bool(false),
        verify_bools_1,
    );

    // --- Process / 補助型 ---
    reg.add(
        NS,
        "System.Diagnostics.Process.RunExitCode",
        "exit_code_0_success",
        CompareMode::Exact,
        "code=0: 正常終了",
        |w| w.write_i32(0),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.RunExitCode",
        "exit_code_7_failure",
        CompareMode::Exact,
        "code=7: 非ゼロ終了コード",
        |w| w.write_i32(7),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.RunExitCode",
        "exit_code_42_failure",
        CompareMode::Exact,
        "code=42: 非ゼロ終了コード境界",
        |w| w.write_i32(42),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.RunNotFound",
        "nonexistent_executable_error",
        CompareMode::Error,
        "存在しないコマンド起動で NotFound エラー",
        |w| w.write_str("dotrs_conf05_nonexistent_executable_99999"),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.RunNotFound",
        "empty_program_error",
        CompareMode::Error,
        "空プログラム名起動でエラー",
        |w| w.write_str(""),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.OutputCapture",
        "stdout_stderr_trimmed_exact",
        CompareMode::Exact,
        "stdout='hello_stdout', stderr='warn_stderr', trim_output=true",
        |w| {
            w.write_str("hello_stdout");
            w.write_str("warn_stderr");
            w.write_bool(true);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Process.OutputCapture",
        "stdout_stderr_raw_newline_os_specific",
        CompareMode::OsSpecific,
        "stdout='raw_out', stderr='raw_err', trim_output=false (Win CRLF vs Linux LF)",
        |w| {
            w.write_str("raw_out");
            w.write_str("raw_err");
            w.write_bool(false);
        },
        verify_process_output_os_newline,
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.WorkingDirAndEnv",
        "working_dir_temp_isolation",
        CompareMode::Exact,
        "mode='workdir': 一時ディレクトリでの作業ディレクトリ隔離実行",
        |w| w.write_str("workdir"),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.WorkingDirAndEnv",
        "env_case_insensitive_merge_and_remove",
        CompareMode::Exact,
        "mode='env_merge_remove': 環境変数大文字小文字無視上書き・削除",
        |w| w.write_str("env_merge_remove"),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.WorkingDirAndEnv",
        "env_clear_isolation",
        CompareMode::Exact,
        "mode='env_clear': 親環境変数継承無効化と新規環境変数のみ設定",
        |w| w.write_str("env_clear"),
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.StdioPipesAndChildStreamsSync",
        "piped_utf8_multibyte_roundtrip",
        CompareMode::Exact,
        "ChildStdin::write_all + flush + drop EOF -> wait_with_output (UTF-8マルチバイト)",
        |w| w.write_str("ping_日本語_🚀\n2行目\n"),
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Process.StdioPipesAndChildStreamsSync",
        "piped_empty_input",
        CompareMode::OsSpecific,
        "空入力の stdin 即時 EOF 処理 (Win find /v \"\" は exit=1, Linux cat は exit=0)",
        |w| w.write_str(""),
        verify_piped_empty_input_os_specific,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Process.ChildStreamsAsync",
        "async_write_read_stdout_stderr",
        CompareMode::DotrsOnly,
        "ChildStdin/ChildStdout/ChildStderr の同期・非同期個別 I/O",
        |w| w.write_str("async_pipe_line1\nline2\n"),
        verify_child_streams_async,
    );

    reg.add(
        NS,
        "System.Diagnostics.Process.ControlWaitKillTimeout",
        "start_id_try_wait_timeout_kill_wait",
        CompareMode::Exact,
        "timeout_ms=15: start, id, try_wait, wait_timeout, kill, wait",
        |w| w.write_i32(15),
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Process.WaitOrKillTimeoutAndStdioVariants",
        "wait_or_kill_timeout_and_stdio_inherit_null",
        CompareMode::DotrsOnly,
        "Stdio::Inherit/Null, wait_timeout(ZERO/-1ms), wait_or_kill_timeout(-1ms/20ms)",
        |_| {},
        verify_bools_6,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Process.AsyncRunAndCancel",
        "run_output_wait_token_kill_async_all",
        CompareMode::DotrsOnly,
        "run_async, output_async, *_with_token_async, wait_or_kill_async 等全非同期制御",
        |_| {},
        verify_bools_11,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.Process.ResourceUsageAndIsRunning",
        "current_resource_usage_and_pid_check",
        CompareMode::Changed,
        "current_resource_usage (PID/WorkingSet/Peak/CPU時間) と PID=0 生存判定 (dotrs=false vs Win .NET System Idle Process)",
        |_| {},
        verify_resource_usage_and_pid_check,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ProcessStartInfo.BuilderInspect",
        "builder_getters_and_clone",
        CompareMode::DotrsOnly,
        "ProcessStartInfo ビルダー設定 (arg/args/raw_args/working_dir/create_no_window/kill_on_parent_exit) と Clone",
        |_| {},
        verify_bools_3,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ExitStatus.Values",
        "from_raw_code_raw_code_success_display",
        CompareMode::DotrsOnly,
        "ExitStatus::from_raw(0 / 42 / 0xC0000005), code, raw_code, success, Display",
        |_| {},
        verify_bools_3,
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ProcessOutput.Methods",
        "bom_strip_encoding_invalid_utf8_lossy",
        CompareMode::DotrsOnly,
        "ProcessOutput 全 8 メソッド (BOM 除去, ProcessEncoding デコード, InvalidUtf8, lossy)",
        |_| {},
        verify_bools_4,
    );

    // --- ProcessEncoding ---
    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "utf8_multibyte_encode",
        CompareMode::Exact,
        "CP65001 (UTF-8) 厳密エンコード: '日本語UTF8🚀'",
        |w| {
            w.write_i32(65001);
            w.write_bool(true);
            w.write_str("日本語UTF8🚀");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "utf8_multibyte_decode",
        CompareMode::Exact,
        "CP65001 (UTF-8) 厳密デコード: '日本語UTF8🚀'",
        |w| {
            w.write_i32(65001);
            w.write_bool(false);
            w.write_str("");
            w.write_bytes("日本語UTF8🚀".as_bytes());
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "utf16le_encode",
        CompareMode::Exact,
        "CP1200 (UTF-16LE) 厳密エンコード: 'ABC日本'",
        |w| {
            w.write_i32(1200);
            w.write_bool(true);
            w.write_str("ABC日本");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "utf16be_decode",
        CompareMode::Exact,
        "CP1201 (UTF-16BE) 厳密デコード: 'AB'",
        |w| {
            w.write_i32(1201);
            w.write_bool(false);
            w.write_str("");
            w.write_bytes(&[0x00, 0x41, 0x00, 0x42]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "shift_jis_encode",
        CompareMode::Exact,
        "CP932 (Shift-JIS) 厳密エンコード: '日本語_SJIS'",
        |w| {
            w.write_i32(932);
            w.write_bool(true);
            w.write_str("日本語_SJIS");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "shift_jis_decode",
        CompareMode::Exact,
        "CP932 (Shift-JIS) 厳密デコード: [0x93,0xFA,0x96,0x7B,0x8C,0xEA]",
        |w| {
            w.write_i32(932);
            w.write_bool(false);
            w.write_str("");
            w.write_bytes(&[0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "ascii_encode_valid",
        CompareMode::Exact,
        "CP20127 (ASCII) 厳密エンコード: 'ASCII_123'",
        |w| {
            w.write_i32(20127);
            w.write_bool(true);
            w.write_str("ASCII_123");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "latin1_encode_valid",
        CompareMode::Exact,
        "CP28591 (Latin-1) 厳密エンコード: 'café'",
        |w| {
            w.write_i32(28591);
            w.write_bool(true);
            w.write_str("café");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "euc_jp_encode",
        CompareMode::Exact,
        "CP51932 (EUC-JP) 厳密エンコード: '日本語'",
        |w| {
            w.write_i32(51932);
            w.write_bool(true);
            w.write_str("日本語");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "iso_2022_jp_encode",
        CompareMode::Exact,
        "CP50220 (ISO-2022-JP) 厳密エンコード: '日本語'",
        |w| {
            w.write_i32(50220);
            w.write_bool(true);
            w.write_str("日本語");
            w.write_bytes(&[]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "invalid_utf8_decode_error",
        CompareMode::Error,
        "CP65001 不正バイト列 [0xFF, 0xFE] デコード拒否",
        |w| {
            w.write_i32(65001);
            w.write_bool(false);
            w.write_str("");
            w.write_bytes(&[0xFF, 0xFE]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "invalid_sjis_decode_error",
        CompareMode::Error,
        "CP932 先行バイト欠損 [0x81] デコード拒否",
        |w| {
            w.write_i32(932);
            w.write_bool(false);
            w.write_str("");
            w.write_bytes(&[0x81]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "invalid_utf16le_odd_bytes_error",
        CompareMode::Error,
        "CP1200 奇数長 UTF-16LE [0x41, 0x00, 0x42] デコード拒否",
        |w| {
            w.write_i32(1200);
            w.write_bool(false);
            w.write_str("");
            w.write_bytes(&[0x41, 0x00, 0x42]);
        },
    );

    reg.add(
        NS,
        "System.Diagnostics.ProcessEncoding.EncodeDecode",
        "unencodable_ascii_error",
        CompareMode::Error,
        "CP20127 表現不能文字 'あ' エンコード拒否",
        |w| {
            w.write_i32(20127);
            w.write_bool(true);
            w.write_str("あ");
            w.write_bytes(&[]);
        },
    );

    reg.add_with_verifier(
        NS,
        "System.Diagnostics.ProcessEncoding.LossyAndConversion",
        "from_to_encoding_bom_lossy_ebcdic_console",
        CompareMode::DotrsOnly,
        "from_encoding/to_encoding/TryFrom, BOM除去, lossy, CP930/CP939, Console",
        |_| {},
        verify_bools_7,
    );
}
