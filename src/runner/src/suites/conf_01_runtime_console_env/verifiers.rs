use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

fn get_orig<'a>(resp: &'a FourEnvResponses) -> Result<&'a Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))
}

fn expect_ok<'a>(env: &str, res: &'a Result<RpcOutcome, String>) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.payload);
            Err(format!("[{env}] Ok を期待しましたが {:?} でした: {detail}", o.status))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn expect_err(env: &str, res: &Result<RpcOutcome, String>) -> Result<String, String> {
    match res {
        Ok(o) if o.status == RpcStatus::ExpectedError => {
            Ok(String::from_utf8_lossy(&o.payload).into_owned())
        }
        Ok(o) => Err(format!(
            "[{env}] ExpectedError を期待しましたが {:?} ({} bytes) でした",
            o.status,
            o.payload.len()
        )),
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

fn ensure_dotrs_3env_same(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if w.payload != g.payload {
        return Err(String::from("[dotrs-glibc] dotrs-win とペイロードが不一致です"));
    }
    if w.payload != m.payload {
        return Err(String::from("[dotrs-musl] dotrs-win とペイロードが不一致です"));
    }
    Ok(w)
}

fn ensure_dotrs_3env_err_contains(resp: &FourEnvResponses, needle: &str) -> Result<(), String> {
    let w = expect_err("dotrs-win", &resp.win)?;
    let g = expect_err("dotrs-glibc", &resp.glibc)?;
    let m = expect_err("dotrs-musl", &resp.musl)?;
    if !needle.is_empty() {
        for (env, msg) in [("dotrs-win", w), ("dotrs-glibc", g), ("dotrs-musl", m)] {
            if !msg.contains(needle) {
                return Err(format!("[{env}] エラー詳細に '{needle}' が含まれません: {msg}"));
            }
        }
    }
    Ok(())
}

// --- runtime 検証関数群 ---

pub(super) fn verify_runtime_now_micros(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let t1 = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        let t2 = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if t2 < t1 || t2 == 0 {
            return Err(format!("[{env}] now_micros 単調性/非ゼロ不正: t1={t1}, t2={t2}"));
        }
    }
    Ok(())
}

pub(super) fn verify_runtime_system_allocator(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let align_ok = r.read_bool()?;
    let big_ok = r.read_bool()?;
    let zero_ok = r.read_bool()?;
    let text = r.read_str()?;
    r.ensure_exhausted()?;
    if !(align_ok && big_ok && zero_ok && text == "SystemAllocator:OK") {
        return Err(format!(
            "SystemAllocator 検証失敗: align={align_ok}, big={big_ok}, zero={zero_ok}, text={text}"
        ));
    }
    Ok(())
}

pub(super) fn verify_runtime_into_exit_code(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let c_unit = r.read_u32()?;
    let c_u32 = r.read_u32()?;
    let c_i32 = r.read_u32()?;
    let c_neg = r.read_u32()?;
    let c_ok = r.read_u32()?;
    let err_exit = r.read_u32()?;
    let stderr_text = r.read_str()?;
    r.ensure_exhausted()?;
    if c_unit != 0 || c_u32 != 7 || c_i32 != 42 || c_neg != u32::MAX || c_ok != 3 || err_exit != 1 {
        return Err(format!(
            "IntoExitCode 変換値不正: unit={c_unit}, u32={c_u32}, i32={c_i32}, neg={c_neg}, ok={c_ok}, err={err_exit}"
        ));
    }
    if stderr_text != "Error: InvalidInput: 入力不正テスト" {
        return Err(format!("IntoExitCode Err 出力不正: '{stderr_text}'"));
    }
    Ok(())
}

pub(super) fn verify_runtime_exit_0(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let code = r.read_i32()?;
    let raw = r.read_u32()?;
    let success = r.read_bool()?;
    r.ensure_exhausted()?;
    if code != 0 || raw != 0 || !success {
        return Err(format!("exit(0) 不正: code={code}, raw={raw}, success={success}"));
    }
    Ok(())
}

pub(super) fn verify_runtime_exit_42(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let code = r.read_i32()?;
    let raw = r.read_u32()?;
    let success = r.read_bool()?;
    r.ensure_exhausted()?;
    if code != 42 || raw != 42 || success {
        return Err(format!("exit(42) 不正: code={code}, raw={raw}, success={success}"));
    }
    Ok(())
}

pub(super) fn verify_runtime_exit_neg1(resp: &FourEnvResponses) -> Result<(), String> {
    check_exit_tuple("dotrs-win", &resp.win, -1, u32::MAX, false)?;
    check_exit_tuple("dotrs-glibc", &resp.glibc, 255, 255, false)?;
    check_exit_tuple("dotrs-musl", &resp.musl, 255, 255, false)?;
    Ok(())
}

fn check_exit_tuple(
    env: &str,
    res: &Result<RpcOutcome, String>,
    exp_code: i32,
    exp_raw: u32,
    exp_success: bool,
) -> Result<(), String> {
    let out = expect_ok(env, res)?;
    let mut r = PayloadReader::new(&out.payload);
    let code = r.read_i32().map_err(|e| format!("[{env}] {e}"))?;
    let raw = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
    let success = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    if code != exp_code || raw != exp_raw || success != exp_success {
        return Err(format!(
            "[{env}] exit 値不一致: actual=({code}, {raw}, {success}), expected=({exp_code}, {exp_raw}, {exp_success})"
        ));
    }
    Ok(())
}

// --- Console 検証関数群 ---

pub(super) fn verify_console_non_tty(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..7usize {
        let b = r.read_bool()?;
        if !b {
            return Err(format!("Console 非TTY 検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub(super) fn verify_console_color(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let fg = r.read_str()?;
    let bg = r.read_str()?;
    r.ensure_exhausted()?;

    let exp_fg = concat!(
        "\x1b[39m\x1b[39m",
        "\x1b[30m\x1b[31m\x1b[32m\x1b[33m\x1b[34m\x1b[35m\x1b[36m\x1b[37m",
        "\x1b[90m\x1b[91m\x1b[92m\x1b[93m\x1b[94m\x1b[95m\x1b[96m\x1b[97m",
        "\x1b[38;5;0m\x1b[38;5;208m\x1b[38;5;255m",
        "\x1b[38;2;0;0;0m\x1b[38;2;12;34;56m\x1b[38;2;255;255;255m"
    );
    let exp_bg = concat!(
        "\x1b[49m\x1b[49m",
        "\x1b[40m\x1b[41m\x1b[42m\x1b[43m\x1b[44m\x1b[45m\x1b[46m\x1b[47m",
        "\x1b[100m\x1b[101m\x1b[102m\x1b[103m\x1b[104m\x1b[105m\x1b[106m\x1b[107m",
        "\x1b[48;5;0m\x1b[48;5;208m\x1b[48;5;255m",
        "\x1b[48;2;0;0;0m\x1b[48;2;12;34;56m\x1b[48;2;255;255;255m"
    );
    if fg != exp_fg {
        return Err(format!("ConsoleColor fg SGR 不一致: actual={fg}"));
    }
    if bg != exp_bg {
        return Err(format!("ConsoleColor bg SGR 不一致: actual={bg}"));
    }
    Ok(())
}

pub(super) fn verify_console_key_types(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..6usize {
        if !r.read_bool()? {
            return Err(format!("KeyTypes フラグ[{idx}] が false でした"));
        }
    }
    let parsed = r.read_string_array()?;
    r.ensure_exhausted()?;
    let expected = [
        "Char('a'):0:1",
        "Enter:0:1",
        "Tab:0:1",
        "Backspace:0:1",
        "Char(' '):2:1",
        "Char('c'):2:1",
        "Char('あ'):0:3",
        "Char('🚀'):0:4",
        "Escape:0:1",
        "Char('a'):4:2",
        "Up:0:3",
        "Left:0:3",
        "BackTab:1:3",
        "F(1):0:3",
        "Right:2:6",
        "F(5):2:7",
        "Delete:0:4",
        "Home:0:3",
    ];
    if parsed.len() != expected.len() {
        return Err(format!("KeyEvent 解析要素数不一致: {}", parsed.len()));
    }
    for (idx, exp) in expected.iter().enumerate() {
        if parsed.get(idx).map(String::as_str) != Some(*exp) {
            return Err(format!(
                "KeyEvent[{idx}] 不一致: actual={:?}, expected={exp}",
                parsed.get(idx)
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_console_child_out_basic(resp: &FourEnvResponses) -> Result<(), String> {
    check_child_out("dotrs-win", &resp.win, "A:こんにちは🚀\r\n".as_bytes(), "ERR1:エラー行\r\n".as_bytes())?;
    check_child_out("dotrs-glibc", &resp.glibc, "A:こんにちは🚀\n".as_bytes(), "ERR1:エラー行\n".as_bytes())?;
    check_child_out("dotrs-musl", &resp.musl, "A:こんにちは🚀\n".as_bytes(), "ERR1:エラー行\n".as_bytes())?;
    Ok(())
}

pub(super) fn verify_console_child_out_streams(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        check_child_out(env, res, b"OUT_STR|ALL|ASYNC", b"ERR_STR|ALL|ASYNC")?;
    }
    Ok(())
}

pub(super) fn verify_console_child_out_ansi(resp: &FourEnvResponses) -> Result<(), String> {
    let exp_out = b"\x1b[92m\x1b[48;2;1;2;3m\x1b[0m\x1b[1;1H\x1b[2A\x1b[3B\x1b[4C\x1b[1D\x1b[?25l\x1b[?25h\x1b[2J\x1b[H\x1b[2K\x1b[?1049h\x1b[?1049l";
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        check_child_out(env, res, exp_out, b"")?;
    }
    Ok(())
}

fn check_child_out(
    env: &str,
    res: &Result<RpcOutcome, String>,
    exp_stdout: &[u8],
    exp_stderr: &[u8],
) -> Result<(), String> {
    let out = expect_ok(env, res)?;
    let mut r = PayloadReader::new(&out.payload);
    let success = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
    let stdout_b = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
    let stderr_b = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
    if !success {
        return Err(format!("[{env}] 子プロセスが非ゼロ終了しました"));
    }
    if stdout_b != exp_stdout {
        return Err(format!(
            "[{env}] stdout 不一致: actual={:?}, expected={:?}",
            String::from_utf8_lossy(stdout_b),
            String::from_utf8_lossy(exp_stdout)
        ));
    }
    if stderr_b != exp_stderr {
        return Err(format!(
            "[{env}] stderr 不一致: actual={:?}, expected={:?}",
            String::from_utf8_lossy(stderr_b),
            String::from_utf8_lossy(exp_stderr)
        ));
    }
    Ok(())
}

pub(super) fn verify_console_child_stdin_eof(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..6usize {
        if !r.read_bool()? {
            return Err(format!("Stdin EOF 検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

// --- Environment 検証関数群 ---

pub(super) fn verify_env_new_line(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res, exp) in [
        ("csharp", orig, "\r\n"),
        ("dotrs-win", &resp.win, "\r\n"),
        ("dotrs-glibc", &resp.glibc, "\n"),
        ("dotrs-musl", &resp.musl, "\n"),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let c = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        let f = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if c != exp || f != exp {
            return Err(format!("[{env}] NEW_LINE 不一致: const={c:?}, fn={f:?}"));
        }
    }
    Ok(())
}

pub(super) fn verify_env_platform_info(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res, exp_os, exp_win, exp_lin) in [
        ("csharp", orig, "windows", true, false),
        ("dotrs-win", &resp.win, "windows", true, false),
        ("dotrs-glibc", &resp.glibc, "linux", false, true),
        ("dotrs-musl", &resp.musl, "linux", false, true),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let os_name = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        let arch_name = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        let is_win = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let is_lin = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let procs = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let pid = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let _priv = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let _tick = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        let uptime_ns = r.read_i128().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        if os_name != exp_os || is_win != exp_win || is_lin != exp_lin {
            return Err(format!(
                "[{env}] OS 判定不一致: os={os_name}, win={is_win}, lin={is_lin}"
            ));
        }
        if !matches!(arch_name, "x86_64" | "aarch64" | "x86" | "arm") {
            return Err(format!("[{env}] arch_name 異常: {arch_name}"));
        }
        if procs < 1 || pid == 0 || uptime_ns < 0 {
            return Err(format!(
                "[{env}] システム値異常: procs={procs}, pid={pid}, uptime_ns={uptime_ns}"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_env_system_paths_and_cmd(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    let (orig_home, orig_cfg, orig_data) = check_paths_single("csharp", orig)?;
    let (win_home, win_cfg, win_data) = check_paths_single("dotrs-win", &resp.win)?;
    let _ = check_paths_single("dotrs-glibc", &resp.glibc)?;
    let _ = check_paths_single("dotrs-musl", &resp.musl)?;

    if !opt_str_eq_ci(&orig_home, &win_home)
        || !opt_str_eq_ci(&orig_cfg, &win_cfg)
        || !opt_str_eq_ci(&orig_data, &win_data)
    {
        return Err(format!(
            "Windows 特殊ディレクトリ不一致: orig=({orig_home:?},{orig_cfg:?},{orig_data:?}) vs win=({win_home:?},{win_cfg:?},{win_data:?})"
        ));
    }
    Ok(())
}

fn opt_str_eq_ci(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        (None, None) => true,
        _ => false,
    }
}

fn check_paths_single(
    env: &str,
    res: &Result<RpcOutcome, String>,
) -> Result<(Option<String>, Option<String>, Option<String>), String> {
    let out = expect_ok(env, res)?;
    let mut r = PayloadReader::new(&out.payload);
    let machine = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let cwd = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let exe = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let cmd_line = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let args_len = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
    let args_first = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
    let home = r.read_option(|pr| pr.read_string()).map_err(|e| format!("[{env}] {e}"))?;
    let cfg = r.read_option(|pr| pr.read_string()).map_err(|e| format!("[{env}] {e}"))?;
    let data = r.read_option(|pr| pr.read_string()).map_err(|e| format!("[{env}] {e}"))?;
    let cache = r.read_option(|pr| pr.read_string()).map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

    if machine.is_empty() || cwd.is_empty() || exe.is_empty() || cmd_line.is_empty() {
        return Err(format!("[{env}] 必須パス/情報文字列が空です"));
    }
    if args_len < 1 || args_first.is_empty() {
        return Err(format!("[{env}] args が空です: len={args_len}"));
    }
    for (name, val) in [("home", &home), ("config", &cfg), ("data", &data), ("cache", &cache)] {
        if matches!(val, Some(s) if s.is_empty()) {
            return Err(format!("[{env}] {name}_dir が空文字列の Some です"));
        }
    }
    Ok((home, cfg, data))
}

pub(super) fn verify_env_parse_args_empty(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let arr = r.read_string_array()?;
    r.ensure_exhausted()?;
    if !arr.is_empty() {
        return Err(format!("空入力の parse_args が非空でした: {arr:?}"));
    }
    Ok(())
}

pub(super) fn verify_env_parse_args_complex(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let arr = r.read_string_array()?;
    r.ensure_exhausted()?;
    let expected = [
        "/opt/tools/dotrs app",
        "--flag",
        "日本語 引数",
        "a\"b",
        "sub\\\\dir\\",
    ];
    if arr.len() != expected.len() {
        return Err(format!("parse_args 要素数不一致: {arr:?}"));
    }
    for (idx, exp) in expected.iter().enumerate() {
        if arr.get(idx).map(String::as_str) != Some(*exp) {
            return Err(format!("parse_args[{idx}] 不一致: actual={:?}, expected={exp}", arr.get(idx)));
        }
    }
    Ok(())
}

pub(super) fn verify_env_expand_vars_posix(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    let mut ro = PayloadReader::new(&orig.payload);
    let orig_str = ro.read_str()?;
    ro.ensure_exhausted()?;
    let exp_orig = "$CONF01_X|${CONF01_JP}|${CONF01_MISSING:-def}|${CONF01_EMPTY:-def2}|${CONF01_MISSING:-}|$100|50%";
    if orig_str != exp_orig {
        return Err(format!("[csharp] POSIX 構文非展開期待値不一致: {orig_str}"));
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let d_str = rd.read_str()?;
    rd.ensure_exhausted()?;
    let exp_dotrs = "alpha|東京|def|def2||$100|50%";
    if d_str != exp_dotrs {
        return Err(format!("[dotrs] POSIX 展開期待値不一致: actual={d_str}, expected={exp_dotrs}"));
    }
    Ok(())
}

pub(super) fn verify_env_expand_vars_mixed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    let mut ro = PayloadReader::new(&orig.payload);
    let orig_str = ro.read_str()?;
    ro.ensure_exhausted()?;
    if orig_str != "alpha|$CONF01_X|%CONF01_MISSING%|${CONF01_MISSING}" {
        return Err(format!("[csharp] 混在展開不一致: {orig_str}"));
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let d_str = rd.read_str()?;
    rd.ensure_exhausted()?;
    if d_str != "alpha|alpha|%CONF01_MISSING%|${CONF01_MISSING}" {
        return Err(format!("[dotrs] 混在展開不一致: {d_str}"));
    }
    Ok(())
}

pub(super) fn verify_env_var_errors(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..3usize {
        if !r.read_bool()? {
            return Err(format!("Environment 無効変数エラー検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub(super) fn verify_env_set_cwd_errors(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..4usize {
        if !r.read_bool()? {
            return Err(format!("set_current_dir エラー検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub(super) fn verify_env_child_empty_var(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let s = r.read_str()?;
    r.ensure_exhausted()?;
    if s != "[|def|]" {
        return Err(format!("空環境変数展開不一致: actual={s}, expected=[|def|]"));
    }
    Ok(())
}

pub(super) fn verify_env_exit_neg1(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    check_exit_tuple("csharp", orig, -1, u32::MAX, false)?;
    check_exit_tuple("dotrs-win", &resp.win, -1, u32::MAX, false)?;
    check_exit_tuple("dotrs-glibc", &resp.glibc, 255, 255, false)?;
    check_exit_tuple("dotrs-musl", &resp.musl, 255, 255, false)?;
    Ok(())
}

// --- Guid 検証関数群 ---

pub(super) fn verify_guid_from_str_order(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..6usize {
        if !r.read_bool()? {
            return Err(format!("Guid FromStr/Ord 検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub(super) fn verify_guid_bytes_mixed_vs_rfc9562(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok("csharp", get_orig(resp)?)?;
    let mut ro = PayloadReader::new(&orig.payload);
    let orig_bytes = ro.read_bytes()?;
    let orig_str = ro.read_str()?;
    ro.ensure_exhausted()?;
    let exp_mixed_le: [u8; 16] = [
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    if orig_bytes != exp_mixed_le || orig_str != "00112233-4455-6677-8899-aabbccddeeff" {
        return Err(format!("[csharp] 混合 LE バイト不一致: {orig_bytes:02x?}"));
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let d_bytes = rd.read_bytes()?;
    let d_str = rd.read_str()?;
    rd.ensure_exhausted()?;
    let exp_rfc_be: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    if d_bytes != exp_rfc_be || d_str != "00112233-4455-6677-8899-aabbccddeeff" {
        return Err(format!("[dotrs] RFC 9562 BE バイト不一致: {d_bytes:02x?}"));
    }
    Ok(())
}

pub(super) fn verify_guid_create_v4(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let b1 = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let b2 = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let v1 = r.read_u8().map_err(|e| format!("[{env}] {e}"))?;
        let v2 = r.read_u8().map_err(|e| format!("[{env}] {e}"))?;
        let is_empty = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let neq = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        let var1 = b1.get(8).copied().unwrap_or(0) >> 6;
        let var2 = b2.get(8).copied().unwrap_or(0) >> 6;
        if b1.len() != 16 || b2.len() != 16 || v1 != 4 || v2 != 4 || var1 != 2 || var2 != 2 || is_empty || !neq {
            return Err(format!("[{env}] UUID v4 検証失敗: v=({v1},{v2}), var=({var1},{var2}), empty={is_empty}, neq={neq}"));
        }
    }
    Ok(())
}

pub(super) fn verify_guid_create_v7(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..5usize {
        if !r.read_bool()? {
            return Err(format!("Guid::create_v7 単調性/仕様検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

pub(super) fn verify_guid_v7_ts_epoch(resp: &FourEnvResponses) -> Result<(), String> {
    check_guid_v7_ts_all(resp, 0)
}

pub(super) fn verify_guid_v7_ts_2024(resp: &FourEnvResponses) -> Result<(), String> {
    check_guid_v7_ts_all(resp, 1_733_900_000_123)
}

fn check_guid_v7_ts_all(resp: &FourEnvResponses, expected_ms: u64) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ver = r.read_u8().map_err(|e| format!("[{env}] {e}"))?;
        let var = r.read_u8().map_err(|e| format!("[{env}] {e}"))?;
        let ts = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if ver != 7 || var != 2 || ts != expected_ms {
            return Err(format!("[{env}] v7 時刻検証失敗: ver={ver}, var={var}, ts={ts}, exp={expected_ms}"));
        }
    }
    Ok(())
}

pub(super) fn verify_guid_v7_ts_neg_clamp(resp: &FourEnvResponses) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    check_dotrs_guid_v7_ts(resp, 0)
}

pub(super) fn verify_guid_v7_ts_max_clamp(resp: &FourEnvResponses) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    check_dotrs_guid_v7_ts(resp, 0x0000_FFFF_FFFF_FFFF)
}

fn check_dotrs_guid_v7_ts(resp: &FourEnvResponses, expected_ms: u64) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ver = r.read_u8().map_err(|e| format!("[{env}] {e}"))?;
        let var = r.read_u8().map_err(|e| format!("[{env}] {e}"))?;
        let ts = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if ver != 7 || var != 2 || ts != expected_ms {
            return Err(format!("[{env}] v7 クランプ検証失敗: ver={ver}, var={var}, ts={ts}, exp={expected_ms}"));
        }
    }
    Ok(())
}

// --- Random 検証関数群 ---

pub(super) fn verify_random_from_seed_suite(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let reproducible = r.read_bool()?;
    let _u64_1 = r.read_u64()?;
    let _u32_val = r.read_u32()?;
    let i32_val = r.read_i32()?;
    let i64_val = r.read_i64()?;
    let f64_in_range = r.read_bool()?;
    let f64_val = r.read_f64()?;
    let bytes = r.read_bytes()?;
    let deck = r.read_i32_array()?;
    let choose_empty = r.read_bool()?;
    let chosen_val = r.read_i32()?;
    let choose_mut_ok = r.read_bool()?;
    let hex_zero = r.read_str()?;
    let hex_odd_upper = r.read_str()?;
    let hex_even_lower = r.read_str()?;
    let str_zero = r.read_option(|pr| pr.read_string())?;
    let str_none = r.read_option(|pr| pr.read_string())?;
    let str_jp = r.read_str()?;
    r.ensure_exhausted()?;

    if !reproducible || !f64_in_range || !choose_empty || !choose_mut_ok {
        return Err(String::from("Random::from_seed 基本フラグ検証失敗"));
    }
    if !(-50..50).contains(&i32_val) || !(-1_000_000..1_000_000).contains(&i64_val) {
        return Err(format!("Random 範囲外: i32={i32_val}, i64={i64_val}"));
    }
    if !(0.0..1.0).contains(&f64_val) || bytes.len() != 16 || deck.len() != 8 || !(1..=8).contains(&chosen_val) {
        return Err(String::from("Random 出力形式/サイズ不正"));
    }
    if !hex_zero.is_empty()
        || hex_odd_upper.len() != 15
        || !hex_odd_upper.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        || hex_even_lower.len() != 16
        || !hex_even_lower.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!("Random hex 生成不正: '{hex_odd_upper}', '{hex_even_lower}'"));
    }
    if str_zero.as_deref() != Some("") || str_none.is_some() || str_jp.chars().count() != 10 {
        return Err(format!("Random::get_string 不正: zero={str_zero:?}, none={str_none:?}"));
    }
    Ok(())
}

pub(super) fn verify_random_default_and_new(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if !ok {
        return Err(String::from("Random::new / default 範囲チェック失敗"));
    }
    Ok(())
}

pub(super) fn verify_random_i32_range_neg50_neg10(resp: &FourEnvResponses) -> Result<(), String> {
    check_i32_range_4env(resp, -50, -10)
}

pub(super) fn verify_random_i32_range_single_5(resp: &FourEnvResponses) -> Result<(), String> {
    check_i32_range_4env(resp, 5, 6)
}

fn check_i32_range_4env(resp: &FourEnvResponses, min: i32, max: i32) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let v = r.read_i32().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if v < min || v >= max {
            return Err(format!("[{env}] next_i32 範囲外: {v} not in [{min}, {max})"));
        }
    }
    Ok(())
}

pub(super) fn verify_random_i32_min_gt_max_10(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i32_min_fallback(resp, 10)
}

pub(super) fn verify_random_i32_min_gt_max_max(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i32_min_fallback(resp, i32::MAX)
}

fn check_changed_i32_min_fallback(resp: &FourEnvResponses, expected_min: i32) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&d_out.payload);
    let v = r.read_i32()?;
    r.ensure_exhausted()?;
    if v != expected_min {
        return Err(format!("[dotrs] min > max フォールバック不一致: actual={v}, expected={expected_min}"));
    }
    Ok(())
}

pub(super) fn verify_random_i64_min_gt_max_10(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i64_min_fallback(resp, 10)
}

pub(super) fn verify_random_i64_min_gt_max_max(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_i64_min_fallback(resp, i64::MAX)
}

fn check_changed_i64_min_fallback(resp: &FourEnvResponses, expected_min: i64) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&d_out.payload);
    let v = r.read_i64()?;
    r.ensure_exhausted()?;
    if v != expected_min {
        return Err(format!("[dotrs] min > max フォールバック不一致: actual={v}, expected={expected_min}"));
    }
    Ok(())
}

pub(super) fn verify_random_try_next_valid(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let opt32 = r.read_option(|pr| pr.read_i32())?;
    let opt64 = r.read_option(|pr| pr.read_i64())?;
    r.ensure_exhausted()?;
    let Some(v32) = opt32 else {
        return Err(String::from("try_next_i32 が None を返しました"));
    };
    let Some(v64) = opt64 else {
        return Err(String::from("try_next_i64 が None を返しました"));
    };
    if !(0..100).contains(&v32) || v64 == i64::MAX {
        return Err(format!("try_next 範囲外: v32={v32}, v64={v64}"));
    }
    Ok(())
}

pub(super) fn verify_random_try_next_invalid(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    let opt32 = r.read_option(|pr| pr.read_i32())?;
    let opt64 = r.read_option(|pr| pr.read_i64())?;
    r.ensure_exhausted()?;
    if opt32.is_some() || opt64.is_some() {
        return Err(format!("try_next 不正範囲で Some が返却されました: {opt32:?}, {opt64:?}"));
    }
    Ok(())
}

pub(super) fn verify_random_get_string_empty_nonzero(resp: &FourEnvResponses) -> Result<(), String> {
    let _ = expect_err("csharp", get_orig(resp)?)?;
    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&d_out.payload);
    let opt = r.read_option(|pr| pr.read_string())?;
    r.ensure_exhausted()?;
    if opt.is_some() {
        return Err(format!("[dotrs] 空文字集合(len>0)で Some が返却されました: {opt:?}"));
    }
    Ok(())
}

pub(super) fn verify_random_get_string_empty_zero(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::ExpectedError => {}
        Ok(o) if o.status == RpcStatus::Ok => {
            let mut ro = PayloadReader::new(&o.payload);
            let s = ro.read_option(|pr| pr.read_string())?;
            ro.ensure_exhausted()?;
            if s.as_deref() != Some("") {
                return Err(format!("[csharp] 予期しない応答: {s:?}"));
            }
        }
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let opt = rd.read_option(|pr| pr.read_string())?;
    rd.ensure_exhausted()?;
    if opt.as_deref() != Some("") {
        return Err(format!("[dotrs] length=0 空文字集合で Some(\"\") 期待: {opt:?}"));
    }
    Ok(())
}

pub(super) fn verify_random_get_string_utf8(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let opt = r.read_option(|pr| pr.read_string()).map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        let Some(s) = opt else {
            return Err(format!("[{env}] get_string が None を返しました"));
        };
        if s.chars().count() != 12 || !s.chars().all(|c| "あいう🚀".contains(c)) {
            return Err(format!("[{env}] get_string 出力不正: {s}"));
        }
    }
    Ok(())
}

pub(super) fn verify_random_fill_secure_0(resp: &FourEnvResponses) -> Result<(), String> {
    check_fill_secure_4env(resp, 0, 0, true)
}

pub(super) fn verify_random_fill_secure_32_31_upper(resp: &FourEnvResponses) -> Result<(), String> {
    check_fill_secure_4env(resp, 32, 31, false)
}

pub(super) fn verify_random_fill_secure_64_32_lower(resp: &FourEnvResponses) -> Result<(), String> {
    check_fill_secure_4env(resp, 64, 32, true)
}

fn check_fill_secure_4env(
    resp: &FourEnvResponses,
    exp_bytes: usize,
    exp_hex: usize,
    lowercase: bool,
) -> Result<(), String> {
    let orig = get_orig(resp)?;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = expect_ok(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let bytes = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let hex = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

        if !ok || bytes.len() != exp_bytes || hex.len() != exp_hex {
            return Err(format!("[{env}] fill_secure 長さ/成否不正: ok={ok}, b={}, h={}", bytes.len(), hex.len()));
        }
        if exp_bytes >= 16 && bytes.iter().all(|b| *b == 0) {
            return Err(format!("[{env}] fill_secure が全ゼロを返しました"));
        }
        let hex_valid = hex.bytes().all(|b| {
            b.is_ascii_digit() || if lowercase { (b'a'..=b'f').contains(&b) } else { (b'A'..=b'F').contains(&b) }
        });
        if !hex_valid {
            return Err(format!("[{env}] 16進文字列形式不正: {hex}"));
        }
    }
    Ok(())
}

// --- Convert 検証関数群 ---

pub(super) fn verify_convert_base64_non_canonical(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok || o.status == RpcStatus::ExpectedError => {}
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }
    ensure_dotrs_3env_err_contains(resp, "InvalidPadding")
}

pub(super) fn verify_convert_base64url_pad_fbff(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_base64url_pad(resp, &[0xFB, 0xFF])
}

pub(super) fn verify_convert_base64url_pad_61(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_base64url_pad(resp, &[0x61])
}

pub(super) fn verify_convert_base64url_pad_6162(resp: &FourEnvResponses) -> Result<(), String> {
    check_changed_base64url_pad(resp, &[0x61, 0x62])
}

fn check_changed_base64url_pad(resp: &FourEnvResponses, expected: &[u8]) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::ExpectedError => {}
        Ok(o) if o.status == RpcStatus::Ok => {
            let mut ro = PayloadReader::new(&o.payload);
            let b = ro.read_bytes()?;
            ro.ensure_exhausted()?;
            if b != expected {
                return Err(format!("[csharp] デコード結果不一致: {b:02x?}"));
            }
        }
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }

    let d_out = ensure_dotrs_3env_same(resp)?;
    let mut rd = PayloadReader::new(&d_out.payload);
    let b = rd.read_bytes()?;
    rd.ensure_exhausted()?;
    if b != expected {
        return Err(format!("[dotrs] Base64Url パディング付きデコード不一致: actual={b:02x?}, expected={expected:02x?}"));
    }
    Ok(())
}

pub(super) fn verify_convert_base64url_invalid_pad(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = get_orig(resp)?;
    match orig {
        Ok(o) if o.status == RpcStatus::Ok || o.status == RpcStatus::ExpectedError => {}
        Ok(o) => return Err(format!("[csharp] 予期しないステータス: {:?}", o.status)),
        Err(e) => return Err(format!("[csharp] 通信エラー: {e}")),
    }
    ensure_dotrs_3env_err_contains(resp, "InvalidPadding")
}

pub(super) fn verify_convert_error_kinds(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..4usize {
        if !r.read_bool()? {
            return Err(format!("ConvertError バリアント検査[{idx}] が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}
