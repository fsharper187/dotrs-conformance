use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

pub(super) use super::verifiers_env_guid::*;
pub(super) use super::verifiers_random_convert::*;

pub(super) fn get_orig<'a>(
    resp: &'a FourEnvResponses,
) -> Result<&'a Result<RpcOutcome, String>, String> {
    resp.original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))
}

pub(super) fn expect_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
) -> Result<&'a RpcOutcome, String> {
    match res {
        Ok(o) if o.status == RpcStatus::Ok => Ok(o),
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.payload);
            Err(format!(
                "[{env}] Ok を期待しましたが {:?} でした: {detail}",
                o.status
            ))
        }
        Err(e) => Err(format!("[{env}] 通信エラー: {e}")),
    }
}

pub(super) fn expect_err(env: &str, res: &Result<RpcOutcome, String>) -> Result<String, String> {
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

pub(super) fn ensure_dotrs_3env_same(resp: &FourEnvResponses) -> Result<&RpcOutcome, String> {
    let w = expect_ok("dotrs-win", &resp.win)?;
    let g = expect_ok("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok("dotrs-musl", &resp.musl)?;
    if w.payload != g.payload {
        return Err(String::from(
            "[dotrs-glibc] dotrs-win とペイロードが不一致です",
        ));
    }
    if w.payload != m.payload {
        return Err(String::from(
            "[dotrs-musl] dotrs-win とペイロードが不一致です",
        ));
    }
    Ok(w)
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
            return Err(format!(
                "[{env}] now_micros 単調性/非ゼロ不正: t1={t1}, t2={t2}"
            ));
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
        return Err(format!(
            "exit(0) 不正: code={code}, raw={raw}, success={success}"
        ));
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
        return Err(format!(
            "exit(42) 不正: code={code}, raw={raw}, success={success}"
        ));
    }
    Ok(())
}

pub(super) fn verify_runtime_exit_neg1(resp: &FourEnvResponses) -> Result<(), String> {
    check_exit_tuple("dotrs-win", &resp.win, -1, u32::MAX, false)?;
    check_exit_tuple("dotrs-glibc", &resp.glibc, 255, 255, false)?;
    check_exit_tuple("dotrs-musl", &resp.musl, 255, 255, false)?;
    Ok(())
}

pub(super) fn check_exit_tuple(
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
    check_child_out(
        "dotrs-win",
        &resp.win,
        "A:こんにちは🚀\r\n".as_bytes(),
        "ERR1:エラー行\r\n".as_bytes(),
    )?;
    check_child_out(
        "dotrs-glibc",
        &resp.glibc,
        "A:こんにちは🚀\n".as_bytes(),
        "ERR1:エラー行\n".as_bytes(),
    )?;
    check_child_out(
        "dotrs-musl",
        &resp.musl,
        "A:こんにちは🚀\n".as_bytes(),
        "ERR1:エラー行\n".as_bytes(),
    )?;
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
