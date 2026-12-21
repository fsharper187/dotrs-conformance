use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome};

use super::verifiers::{check_exit_tuple, ensure_dotrs_3env_same, expect_err, expect_ok, get_orig};
use crate::client::FourEnvResponses;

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
    let home = r
        .read_option(|pr| pr.read_string())
        .map_err(|e| format!("[{env}] {e}"))?;
    let cfg = r
        .read_option(|pr| pr.read_string())
        .map_err(|e| format!("[{env}] {e}"))?;
    let data = r
        .read_option(|pr| pr.read_string())
        .map_err(|e| format!("[{env}] {e}"))?;
    let cache = r
        .read_option(|pr| pr.read_string())
        .map_err(|e| format!("[{env}] {e}"))?;
    r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;

    if machine.is_empty() || cwd.is_empty() || exe.is_empty() || cmd_line.is_empty() {
        return Err(format!("[{env}] 必須パス/情報文字列が空です"));
    }
    if args_len < 1 || args_first.is_empty() {
        return Err(format!("[{env}] args が空です: len={args_len}"));
    }
    for (name, val) in [
        ("home", &home),
        ("config", &cfg),
        ("data", &data),
        ("cache", &cache),
    ] {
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
            return Err(format!(
                "parse_args[{idx}] 不一致: actual={:?}, expected={exp}",
                arr.get(idx)
            ));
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
        return Err(format!(
            "[dotrs] POSIX 展開期待値不一致: actual={d_str}, expected={exp_dotrs}"
        ));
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
            return Err(format!(
                "Environment 無効変数エラー検査[{idx}] が false でした"
            ));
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
        return Err(format!(
            "空環境変数展開不一致: actual={s}, expected=[|def|]"
        ));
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
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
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
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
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
        if b1.len() != 16
            || b2.len() != 16
            || v1 != 4
            || v2 != 4
            || var1 != 2
            || var2 != 2
            || is_empty
            || !neq
        {
            return Err(format!(
                "[{env}] UUID v4 検証失敗: v=({v1},{v2}), var=({var1},{var2}), empty={is_empty}, neq={neq}"
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_guid_create_v7(resp: &FourEnvResponses) -> Result<(), String> {
    let out = ensure_dotrs_3env_same(resp)?;
    let mut r = PayloadReader::new(&out.payload);
    for idx in 0..5usize {
        if !r.read_bool()? {
            return Err(format!(
                "Guid::create_v7 単調性/仕様検査[{idx}] が false でした"
            ));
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
            return Err(format!(
                "[{env}] v7 時刻検証失敗: ver={ver}, var={var}, ts={ts}, exp={expected_ms}"
            ));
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
            return Err(format!(
                "[{env}] v7 クランプ検証失敗: ver={ver}, var={var}, ts={ts}, exp={expected_ms}"
            ));
        }
    }
    Ok(())
}
