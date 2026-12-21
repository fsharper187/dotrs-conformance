use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome};

use crate::client::FourEnvResponses;

use super::verifiers::{expect_dotrs_ok, expect_ok, read_opt_string};

pub fn verify_path_main_separator(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c_sep = decode_single_string("csharp", expect_ok("csharp", orig)?)?;
    let w_sep = decode_single_string("dotrs-win", expect_ok("dotrs-win", &resp.win)?)?;
    let g_sep = decode_single_string("dotrs-glibc", expect_ok("dotrs-glibc", &resp.glibc)?)?;
    let m_sep = decode_single_string("dotrs-musl", expect_ok("dotrs-musl", &resp.musl)?)?;

    if c_sep != "\\" || w_sep != "\\" {
        return Err(format!(
            "Windows MAIN_SEPARATOR 不正: csharp={c_sep:?}, win={w_sep:?}"
        ));
    }
    if g_sep != "/" || m_sep != "/" {
        return Err(format!(
            "Linux MAIN_SEPARATOR 不正: glibc={g_sep:?}, musl={m_sep:?}"
        ));
    }
    Ok(())
}

fn decode_single_string(env: &str, out: &RpcOutcome) -> Result<String, String> {
    let mut r = PayloadReader::new(&out.payload);
    let s = r
        .read_string()
        .map_err(|e| format!("[{env}] 文字列読取失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
    Ok(s)
}

pub fn verify_path_file_name_trailing_sep(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c_out = expect_ok("csharp", orig)?;
    let d_payload = expect_dotrs_ok(resp)?;

    let mut cr = PayloadReader::new(&c_out.payload);
    let c_name = read_opt_string(&mut cr)?;
    cr.ensure_exhausted()?;

    let mut dr = PayloadReader::new(d_payload);
    let d_name = read_opt_string(&mut dr)?;
    dr.ensure_exhausted()?;

    if c_name.as_deref() != Some("") || d_name.as_deref() != Some("log") {
        return Err(format!(
            "末尾区切り file_name 仕様変更不正: csharp={c_name:?}, dotrs={d_name:?}"
        ));
    }
    Ok(())
}

pub fn verify_path_file_name_root_empty(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c_out = expect_ok("csharp", orig)?;
    let d_payload = expect_dotrs_ok(resp)?;

    let mut cr = PayloadReader::new(&c_out.payload);
    let c_name = read_opt_string(&mut cr)?;
    cr.ensure_exhausted()?;

    let mut dr = PayloadReader::new(d_payload);
    let d_name = read_opt_string(&mut dr)?;
    dr.ensure_exhausted()?;

    if c_name.as_deref() != Some("") || d_name.is_some() {
        return Err(format!(
            "ルート/空パス file_name 仕様変更不正: csharp={c_name:?}, dotrs={d_name:?}"
        ));
    }
    Ok(())
}

fn read_stem_ext(payload: &[u8]) -> Result<(Option<String>, Option<String>), String> {
    let mut r = PayloadReader::new(payload);
    let stem = read_opt_string(&mut r)?;
    let ext = read_opt_string(&mut r)?;
    r.ensure_exhausted()?;
    Ok((stem, ext))
}

pub fn verify_stem_ext_gitignore(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_stem, c_ext) = read_stem_ext(&expect_ok("csharp", orig)?.payload)?;
    let (d_stem, d_ext) = read_stem_ext(expect_dotrs_ok(resp)?)?;

    if c_stem.as_deref() != Some("") || c_ext.as_deref() != Some(".gitignore") {
        return Err(format!(
            "csharp .gitignore 期待値不一致: stem={c_stem:?}, ext={c_ext:?}"
        ));
    }
    if d_stem.as_deref() != Some(".gitignore") || d_ext.is_some() {
        return Err(format!(
            "dotrs .gitignore 仕様変更不正: stem={d_stem:?}, ext={d_ext:?}"
        ));
    }
    Ok(())
}

pub fn verify_stem_ext_tar_gz(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_stem, c_ext) = read_stem_ext(&expect_ok("csharp", orig)?.payload)?;
    let (d_stem, d_ext) = read_stem_ext(expect_dotrs_ok(resp)?)?;

    if c_stem.as_deref() != Some("archive.tar") || c_ext.as_deref() != Some(".gz") {
        return Err(format!(
            "csharp tar.gz 期待値不一致: stem={c_stem:?}, ext={c_ext:?}"
        ));
    }
    if d_stem.as_deref() != Some("archive.tar") || d_ext.as_deref() != Some("gz") {
        return Err(format!(
            "dotrs tar.gz 期待値不一致: stem={d_stem:?}, ext={d_ext:?}"
        ));
    }
    Ok(())
}

pub fn verify_stem_ext_trailing_dot(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_stem, c_ext) = read_stem_ext(&expect_ok("csharp", orig)?.payload)?;
    let (d_stem, d_ext) = read_stem_ext(expect_dotrs_ok(resp)?)?;

    if c_stem.as_deref() != Some("file") || c_ext.as_deref() != Some("") {
        return Err(format!(
            "csharp 末尾ドット期待値不一致: stem={c_stem:?}, ext={c_ext:?}"
        ));
    }
    if d_stem.as_deref() != Some("file") || d_ext.is_some() {
        return Err(format!(
            "dotrs 末尾ドット期待値不一致: stem={d_stem:?}, ext={d_ext:?}"
        ));
    }
    Ok(())
}

fn read_two_bools(payload: &[u8]) -> Result<(bool, bool), String> {
    let mut r = PayloadReader::new(payload);
    let a = r.read_bool()?;
    let b = r.read_bool()?;
    r.ensure_exhausted()?;
    Ok((a, b))
}

pub fn verify_is_absolute_drive_rel(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_rooted, c_qual) = read_two_bools(&expect_ok("csharp", orig)?.payload)?;
    let (d_abs, d_not_rel) = read_two_bools(expect_dotrs_ok(resp)?)?;

    if !c_rooted || c_qual {
        return Err(format!(
            "csharp D:rel.txt 期待値不一致: rooted={c_rooted}, qual={c_qual}"
        ));
    }
    if d_abs || d_not_rel {
        return Err(format!(
            "dotrs D:rel.txt 期待値不一致: abs={d_abs}, not_rel={d_not_rel}"
        ));
    }
    Ok(())
}

pub fn verify_is_absolute_posix_root(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_rooted, c_qual) = read_two_bools(&expect_ok("csharp", orig)?.payload)?;
    let (d_abs, d_not_rel) = read_two_bools(expect_dotrs_ok(resp)?)?;

    if !c_rooted || c_qual {
        return Err(format!(
            "csharp /var/log 期待値不一致: rooted={c_rooted}, qual={c_qual}"
        ));
    }
    if !d_abs || !d_not_rel {
        return Err(format!(
            "dotrs /var/log 期待値不一致: abs={d_abs}, not_rel={d_not_rel}"
        ));
    }
    Ok(())
}

pub fn verify_starts_ends_component_boundary(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_starts, c_ends) = read_two_bools(&expect_ok("csharp", orig)?.payload)?;
    let (d_starts, d_ends) = read_two_bools(expect_dotrs_ok(resp)?)?;

    if !c_starts || c_ends {
        return Err(format!(
            "csharp 期待値不一致: starts={c_starts}, ends={c_ends}"
        ));
    }
    if d_starts || d_ends {
        return Err(format!(
            "dotrs 境界比較不一致: starts={d_starts}, ends={d_ends}"
        ));
    }
    Ok(())
}

pub fn verify_ends_with_boundary_diff(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_starts, c_ends) = read_two_bools(&expect_ok("csharp", orig)?.payload)?;
    let (d_starts, d_ends) = read_two_bools(expect_dotrs_ok(resp)?)?;

    if c_starts || !c_ends {
        return Err(format!(
            "csharp ends_with 期待値不一致: starts={c_starts}, ends={c_ends}"
        ));
    }
    if d_starts || d_ends {
        return Err(format!(
            "dotrs ends_with 境界比較不一致: starts={d_starts}, ends={d_ends}"
        ));
    }
    Ok(())
}

pub fn verify_starts_with_win_case_slash(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let (c_starts, c_ends) = read_two_bools(&expect_ok("csharp", orig)?.payload)?;
    let (d_starts, d_ends) = read_two_bools(expect_dotrs_ok(resp)?)?;

    if c_starts || !c_ends {
        return Err(format!(
            "csharp win_case 期待値不一致: starts={c_starts}, ends={c_ends}"
        ));
    }
    if !d_starts || !d_ends {
        return Err(format!(
            "dotrs win_case 期待値不一致: starts={d_starts}, ends={d_ends}"
        ));
    }
    Ok(())
}

pub fn verify_path_join_var_log(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c = decode_single_string("csharp", expect_ok("csharp", orig)?)?;
    let w = decode_single_string("dotrs-win", expect_ok("dotrs-win", &resp.win)?)?;
    let g = decode_single_string("dotrs-glibc", expect_ok("dotrs-glibc", &resp.glibc)?)?;
    let m = decode_single_string("dotrs-musl", expect_ok("dotrs-musl", &resp.musl)?)?;

    if c != "var\\log" || w != "var\\log" {
        return Err(format!("Windows join 不一致: csharp={c:?}, win={w:?}"));
    }
    if g != "var/log" || m != "var/log" {
        return Err(format!("Linux join 不一致: glibc={g:?}, musl={m:?}"));
    }
    Ok(())
}

pub fn verify_path_join_nested(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c = decode_single_string("csharp", expect_ok("csharp", orig)?)?;
    let w = decode_single_string("dotrs-win", expect_ok("dotrs-win", &resp.win)?)?;
    let g = decode_single_string("dotrs-glibc", expect_ok("dotrs-glibc", &resp.glibc)?)?;
    let m = decode_single_string("dotrs-musl", expect_ok("dotrs-musl", &resp.musl)?)?;

    if c != "var\\log\\app.log" || w != "var\\log\\app.log" {
        return Err(format!("Windows join2 不一致: csharp={c:?}, win={w:?}"));
    }
    if g != "var\\log/app.log" || m != "var\\log/app.log" {
        return Err(format!("Linux join2 不一致: glibc={g:?}, musl={m:?}"));
    }
    Ok(())
}

pub fn verify_with_extension_empty_removal(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c = decode_single_string("csharp", expect_ok("csharp", orig)?)?;
    let d = decode_single_string("dotrs", &RpcOutcome::ok(expect_dotrs_ok(resp)?.to_vec()))?;

    if c != "report." || d != "report" {
        return Err(format!(
            "with_extension(\"\") 仕様変更不一致: csharp={c:?}, dotrs={d:?}"
        ));
    }
    Ok(())
}

pub fn verify_relative_to_os_specific(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let mut cr = PayloadReader::new(&expect_ok("csharp", orig)?.payload);
    let c = read_opt_string(&mut cr)?;
    cr.ensure_exhausted()?;

    let mut wr = PayloadReader::new(&expect_ok("dotrs-win", &resp.win)?.payload);
    let w = read_opt_string(&mut wr)?;
    wr.ensure_exhausted()?;

    let mut gr = PayloadReader::new(&expect_ok("dotrs-glibc", &resp.glibc)?.payload);
    let g = read_opt_string(&mut gr)?;
    gr.ensure_exhausted()?;

    let mut mr = PayloadReader::new(&expect_ok("dotrs-musl", &resp.musl)?.payload);
    let m = read_opt_string(&mut mr)?;
    mr.ensure_exhausted()?;

    if c.as_deref() != Some("..\\..\\b\\c.txt") || w.as_deref() != Some("..\\..\\b\\c.txt") {
        return Err(format!(
            "Windows relative_to 不一致: csharp={c:?}, win={w:?}"
        ));
    }
    if g.as_deref() != Some("../../b/c.txt") || m.as_deref() != Some("../../b/c.txt") {
        return Err(format!("Linux relative_to 不一致: glibc={g:?}, musl={m:?}"));
    }
    Ok(())
}

pub fn verify_relative_to_different_drive_none(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let mut cr = PayloadReader::new(&expect_ok("csharp", orig)?.payload);
    let c = read_opt_string(&mut cr)?;
    cr.ensure_exhausted()?;

    let mut dr = PayloadReader::new(expect_dotrs_ok(resp)?);
    let d = read_opt_string(&mut dr)?;
    dr.ensure_exhausted()?;

    if c.as_deref() != Some("D:\\a") || d.is_some() {
        return Err(format!(
            "異ドライブ relative_to 不一致: csharp={c:?}, dotrs={d:?}"
        ));
    }
    Ok(())
}

pub fn verify_path_normalize_os_specific(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 応答が欠落しています"))?;
    let c = decode_single_string("csharp", expect_ok("csharp", orig)?)?;
    let w = decode_single_string("dotrs-win", expect_ok("dotrs-win", &resp.win)?)?;
    let g = decode_single_string("dotrs-glibc", expect_ok("dotrs-glibc", &resp.glibc)?)?;
    let m = decode_single_string("dotrs-musl", expect_ok("dotrs-musl", &resp.musl)?)?;

    if c != "C:\\a\\c" || w != "C:\\a\\c" {
        return Err(format!("Windows normalize 不一致: csharp={c:?}, win={w:?}"));
    }
    if g != "C:/a/c" || m != "C:/a/c" {
        return Err(format!("Linux normalize 不一致: glibc={g:?}, musl={m:?}"));
    }
    Ok(())
}

fn read_components_tuple(
    payload: &[u8],
) -> Result<
    (
        Vec<String>,
        String,
        String,
        bool,
        Option<String>,
        Option<String>,
        String,
    ),
    String,
> {
    let mut r = PayloadReader::new(payload);
    let labels = r.read_string_array()?;
    let after_str = r.read_string()?;
    let after_path = r.read_string()?;
    let fused = r.read_bool()?;
    let parent = read_opt_string(&mut r)?;
    let stripped = read_opt_string(&mut r)?;
    let norm = r.read_string()?;
    r.ensure_exhausted()?;
    Ok((labels, after_str, after_path, fused, parent, stripped, norm))
}

pub fn verify_dotrs_components_win_mixed(resp: &FourEnvResponses) -> Result<(), String> {
    let (w_labels, w_as, w_ap, w_fused, w_par, w_str, w_norm) =
        read_components_tuple(&expect_ok("dotrs-win", &resp.win)?.payload)?;
    let (g_labels, g_as, g_ap, g_fused, g_par, g_str, g_norm) =
        read_components_tuple(&expect_ok("dotrs-glibc", &resp.glibc)?.payload)?;
    let (m_labels, m_as, m_ap, m_fused, m_par, m_str, m_norm) =
        read_components_tuple(&expect_ok("dotrs-musl", &resp.musl)?.payload)?;

    let exp_labels = [
        "Prefix:D:",
        "RootDir",
        "Normal:a",
        "Normal:b",
        "ParentDir",
        "Normal:file.txt",
    ];
    if w_labels != exp_labels || g_labels != exp_labels || m_labels != exp_labels {
        return Err(format!(
            "components 分解不一致: win={w_labels:?}, glibc={g_labels:?}"
        ));
    }
    if w_as != w_ap
        || g_as != w_as
        || g_as != g_ap
        || m_as != w_as
        || m_as != m_ap
        || !w_fused
        || !g_fused
        || !m_fused
    {
        return Err(String::from(
            "components 残余パスまたは FusedIterator 判定が不一致です",
        ));
    }
    if w_par.as_deref() != Some("D:\\a//./b\\..") || g_par != w_par || m_par != w_par {
        return Err(format!("parent 不一致: win={w_par:?}"));
    }
    if w_str.as_deref() != Some("b\\..\\file.txt") || g_str != w_str || m_str != w_str {
        return Err(format!("strip_prefix 不一致: win={w_str:?}"));
    }
    if w_norm != "D:\\a\\file.txt" || g_norm != "D:/a/file.txt" || m_norm != "D:/a/file.txt" {
        return Err(format!(
            "normalize 不一致: win={w_norm:?}, glibc={g_norm:?}, musl={m_norm:?}"
        ));
    }
    Ok(())
}

pub fn verify_dotrs_components_unc(resp: &FourEnvResponses) -> Result<(), String> {
    let (w_labels, _, _, _, _, w_str, w_norm) =
        read_components_tuple(&expect_ok("dotrs-win", &resp.win)?.payload)?;
    let (g_labels, _, _, _, _, g_str, g_norm) =
        read_components_tuple(&expect_ok("dotrs-glibc", &resp.glibc)?.payload)?;
    let (m_labels, _, _, _, _, m_str, m_norm) =
        read_components_tuple(&expect_ok("dotrs-musl", &resp.musl)?.payload)?;

    let exp_labels = [
        "Prefix:\\\\srv\\share",
        "RootDir",
        "Normal:dir",
        "Normal:doc.md",
    ];
    if w_labels != exp_labels || g_labels != exp_labels || m_labels != exp_labels {
        return Err(format!("UNC components 不一致: win={w_labels:?}"));
    }
    if w_str.as_deref() != Some("dir\\doc.md") || g_str != w_str || m_str != w_str {
        return Err(format!("UNC strip_prefix 不一致: win={w_str:?}"));
    }
    if w_norm != "\\\\srv\\share\\dir\\doc.md"
        || g_norm != "\\\\srv\\share/dir/doc.md"
        || m_norm != "\\\\srv\\share/dir/doc.md"
    {
        return Err(format!(
            "UNC normalize 不一致: win={w_norm:?}, glibc={g_norm:?}"
        ));
    }
    Ok(())
}

pub fn verify_dotrs_components_cur_parent(resp: &FourEnvResponses) -> Result<(), String> {
    let (w_labels, _, _, _, _, _, w_norm) =
        read_components_tuple(&expect_ok("dotrs-win", &resp.win)?.payload)?;
    let (g_labels, _, _, _, _, _, g_norm) =
        read_components_tuple(&expect_ok("dotrs-glibc", &resp.glibc)?.payload)?;
    let (m_labels, _, _, _, _, _, m_norm) =
        read_components_tuple(&expect_ok("dotrs-musl", &resp.musl)?.payload)?;

    let exp_labels = ["CurDir", "Normal:a", "ParentDir", "ParentDir", "Normal:b"];
    if w_labels != exp_labels || g_labels != exp_labels || m_labels != exp_labels {
        return Err(format!(
            "CurDir/ParentDir components 不一致: win={w_labels:?}"
        ));
    }
    if w_norm != "..\\b" || g_norm != "../b" || m_norm != "../b" {
        return Err(format!(
            "相対 normalize 不一致: win={w_norm:?}, glibc={g_norm:?}"
        ));
    }
    Ok(())
}

pub fn verify_dotrs_path_buf_and_as_path(resp: &FourEnvResponses) -> Result<(), String> {
    check_path_buf_tuple("dotrs-win", expect_ok("dotrs-win", &resp.win)?, "\\")?;
    check_path_buf_tuple("dotrs-glibc", expect_ok("dotrs-glibc", &resp.glibc)?, "/")?;
    check_path_buf_tuple("dotrs-musl", expect_ok("dotrs-musl", &resp.musl)?, "/")?;
    Ok(())
}

fn check_path_buf_tuple(env: &str, out: &RpcOutcome, sep: &str) -> Result<(), String> {
    let mut r = PayloadReader::new(&out.payload);
    let empty_is_empty = r.read_bool()?;
    let after_empty_push = r.read_string()?;
    let after_push = r.read_string()?;
    let ext_changed_1 = r.read_bool()?;
    let after_set_ext = r.read_string()?;
    let popped_1 = r.read_bool()?;
    let after_pop_1 = r.read_string()?;
    let after_abs_override = r.read_string()?;
    let root_pop = r.read_bool()?;
    let root_set_ext = r.read_bool()?;
    let joined_from_buf = r.read_string()?;
    let with_ext_from_buf = r.read_string()?;
    let as_path_results = r.read_string_array()?;
    r.ensure_exhausted()?;

    let exp_push = format!("alpha{sep}beta{sep}gamma.tar.gz");
    let exp_set_ext = format!("alpha{sep}beta{sep}gamma.tar.xz");
    let exp_pop = format!("alpha{sep}beta");
    let exp_joined = format!("alpha{sep}beta{sep}sub");
    let exp_with_ext = format!("alpha{sep}beta{sep}sub.md");

    if !empty_is_empty || after_empty_push != "alpha" || after_push != exp_push {
        return Err(format!("[{env}] push 不一致: {after_push:?}"));
    }
    if !ext_changed_1 || after_set_ext != exp_set_ext || !popped_1 || after_pop_1 != exp_pop {
        return Err(format!(
            "[{env}] set_extension/pop 不一致: {after_set_ext:?}, {after_pop_1:?}"
        ));
    }
    if after_abs_override != "/override/root.txt" || root_pop || root_set_ext {
        return Err(format!("[{env}] 絶対パス上書きまたはルート境界不一致"));
    }
    if joined_from_buf != exp_joined || with_ext_from_buf != exp_with_ext {
        return Err(format!("[{env}] join/with_extension 不一致"));
    }
    if as_path_results
        != [
            "dir/file.txt",
            "dir/owned.txt",
            "dir/slice.txt",
            "dir/buf.txt",
        ]
    {
        return Err(format!(
            "[{env}] AsPath 多態結果不一致: {as_path_results:?}"
        ));
    }
    Ok(())
}

pub fn verify_dotrs_fs_queries(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    for idx in 0..10 {
        let flag = r.read_bool()?;
        if !flag {
            return Err(format!("Path fs 検証項目 {idx} が false でした"));
        }
    }
    r.ensure_exhausted()?;
    Ok(())
}

fn read_crc32_tuple(
    payload: &[u8],
) -> Result<(u32, Vec<u8>, Vec<u8>, u32, Vec<u8>, Vec<u8>, u32, u32, u32), String> {
    let mut r = PayloadReader::new(payload);
    let o_u32 = r.read_u32()?;
    let o_le = r.read_bytes()?.to_vec();
    let o_be = r.read_bytes()?.to_vec();
    let s_u32 = r.read_u32()?;
    let s_le = r.read_bytes()?.to_vec();
    let s_be = r.read_bytes()?.to_vec();
    let chained = r.read_u32()?;
    let reset_u32 = r.read_u32()?;
    let def_empty = r.read_u32()?;
    r.ensure_exhausted()?;
    Ok((
        o_u32, o_le, o_be, s_u32, s_le, s_be, chained, reset_u32, def_empty,
    ))
}

fn verify_crc32_common(resp: &FourEnvResponses, expected: Option<u32>) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let (o_u32, o_le, o_be, s_u32, s_le, s_be, chained, reset_u32, def_empty) =
        read_crc32_tuple(payload)?;

    if def_empty != 0 {
        return Err(format!(
            "Crc32::default().finalize() が 0 ではありません: {def_empty:#x}"
        ));
    }
    if o_u32 != s_u32 || o_u32 != chained || o_u32 != reset_u32 {
        return Err(format!(
            "Crc32 計算経路不一致: oneshot={o_u32:#x}, stream={s_u32:#x}, chained={chained:#x}, reset={reset_u32:#x}"
        ));
    }
    if o_le != o_u32.to_le_bytes() || o_be != o_u32.to_be_bytes() || s_le != o_le || s_be != o_be {
        return Err(String::from("Crc32 LE/BE バイト列表現が不一致です"));
    }
    if let Some(exp) = expected {
        if o_u32 != exp {
            return Err(format!(
                "IEEE 802.3 公式ベクタ不一致: actual={o_u32:#010x}, expected={exp:#010x}"
            ));
        }
    }
    Ok(())
}

pub fn verify_crc32_empty(resp: &FourEnvResponses) -> Result<(), String> {
    verify_crc32_common(resp, Some(0x0000_0000))
}

pub fn verify_crc32_123456789(resp: &FourEnvResponses) -> Result<(), String> {
    verify_crc32_common(resp, Some(0xCBF4_3926))
}

pub fn verify_crc32_consistency(resp: &FourEnvResponses) -> Result<(), String> {
    verify_crc32_common(resp, None)
}

fn read_xxhash64_tuple(
    payload: &[u8],
) -> Result<(u64, u64, u64, Vec<u8>, Vec<u8>, u64, u64, u64, u64, u64), String> {
    let mut r = PayloadReader::new(payload);
    let o_zero = r.read_u64()?;
    let o_seed = r.read_u64()?;
    let cur = r.read_u64()?;
    let c_le = r.read_bytes()?.to_vec();
    let c_be = r.read_bytes()?.to_vec();
    let s_seed = r.read_u64()?;
    let r_same = r.read_u64()?;
    let r_alt = r.read_u64()?;
    let exp_alt = r.read_u64()?;
    let def_zero = r.read_u64()?;
    r.ensure_exhausted()?;
    Ok((
        o_zero, o_seed, cur, c_le, c_be, s_seed, r_same, r_alt, exp_alt, def_zero,
    ))
}

fn verify_xxhash64_common(
    resp: &FourEnvResponses,
    expected_zero: Option<u64>,
    expected_seeded: Option<u64>,
) -> Result<(), String> {
    let payload = expect_dotrs_ok(resp)?;
    let (o_zero, o_seed, cur, c_le, c_be, s_seed, r_same, r_alt, exp_alt, def_zero) =
        read_xxhash64_tuple(payload)?;

    if o_zero != def_zero {
        return Err(format!(
            "XxHash64 default 不一致: oneshot={o_zero:#x}, default={def_zero:#x}"
        ));
    }
    if o_seed != s_seed || o_seed != cur || o_seed != r_same {
        return Err(format!(
            "XxHash64 シード付き計算不一致: oneshot={o_seed:#x}, stream={s_seed:#x}, current={cur:#x}, reset={r_same:#x}"
        ));
    }
    if r_alt != exp_alt {
        return Err(format!(
            "reset_with_seed 不一致: actual={r_alt:#x}, expected={exp_alt:#x}"
        ));
    }
    if c_le != s_seed.to_le_bytes() || c_be != s_seed.to_be_bytes() {
        return Err(String::from("XxHash64 LE/BE バイト列が不一致です"));
    }
    if let Some(exp0) = expected_zero {
        if o_zero != exp0 {
            return Err(format!(
                "xxHash64(seed=0) 公式ベクタ不一致: actual={o_zero:#018x}, expected={exp0:#018x}"
            ));
        }
    }
    if let Some(exp_s) = expected_seeded {
        if o_seed != exp_s {
            return Err(format!(
                "xxHash64(seeded) 公式ベクタ不一致: actual={o_seed:#018x}, expected={exp_s:#018x}"
            ));
        }
    }
    Ok(())
}

pub fn verify_xxhash64_empty_seeded(resp: &FourEnvResponses) -> Result<(), String> {
    verify_xxhash64_common(
        resp,
        Some(0xEF46_DB37_51D8_E999),
        Some(0xAC75_FDA2_929B_17EF),
    )
}

pub fn verify_xxhash64_abc(resp: &FourEnvResponses) -> Result<(), String> {
    verify_xxhash64_common(resp, Some(0x44BC_2CF5_AD77_0999), None)
}

pub fn verify_xxhash64_hello_world(resp: &FourEnvResponses) -> Result<(), String> {
    verify_xxhash64_common(resp, Some(0x45AB_6734_B21E_6968), None)
}

pub fn verify_xxhash64_fox(resp: &FourEnvResponses) -> Result<(), String> {
    verify_xxhash64_common(resp, Some(0x0B24_2D36_1FDA_71BC), None)
}

pub fn verify_xxhash64_consistency(resp: &FourEnvResponses) -> Result<(), String> {
    verify_xxhash64_common(resp, None, None)
}
