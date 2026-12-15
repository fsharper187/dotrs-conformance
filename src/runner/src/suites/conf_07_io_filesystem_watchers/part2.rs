use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome};

use super::{expect_ok_env, expect_orig, verify_dotrs_ok_bool_true};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.IO";

pub fn register(reg: &mut SuiteRegistry) {
    // 1. Directory
    reg.add(
        NS,
        "System.IO.Directory.CreateDeleteLifecycle",
        "dir_create_delete_lifecycle",
        CompareMode::Exact,
        "create / exists / delete / create_all（多層＆冪等）/ delete_all",
        |_| {},
    );
    reg.add_with_verifier(
        NS,
        "System.IO.Directory.CreateSingleConstraints",
        "dir_create_single_constraints_changed",
        CompareMode::Changed,
        "Directory::create 親不在・既存エラー（vs C# CreateDirectory 許容）",
        |_| {},
        verify_dir_create_single_constraints,
    );

    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_delete_non_empty_err",
        CompareMode::Error,
        "非空ディレクトリへの Directory::delete 拒否",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_delete_all_missing_err",
        CompareMode::Error,
        "不在パスへの Directory::delete_all 拒否",
        |w| w.write_u8(1),
    );
    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_read_dir_missing_err",
        CompareMode::Error,
        "不在ディレクトリへの Directory::read_dir 拒否",
        |w| w.write_u8(2),
    );
    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_read_dir_on_file_err",
        CompareMode::Error,
        "通常ファイルへの Directory::read_dir 拒否",
        |w| w.write_u8(3),
    );
    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_walk_dir_missing_err",
        CompareMode::Error,
        "不在ディレクトリへの Directory::walk_dir 拒否",
        |w| w.write_u8(4),
    );
    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_create_all_under_file_err",
        CompareMode::Error,
        "通常ファイル配下への Directory::create_all 拒否",
        |w| w.write_u8(5),
    );
    reg.add(
        NS,
        "System.IO.Directory.ErrorCases",
        "dir_space_info_missing_parent_err",
        CompareMode::Error,
        "親不在パスへの Directory::space_info 拒否",
        |w| w.write_u8(6),
    );

    reg.add(
        NS,
        "System.IO.Directory.ReadDirSorted",
        "dir_read_dir_empty",
        CompareMode::Exact,
        "空ディレクトリの read_dir (0 件)",
        |w| w.write_bool(true),
    );
    reg.add(
        NS,
        "System.IO.Directory.ReadDirSorted",
        "dir_read_dir_mixed_sorted",
        CompareMode::Exact,
        "ファイル（ASCII・日本語）＋サブディレクトリの read_dir 昇順ソート一致",
        |w| w.write_bool(false),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.Directory.DirEntryDetails",
        "dir_entry_details",
        CompareMode::DotrsOnly,
        "DirEntry path / into_path_buf / metadata / symlink_metadata",
        |_| {},
        verify_dotrs_ok_bool_true,
    );

    reg.add(
        NS,
        "System.IO.Directory.WalkDir",
        "dir_walk_dir_default",
        CompareMode::Exact,
        "walk_dir 既定オプション（3階層、昇順ソート＋depth 検証）",
        |w| w.write_i32(-1),
    );
    reg.add(
        NS,
        "System.IO.Directory.WalkDir",
        "dir_walk_dir_max_depth_0",
        CompareMode::Exact,
        "walk_dir_with_options(max_depth=Some(0)) -> 0 件",
        |w| w.write_i32(0),
    );
    reg.add(
        NS,
        "System.IO.Directory.WalkDir",
        "dir_walk_dir_max_depth_1",
        CompareMode::Exact,
        "walk_dir_with_options(max_depth=Some(1)) -> depth=1 のみ",
        |w| w.write_i32(1),
    );
    reg.add(
        NS,
        "System.IO.Directory.WalkDir",
        "dir_walk_dir_max_depth_2",
        CompareMode::Exact,
        "walk_dir_with_options(max_depth=Some(2)) -> depth<=2 のみ",
        |w| w.write_i32(2),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.Directory.WalkSymlinkCycle",
        "dir_walk_symlink_cycle_safe",
        CompareMode::OsSpecific,
        "follow_symlinks=true で循環シンボリックリンクの無限ループ防止",
        |_| {},
        verify_walk_symlink_cycle,
    );

    reg.add_with_verifier(
        NS,
        "System.IO.Directory.CopyAll",
        "dir_copy_all_normal_and_overwrite",
        CompareMode::DotrsOnly,
        "copy_all 階層コピー・空サブディレクトリ保持・overwrite 制御",
        |w| w.write_u8(0),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.Directory.CopyAll",
        "dir_copy_all_self_subdir_and_invalid_err",
        CompareMode::DotrsOnly,
        "copy_all 自己コピー・自己サブディレクトリ（未作成子含む）・不正入力拒否",
        |w| w.write_u8(1),
        verify_dotrs_ok_bool_true,
    );

    reg.add_with_verifier(
        NS,
        "System.IO.Directory.SpaceInfo",
        "dir_space_info_valid",
        CompareMode::OsSpecific,
        "Directory::space_info 既存ディレクトリと未作成子パス（total_bytes > 0）",
        |_| {},
        verify_space_info,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.Directory.SymlinkAndDeleteProtection",
        "dir_symlink_and_delete_all_protection",
        CompareMode::OsSpecific,
        "Directory::create_symlink と delete_all 時のリンク先実体保護",
        |_| {},
        verify_dir_symlink_delete_protection,
    );

    // 2. TempFile (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.IO.TempFile.Operations",
        "temp_file_create_io_and_drop",
        CompareMode::DotrsOnly,
        "TempFile::create / path / Read・Write・Seek 往復 / Drop 自動削除",
        |w| w.write_u8(0),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.TempFile.Operations",
        "temp_file_create_in_as_file_persist",
        CompareMode::DotrsOnly,
        "TempFile::create_in / as_file / as_file_mut / persist 確定残存",
        |w| w.write_u8(1),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.TempFile.Operations",
        "temp_file_persist_failure_cleanup",
        CompareMode::DotrsOnly,
        "TempFile::persist 失敗時の元一時ファイル自動削除",
        |w| w.write_u8(2),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.TempFile.Operations",
        "temp_file_with_prefix_suffix_and_errors",
        CompareMode::DotrsOnly,
        "TempFile::with_prefix_suffix 正常命名・トラバーサル/空ディレクトリ拒否",
        |w| w.write_u8(3),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.TempFile.Operations",
        "temp_file_keep_and_delete",
        CompareMode::DotrsOnly,
        "TempFile::keep 後の残存確認と明示削除",
        |w| w.write_u8(4),
        verify_dotrs_ok_bool_true,
    );

    // 3. TempDirectory / TempDir (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.IO.TempDirectory.Operations",
        "temp_dir_create_nested_and_drop",
        CompareMode::DotrsOnly,
        "TempDirectory / TempDir ネストファイル配置後の Drop 一括削除",
        |w| w.write_u8(0),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.TempDirectory.Operations",
        "temp_dir_create_in_with_prefix_and_errors",
        CompareMode::DotrsOnly,
        "TempDirectory::create_in / with_prefix 正常命名・不正文字/空親拒否",
        |w| w.write_u8(1),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.TempDirectory.Operations",
        "temp_dir_keep_and_delete_all",
        CompareMode::DotrsOnly,
        "TempDirectory::keep 後の残存確認と delete_all 明示削除",
        |w| w.write_u8(2),
        verify_dotrs_ok_bool_true,
    );

    // 4. PollingWatcher (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.IO.PollingWatcher.Operations",
        "polling_watcher_immediate_crud",
        CompareMode::DotrsOnly,
        "PollingWatcher 即時モードでの作成・更新・リネーム(Removed+Created)・削除",
        |w| w.write_u8(0),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.PollingWatcher.Operations",
        "polling_watcher_non_recursive_and_zero_depth",
        CompareMode::DotrsOnly,
        "PollingWatcherOptions recursive=false / max_depth=Some(0)",
        |w| w.write_u8(1),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.PollingWatcher.Operations",
        "polling_watcher_settle_time_and_suppress",
        CompareMode::DotrsOnly,
        "PollingWatcher settle_time(30ms) 安定待機確定＆一時ファイル抑止",
        |w| w.write_u8(2),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.PollingWatcher.Operations",
        "polling_watcher_async_and_cancel",
        CompareMode::DotrsOnly,
        "PollingWatcher next_events_async(10ms) / next_events_with_token_async キャンセル",
        |w| w.write_u8(3),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.PollingWatcher.Operations",
        "polling_watcher_invalid_inputs",
        CompareMode::DotrsOnly,
        "PollingWatcher 異常系（不在ルート・ファイル指定・負の TimeSpan）",
        |w| w.write_u8(4),
        verify_dotrs_ok_bool_true,
    );

    // 5. FileSystemWatcher
    reg.add(
        NS,
        "System.IO.FileSystemWatcher.WatchEvents",
        "fsw_watch_events_recursive_true",
        CompareMode::Exact,
        "FileSystemWatcher 作成・更新・リネーム(old_path)・削除イベント検知",
        |w| w.write_bool(true),
    );
    reg.add(
        NS,
        "System.IO.FileSystemWatcher.RecursiveDiff",
        "fsw_recursive_true_detects_subdir",
        CompareMode::Exact,
        "FileSystemWatcher recursive=true でサブディレクトリ内作成を検知",
        |w| w.write_bool(true),
    );
    reg.add(
        NS,
        "System.IO.FileSystemWatcher.RecursiveDiff",
        "fsw_recursive_false_ignores_subdir",
        CompareMode::Exact,
        "FileSystemWatcher recursive=false でサブディレクトリ内作成を非検知",
        |w| w.write_bool(false),
    );
    reg.add(
        NS,
        "System.IO.FileSystemWatcher.CreateErrors",
        "fsw_create_missing_dir_err",
        CompareMode::Error,
        "FileSystemWatcher 存在しないディレクトリ拒否",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.IO.FileSystemWatcher.CreateErrors",
        "fsw_create_on_file_err",
        CompareMode::Error,
        "FileSystemWatcher 通常ファイル指定拒否",
        |w| w.write_u8(1),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.FileSystemWatcher.DotrsPullAndAsync",
        "fsw_dotrs_pull_async_cancel_close",
        CompareMode::DotrsOnly,
        "FileSystemWatcher root / try_next_event / timeout / next_event / async / token / close",
        |_| {},
        verify_dotrs_ok_bool_true,
    );
}

fn verify_dir_create_single_constraints(resp: &FourEnvResponses) -> Result<(), String> {
    let decode = |env: &str, res: &Result<RpcOutcome, String>| -> Result<(bool, bool), String> {
        let out = expect_ok_env(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let b1 = r
            .read_bool()
            .map_err(|e| format!("[{env}] missing_parent_errored 失敗: {e}"))?;
        let b2 = r
            .read_bool()
            .map_err(|e| format!("[{env}] existing_errored 失敗: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
        Ok((b1, b2))
    };

    let o = decode("csharp", expect_orig(resp)?)?;
    if o != (false, false) {
        return Err(format!(
            "[csharp] Directory.CreateDirectory は (false, false) を期待しましたが {o:?} でした"
        ));
    }

    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let d = decode(env, res)?;
        if d != (true, true) {
            return Err(format!(
                "[{env}] Directory::create は (true, true) を期待しましたが {d:?} でした"
            ));
        }
    }
    Ok(())
}

fn verify_walk_symlink_cycle(resp: &FourEnvResponses) -> Result<(), String> {
    let decode = |env: &str, res: &Result<RpcOutcome, String>| -> Result<(String, u32), String> {
        let out = expect_ok_env(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let st = r
            .read_string()
            .map_err(|e| format!("[{env}] status 失敗: {e}"))?;
        let cnt = r
            .read_u32()
            .map_err(|e| format!("[{env}] count 失敗: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
        if st == "ok" && !(3..=32).contains(&cnt) {
            return Err(format!(
                "[{env}] 循環リンク走査件数が想定範囲外です: count={cnt}"
            ));
        } else if st != "ok" && st != "permission_denied" {
            return Err(format!("[{env}] 未知のステータスです: {st}"));
        }
        Ok((st, cnt))
    };

    let (so, _) = decode("csharp", expect_orig(resp)?)?;
    let (sw, _) = decode("dotrs-win", &resp.win)?;
    let (sg, cg) = decode("dotrs-glibc", &resp.glibc)?;
    let (sm, cm) = decode("dotrs-musl", &resp.musl)?;

    if sg != "ok" || sm != "ok" || cg != cm {
        return Err(format!(
            "Linux 環境での循環リンク走査結果が不正または不一致です (glibc=({sg},{cg}), musl=({sm},{cm}))"
        ));
    }
    if so != sw {
        return Err(format!(
            "Windows 環境で csharp と dotrs-win の権限状態が不一致です (csharp={so}, win={sw})"
        ));
    }
    Ok(())
}

fn verify_space_info(resp: &FourEnvResponses) -> Result<(), String> {
    let check_env = |env: &str, res: &Result<RpcOutcome, String>| -> Result<(), String> {
        let out = expect_ok_env(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let t1 = r.read_u64().map_err(|e| format!("[{env}] t1: {e}"))?;
        let f1 = r.read_u64().map_err(|e| format!("[{env}] f1: {e}"))?;
        let a1 = r.read_u64().map_err(|e| format!("[{env}] a1: {e}"))?;
        let t2 = r.read_u64().map_err(|e| format!("[{env}] t2: {e}"))?;
        let f2 = r.read_u64().map_err(|e| format!("[{env}] f2: {e}"))?;
        let a2 = r.read_u64().map_err(|e| format!("[{env}] a2: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;

        if t1 == 0 || a1 > f1 || f1 > t1 {
            return Err(format!(
                "[{env}] space_info(dir) 不変条件違反: total={t1}, free={f1}, avail={a1}"
            ));
        }
        if t2 == 0 || a2 > f2 || f2 > t2 {
            return Err(format!(
                "[{env}] space_info(uncreated) 不変条件違反: total={t2}, free={f2}, avail={a2}"
            ));
        }
        Ok(())
    };

    check_env("csharp", expect_orig(resp)?)?;
    check_env("dotrs-win", &resp.win)?;
    check_env("dotrs-glibc", &resp.glibc)?;
    check_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_dir_symlink_delete_protection(resp: &FourEnvResponses) -> Result<(), String> {
    let decode = |env: &str, res: &Result<RpcOutcome, String>| -> Result<String, String> {
        let out = expect_ok_env(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let st = r.read_string().map_err(|e| format!("[{env}] st: {e}"))?;
        let b1 = r.read_bool().map_err(|e| format!("[{env}] b1: {e}"))?;
        let b2 = r.read_bool().map_err(|e| format!("[{env}] b2: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
        if st == "ok" {
            if !(b1 && b2) {
                return Err(format!(
                    "[{env}] ディレクトリシンボリックリンク保護検証失敗: before={b1}, intact={b2}"
                ));
            }
        } else if st != "permission_denied" {
            return Err(format!("[{env}] 未知のステータスです: {st}"));
        }
        Ok(st)
    };

    let so = decode("csharp", expect_orig(resp)?)?;
    let sw = decode("dotrs-win", &resp.win)?;
    let sg = decode("dotrs-glibc", &resp.glibc)?;
    let sm = decode("dotrs-musl", &resp.musl)?;

    if sg != "ok" || sm != "ok" {
        return Err(format!(
            "Linux 環境ではディレクトリシンボリックリンク成功を期待しました (glibc={sg}, musl={sm})"
        ));
    }
    if so != sw {
        return Err(format!(
            "Windows 環境で csharp と dotrs-win の権限状態が不一致です (csharp={so}, win={sw})"
        ));
    }
    Ok(())
}
