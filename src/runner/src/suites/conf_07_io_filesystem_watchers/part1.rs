use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::PayloadReader;

use super::{expect_expected_error_env, expect_ok_env, expect_orig, verify_dotrs_ok_bool_true};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

const NS: &str = "System.IO";

pub fn register(reg: &mut SuiteRegistry) {
    // 1. ReadWriteBytes
    reg.add(
        NS,
        "System.IO.File.ReadWriteBytes",
        "file_bytes_empty",
        CompareMode::Exact,
        "空バイト列 (0 bytes)",
        |w| w.write_bytes(&[]),
    );

    let mut all_256 = Vec::with_capacity(256);
    for b in 0u16..=255u16 {
        all_256.push(b as u8);
    }
    reg.add(
        NS,
        "System.IO.File.ReadWriteBytes",
        "file_bytes_all_256",
        CompareMode::Exact,
        "0x00..=0xFF 全256バイト制御文字含む",
        |w| w.write_bytes(&all_256),
    );

    let mut large_64k = Vec::with_capacity(65_536);
    for i in 0usize..65_536usize {
        large_64k.push(((i.wrapping_mul(73)).wrapping_add(i >> 7) & 0xFF) as u8);
    }
    reg.add(
        NS,
        "System.IO.File.ReadWriteBytes",
        "file_bytes_64kb",
        CompareMode::Exact,
        "65536 bytes (64 KiB) 大容量往復",
        |w| w.write_bytes(&large_64k),
    );

    // 2. ReadWriteText
    reg.add(
        NS,
        "System.IO.File.ReadWriteText",
        "file_text_empty",
        CompareMode::Exact,
        "空文字列",
        |w| w.write_str(""),
    );
    reg.add(
        NS,
        "System.IO.File.ReadWriteText",
        "file_text_ascii",
        CompareMode::Exact,
        "ASCII テキスト",
        |w| w.write_str("hello-dotrs-conformance"),
    );
    reg.add(
        NS,
        "System.IO.File.ReadWriteText",
        "file_text_utf8_multibyte",
        CompareMode::Exact,
        "日本語・絵文字 UTF-8・CRLF 混在",
        |w| w.write_str("日本語テスト🚀\r\n2行目_αβγ"),
    );

    // 3. Invalid UTF-8 (Changed: 既定置換 vs InvalidUtf8, Error: 厳格 UTF-8)
    reg.add_with_verifier(
        NS,
        "System.IO.File.ReadTextInvalidUtf8Default",
        "file_invalid_utf8_changed_default",
        CompareMode::Changed,
        "[0xFF, 0xFE, 0x80] (C# 既定置換 vs dotrs InvalidUtf8 拒否)",
        |w| w.write_bytes(&[0xFF, 0xFE, 0x80]),
        verify_invalid_utf8_changed,
    );
    reg.add(
        NS,
        "System.IO.File.ReadTextInvalidUtf8Strict",
        "file_invalid_utf8_strict_bytes",
        CompareMode::Error,
        "不正 UTF-8 バイト列 [0xFF, 0xFE, 0x80]",
        |w| w.write_bytes(&[0xFF, 0xFE, 0x80]),
    );
    reg.add(
        NS,
        "System.IO.File.ReadTextInvalidUtf8Strict",
        "file_invalid_utf8_truncated_multibyte",
        CompareMode::Error,
        "不完全マルチバイト UTF-8 [0xE3, 0x81]",
        |w| w.write_bytes(&[0xE3, 0x81]),
    );

    // 4. CreateNew
    reg.add(
        NS,
        "System.IO.File.CreateNew",
        "file_create_new_ok",
        CompareMode::Exact,
        "create_existing_first=false, 正常新規作成",
        |w| {
            w.write_bool(false);
            w.write_bytes(b"CREATE_NEW_OK");
        },
    );
    reg.add(
        NS,
        "System.IO.File.CreateNew",
        "file_create_new_already_exists_err",
        CompareMode::Error,
        "create_existing_first=true, 既存時エラー",
        |w| {
            w.write_bool(true);
            w.write_bytes(b"SHOULD_FAIL");
        },
    );

    // 5. Stream / Open / Create / Append / SetLen
    reg.add(
        NS,
        "System.IO.File.StreamReadWriteSeek",
        "file_stream_read_write_seek",
        CompareMode::Exact,
        "open_rw, len, is_empty, Seek(Start/End/Current), rewind, stream_position",
        |_| {},
    );
    reg.add(
        NS,
        "System.IO.File.StreamNegativeSeekError",
        "file_stream_negative_seek_err",
        CompareMode::Error,
        "SeekFrom::Current(-1) 先頭未満拒否",
        |_| {},
    );
    reg.add(
        NS,
        "System.IO.File.OpenNotFoundError",
        "file_open_not_found_err",
        CompareMode::Error,
        "存在しないファイルの open 拒否",
        |_| {},
    );
    reg.add(
        NS,
        "System.IO.File.CreateTruncatesExisting",
        "file_create_truncates_existing",
        CompareMode::Exact,
        "既存ファイルを File::create で 0 バイト切り詰め",
        |_| {},
    );
    reg.add(
        NS,
        "System.IO.File.AppendBytesAndText",
        "file_append_bytes_and_text",
        CompareMode::Exact,
        "append_all_bytes, append_all_text, File::append 連続追記",
        |w| {
            w.write_bytes(b"HEAD:");
            w.write_bytes(b"\x00\x01:");
            w.write_str("追記日本語:");
            w.write_bytes(b"TAIL");
        },
    );
    reg.add(
        NS,
        "System.IO.File.SetLen",
        "file_set_len_shrink_and_expand",
        CompareMode::Exact,
        "10B -> 縮小 4B -> 拡張 7B (0埋めとシーク位置維持)",
        |w| {
            w.write_bytes(b"0123456789");
            w.write_u64(3);
            w.write_u64(4);
            w.write_u64(7);
        },
    );
    reg.add(
        NS,
        "System.IO.File.SetLenReadOnlyHandleError",
        "file_set_len_readonly_handle_err",
        CompareMode::Error,
        "読取専用ハンドルへの set_len 拒否",
        |_| {},
    );

    // 6. Lines
    reg.add(
        NS,
        "System.IO.File.LinesRoundTrip",
        "file_lines_round_trip",
        CompareMode::Exact,
        "write_all_lines / read_all_lines / read_lines 往復（空行・日本語含む）",
        |w| w.write_str_array(&["1行目", "", "third🚀", "最終行"]),
    );
    reg.add(
        NS,
        "System.IO.File.LinesRoundTrip",
        "file_lines_empty_array",
        CompareMode::Exact,
        "空の行配列に対する write_all_lines / read_all_lines",
        |w| w.write_str_array(&[]),
    );
    reg.add(
        NS,
        "System.IO.File.LinesInvalidUtf8Error",
        "file_lines_invalid_utf8_err",
        CompareMode::Error,
        "不正 UTF-8 を含む行の read_all_lines 拒否",
        |w| w.write_bytes(b"ok\n\xff\xfe\nbad"),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.WriteAllLinesNewLine",
        "file_write_all_lines_os_newline",
        CompareMode::OsSpecific,
        "write_all_lines の OS 標準改行コード（Win CRLF / Linux LF）",
        |w| w.write_str_array(&["alpha", "beta"]),
        verify_write_all_lines_newline,
    );

    // 7. WriteAtomic (DotrsOnly)
    reg.add_with_verifier(
        NS,
        "System.IO.File.WriteAtomic",
        "file_write_atomic_bytes",
        CompareMode::DotrsOnly,
        "write_atomic 新規作成・原子的置換・一時ファイル非残留",
        |w| w.write_u8(0),
        verify_write_atomic,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.WriteAtomic",
        "file_write_atomic_text",
        CompareMode::DotrsOnly,
        "write_atomic_text UTF-8 原子的置換",
        |w| w.write_u8(1),
        verify_write_atomic,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.WriteAtomic",
        "file_write_atomic_errors",
        CompareMode::DotrsOnly,
        "write_atomic 異常系（空パス・親不在・既存ディレクトリ置換拒否）",
        |w| w.write_u8(2),
        verify_write_atomic,
    );

    // 8. FileLockGuard / Lock
    reg.add_with_verifier(
        NS,
        "System.IO.File.LockAndGuard",
        "file_lock_exclusive_and_guard",
        CompareMode::DotrsOnly,
        "lock_exclusive / try_lock_exclusive 競合・unlock・Drop 解放",
        |w| w.write_u8(0),
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.LockAndGuard",
        "file_lock_shared_and_manual_unlock",
        CompareMode::DotrsOnly,
        "lock_shared / try_lock_shared 複数同時取得・別スレッド競合待機・File::unlock",
        |w| w.write_u8(1),
        verify_dotrs_ok_bool_true,
    );
    reg.add(
        NS,
        "System.IO.File.LockConflictComparison",
        "file_lock_conflict_vs_csharp_fileshare",
        CompareMode::Exact,
        "排他ロック競合と解放後再取得（C# FileShare.None 対比）",
        |_| {},
    );

    // 9. Metadata / Attributes
    reg.add(
        NS,
        "System.IO.File.MetadataAndAttributes",
        "file_metadata_non_empty",
        CompareMode::Exact,
        "非空ファイル (5B) とディレクトリのメタデータ・FileType 一致",
        |w| w.write_bytes(b"12345"),
    );
    reg.add(
        NS,
        "System.IO.File.MetadataAndAttributes",
        "file_metadata_empty",
        CompareMode::Exact,
        "空ファイル (0B) の is_empty=true / len=0",
        |w| w.write_bytes(&[]),
    );
    reg.add(
        NS,
        "System.IO.File.SetReadOnly",
        "file_set_readonly_toggle",
        CompareMode::Exact,
        "set_readonly(true/false) と is_readonly() 反映",
        |_| {},
    );
    reg.add(
        NS,
        "System.IO.File.SetModified",
        "file_set_modified_utc",
        CompareMode::Exact,
        "set_modified(UtcDateTime) と modified() Unix 秒一致",
        |w| w.write_i64(1_742_042_096),
    );
    reg.add(
        NS,
        "System.IO.File.MetadataNotFoundError",
        "file_metadata_not_found_err",
        CompareMode::Error,
        "不在ファイルの metadata 拒否",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.IO.File.MetadataNotFoundError",
        "file_set_readonly_not_found_err",
        CompareMode::Error,
        "不在ファイルの set_readonly 拒否",
        |w| w.write_u8(1),
    );
    reg.add(
        NS,
        "System.IO.File.MetadataNotFoundError",
        "file_set_modified_not_found_err",
        CompareMode::Error,
        "不在ファイルの set_modified 拒否",
        |w| w.write_u8(2),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.MetadataTimestampsJst",
        "file_metadata_jst_timestamps",
        CompareMode::DotrsOnly,
        "FileMetadata modified_jst / created / created_jst 整合性",
        |_| {},
        verify_dotrs_ok_bool_true,
    );

    // 10. Copy / Rename / Delete / HardLink / Symlink
    reg.add(
        NS,
        "System.IO.File.CopyRenameDelete",
        "file_copy_rename_delete_lifecycle",
        CompareMode::Exact,
        "copy(overwrite=false/true), rename, delete 一連動作",
        |_| {},
    );
    reg.add(
        NS,
        "System.IO.File.CopyRenameDeleteErrors",
        "file_copy_missing_source_err",
        CompareMode::Error,
        "不在コピー元に対する File::copy 拒否",
        |w| w.write_u8(0),
    );
    reg.add(
        NS,
        "System.IO.File.CopyRenameDeleteErrors",
        "file_rename_missing_source_err",
        CompareMode::Error,
        "不在移動元に対する File::rename 拒否",
        |w| w.write_u8(1),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.DeleteMissing",
        "file_delete_missing_changed",
        CompareMode::Changed,
        "不在ファイル削除（C# Ok 許容 vs dotrs NotFound エラー）",
        |_| {},
        verify_file_delete_missing_changed,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.HardLink",
        "file_hard_link_roundtrip",
        CompareMode::DotrsOnly,
        "create_hard_link 作成・元削除後残存・重複/元不在エラー",
        |_| {},
        verify_dotrs_ok_bool_true,
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.SymlinkAndReadLink",
        "file_symlink_and_read_link",
        CompareMode::OsSpecific,
        "create_symlink / metadata / symlink_metadata / read_link / 壊れたリンク",
        |_| {},
        verify_symlink_file,
    );

    // 11. Async I/O
    reg.add(
        NS,
        "System.IO.File.AsyncAllOps",
        "file_async_all_bulk_ops",
        CompareMode::Exact,
        "write/append/read_all_bytes_async, text_async, lines_async 往復",
        |w| {
            w.write_bytes(b"\x01\x02");
            w.write_bytes(b"\xFE\xFF");
            w.write_str("非同期前_");
            w.write_str("後🚀");
            w.write_str_array(&["async1", "async2_日本語"]);
        },
    );
    reg.add(
        NS,
        "System.IO.File.AsyncReadTextInvalidUtf8Error",
        "file_async_read_text_invalid_utf8_err",
        CompareMode::Error,
        "read_all_text_async 不正 UTF-8 拒否",
        |w| w.write_bytes(&[0xC0, 0xAF]),
    );
    reg.add_with_verifier(
        NS,
        "System.IO.File.AsyncStreamsAndAtomic",
        "file_async_streams_and_atomic",
        CompareMode::DotrsOnly,
        "open_async / create_async / AsyncRead / AsyncWrite / write_atomic*_async",
        |_| {},
        verify_dotrs_ok_bool_true,
    );
}

fn verify_invalid_utf8_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok_env("csharp", expect_orig(resp)?)?;
    let mut r = PayloadReader::new(&orig.payload);
    let text = r
        .read_str()
        .map_err(|e| format!("[csharp] 文字列デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰バイト: {e}"))?;
    if !text.contains('\u{FFFD}') {
        return Err(format!(
            "[csharp] 置換文字 U+FFFD を含むことを期待しましたが {:?} でした",
            text
        ));
    }

    expect_expected_error_env("dotrs-win", &resp.win)?;
    expect_expected_error_env("dotrs-glibc", &resp.glibc)?;
    expect_expected_error_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_write_all_lines_newline(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok_env("csharp", expect_orig(resp)?)?;
    let win = expect_ok_env("dotrs-win", &resp.win)?;
    let glibc = expect_ok_env("dotrs-glibc", &resp.glibc)?;
    let musl = expect_ok_env("dotrs-musl", &resp.musl)?;

    let decode = |env: &str, payload: &[u8]| -> Result<Vec<u8>, String> {
        let mut r = PayloadReader::new(payload);
        let bytes = r
            .read_bytes()
            .map_err(|e| format!("[{env}] bytes デコード失敗: {e}"))?
            .to_vec();
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;
        Ok(bytes)
    };

    let o_b = decode("csharp", &orig.payload)?;
    let w_b = decode("dotrs-win", &win.payload)?;
    let g_b = decode("dotrs-glibc", &glibc.payload)?;
    let m_b = decode("dotrs-musl", &musl.payload)?;

    if o_b != b"alpha\r\nbeta\r\n" || w_b != o_b {
        return Err(String::from(
            "Windows 環境 (csharp / dotrs-win) で CRLF 改行と一致しませんでした",
        ));
    }
    if g_b != b"alpha\nbeta\n" || m_b != g_b {
        return Err(String::from(
            "Linux 環境 (dotrs-glibc / dotrs-musl) で LF 改行と一致しませんでした",
        ));
    }
    Ok(())
}

fn verify_write_atomic(resp: &FourEnvResponses) -> Result<(), String> {
    let w = expect_ok_env("dotrs-win", &resp.win)?;
    let g = expect_ok_env("dotrs-glibc", &resp.glibc)?;
    let m = expect_ok_env("dotrs-musl", &resp.musl)?;

    if w.payload != g.payload || w.payload != m.payload {
        return Err(String::from(
            "write_atomic の dotrs 3 環境間ペイロードが不一致です",
        ));
    }

    let mut r = PayloadReader::new(&w.payload);
    let ok = r.read_bool().map_err(|e| format!("ok デコード失敗: {e}"))?;
    let _bytes = r
        .read_bytes()
        .map_err(|e| format!("bytes デコード失敗: {e}"))?;
    let count = r
        .read_u32()
        .map_err(|e| format!("count デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("余剰バイト: {e}"))?;

    if !ok || count != 1 {
        return Err(format!(
            "write_atomic 検証不正: ok={ok}, entry_count={count}"
        ));
    }
    Ok(())
}

fn verify_file_delete_missing_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_ok_env("csharp", expect_orig(resp)?)?;
    let mut r = PayloadReader::new(&orig.payload);
    let ok = r
        .read_bool()
        .map_err(|e| format!("[csharp] bool デコード失敗: {e}"))?;
    r.ensure_exhausted()
        .map_err(|e| format!("[csharp] 余剰バイト: {e}"))?;
    if !ok {
        return Err(String::from(
            "[csharp] File.Delete(missing) の結果が false でした",
        ));
    }

    expect_expected_error_env("dotrs-win", &resp.win)?;
    expect_expected_error_env("dotrs-glibc", &resp.glibc)?;
    expect_expected_error_env("dotrs-musl", &resp.musl)?;
    Ok(())
}

fn verify_symlink_file(resp: &FourEnvResponses) -> Result<(), String> {
    let decode = |env: &str,
                  res: &Result<dotrs_conformance_shared::RpcOutcome, String>|
     -> Result<String, String> {
        let out = expect_ok_env(env, res)?;
        let mut r = PayloadReader::new(&out.payload);
        let status = r
            .read_string()
            .map_err(|e| format!("[{env}] status 失敗: {e}"))?;
        let b1 = r.read_bool().map_err(|e| format!("[{env}] b1 失敗: {e}"))?;
        let b2 = r.read_bool().map_err(|e| format!("[{env}] b2 失敗: {e}"))?;
        let b3 = r.read_bool().map_err(|e| format!("[{env}] b3 失敗: {e}"))?;
        let ft = r.read_u8().map_err(|e| format!("[{env}] ft 失敗: {e}"))?;
        let b4 = r.read_bool().map_err(|e| format!("[{env}] b4 失敗: {e}"))?;
        let b5 = r.read_bool().map_err(|e| format!("[{env}] b5 失敗: {e}"))?;
        let b6 = r.read_bool().map_err(|e| format!("[{env}] b6 失敗: {e}"))?;
        let b7 = r.read_bool().map_err(|e| format!("[{env}] b7 失敗: {e}"))?;
        r.ensure_exhausted()
            .map_err(|e| format!("[{env}] 余剰バイト: {e}"))?;

        if status == "ok" {
            if !(b1 && b2 && !b3 && ft == 2 && b4 && b5 && b6 && b7) {
                return Err(format!(
                    "[{env}] シンボリックリンク属性検証失敗: ({b1},{b2},{b3},{ft},{b4},{b5},{b6},{b7})"
                ));
            }
        } else if status != "permission_denied" {
            return Err(format!("[{env}] 未知のステータスです: {status}"));
        }
        Ok(status)
    };

    let s_orig = decode("csharp", expect_orig(resp)?)?;
    let s_win = decode("dotrs-win", &resp.win)?;
    let s_glibc = decode("dotrs-glibc", &resp.glibc)?;
    let s_musl = decode("dotrs-musl", &resp.musl)?;

    if s_glibc != "ok" || s_musl != "ok" {
        return Err(format!(
            "Linux 環境ではシンボリックリンク作成成功を期待しました (glibc={s_glibc}, musl={s_musl})"
        ));
    }
    if s_orig != s_win {
        return Err(format!(
            "Windows 環境で csharp と dotrs-win の権限挙動が一致しません (csharp={s_orig}, win={s_win})"
        ));
    }
    Ok(())
}
