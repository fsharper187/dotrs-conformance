use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{CompressionError, CompressionLevel};
use dotrs::System::IO::{Directory, File, IoResult, Path, PathBuf, Read, TempDirectory};

use crate::protocol::RpcOutcome;

/// 圧縮レベルタグ（0=NoCompression, 1=Fastest, 2=Optimal, 3=SmallestSize, 10..=32=Level(0..=22)）を変換します。
pub fn decode_level_tag(tag: u8) -> Result<CompressionLevel, String> {
    match tag {
        0 => Ok(CompressionLevel::NoCompression),
        1 => Ok(CompressionLevel::Fastest),
        2 => Ok(CompressionLevel::Optimal),
        3 => Ok(CompressionLevel::SmallestSize),
        10..=32 => Ok(CompressionLevel::Level(i32::from(tag - 10))),
        _ => Err(format!("未知の圧縮レベルタグです: {tag}")),
    }
}

/// `CompressionError` を種別名付きの `ExpectedError` へ変換します。
pub fn compression_err_outcome(err: &CompressionError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{:?}: {}", err.kind(), err.message()))
}

/// 64bit FNV-1a ハッシュ値を計算します。
pub fn fnv1a_64(data: &[u8]) -> u64 {
    mix_fnv1a_64(14_695_981_039_346_656_037u64, data)
}

/// 既存 FNV-1a 状態へバイト列を混入します。
pub fn mix_fnv1a_64(mut hash: u64, data: &[u8]) -> u64 {
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(1_099_511_628_211u64);
    }
    hash
}

/// 任意チャンクサイズで `Read` から末尾まで読み切ります。
pub fn read_all_chunked<R: Read>(reader: &mut R, chunk_size: u32) -> IoResult<Vec<u8>> {
    let mut out = Vec::new();
    if chunk_size == 0 {
        let _ = reader.read_to_end(&mut out)?;
        return Ok(out);
    }

    let cap = (chunk_size as usize).clamp(1, 1024 * 1024);
    let mut buf = alloc::vec![0u8; cap];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let Some(slice) = buf.get(..n) else {
            return Err(dotrs::System::IO::IoError::new(
                dotrs::System::IO::IoErrorKind::InvalidData,
                "read 戻り値がバッファ範囲を超過しました",
            ));
        };
        out.extend_from_slice(slice);
    }
    Ok(out)
}

/// 隔離一時ディレクトリを作成し、終了時に自動削除します。
pub fn with_temp_dir<F>(f: F) -> RpcOutcome
where
    F: FnOnce(&TempDirectory) -> Result<RpcOutcome, String>,
{
    let temp = match TempDirectory::create() {
        Ok(d) => d,
        Err(e) => return RpcOutcome::expected_error(&format!("TempDirectory 作成失敗: {e}")),
    };
    match f(&temp) {
        Ok(out) => out,
        Err(msg) => RpcOutcome::expected_error(&msg),
    }
}

/// ディレクトリ配下の全通常ファイルを相対 `/` パス昇順で収集します。
pub fn collect_dir_files_sorted(root: Path<'_>) -> IoResult<Vec<(String, Vec<u8>)>> {
    let entries = Directory::walk_dir(root)?;
    let root_norm = normalize_sep(root.as_str());
    let root_trimmed = root_norm.trim_end_matches('/');

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in entries {
        if !entry.entry.is_file() {
            continue;
        }
        let full_norm = normalize_sep(entry.entry.path().as_str());
        let rel = if let Some(rest) = full_norm.strip_prefix(root_trimmed) {
            rest.trim_start_matches('/').to_string()
        } else {
            full_norm
        };
        let bytes = File::read_all_bytes(entry.entry.path())?;
        files.push((rel, bytes));
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(files)
}

/// ディレクトリ配下の相対パス（`/` 区切り・昇順）一覧のみを収集します。
pub fn collect_dir_rel_paths_sorted(root: Path<'_>) -> IoResult<Vec<String>> {
    let entries = Directory::walk_dir(root)?;
    let root_norm = normalize_sep(root.as_str());
    let root_trimmed = root_norm.trim_end_matches('/');

    let mut paths: Vec<String> = Vec::new();
    for entry in entries {
        if !entry.entry.is_file() {
            continue;
        }
        let full_norm = normalize_sep(entry.entry.path().as_str());
        let rel = if let Some(rest) = full_norm.strip_prefix(root_trimmed) {
            rest.trim_start_matches('/').to_string()
        } else {
            full_norm
        };
        paths.push(rel);
    }
    paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(paths)
}

/// 相対パス群をルート配下へ作成・書き込みます。
pub fn populate_dir_files(
    root: Path<'_>,
    rel_paths: &[String],
    payloads: &[Vec<u8>],
) -> Result<(), String> {
    if rel_paths.len() != payloads.len() {
        return Err(String::from("rel_paths と payloads の要素数が一致しません"));
    }
    Directory::create_all(root).map_err(|e| format!("ディレクトリ作成失敗: {e}"))?;
    for (rel, data) in rel_paths.iter().zip(payloads.iter()) {
        let mut target: PathBuf = root.to_path_buf();
        for seg in rel.split('/') {
            if !seg.is_empty() {
                target.push(seg);
            }
        }
        if let Some(parent) = target.parent() {
            if !parent.as_str().is_empty() {
                Directory::create_all(parent)
                    .map_err(|e| format!("親ディレクトリ作成失敗: {e}"))?;
            }
        }
        File::write_all_bytes(&target, data)
            .map_err(|e| format!("ファイル書き込み失敗 ({rel}): {e}"))?;
    }
    Ok(())
}

/// パス区切り `\` を `/` に正規化します。
pub fn normalize_sep(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' {
            out.push('/');
        } else {
            out.push(ch);
        }
    }
    out
}

/// バイト列へ `u8` / `u16` / `u32` を安全に格納するヘルパーです。
pub fn push_u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// バイト列へ `u32` を安全に格納するヘルパーです。
pub fn push_u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
