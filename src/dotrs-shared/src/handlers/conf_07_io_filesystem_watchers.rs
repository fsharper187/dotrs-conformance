use alloc::format;
use alloc::string::String;
use dotrs::System::IO::{FileType, IoError, IoResult, Path, TempDirectory};

use crate::protocol::RpcOutcome;
use crate::server::HandlerRegistry;

mod part1;
mod part2;
mod part3;
mod part4;
mod part5;

/// フェーズ 2 ユニット `conf-07`（System.IO 後半：ファイルシステム・監視）のハンドラ群を登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1::register(reg);
    part2::register(reg);
    part3::register(reg);
    part4::register(reg);
    part5::register(reg);
}

pub(super) fn make_temp_dir() -> IoResult<TempDirectory> {
    let base = Path::temp_dir()?;
    TempDirectory::with_prefix(&base, "conf07_")
}

pub(super) fn io_err_outcome(err: &IoError) -> RpcOutcome {
    RpcOutcome::expected_error(&format!("{err}"))
}

pub(super) fn with_temp_dir<F>(body: F) -> RpcOutcome
where
    F: FnOnce(&TempDirectory) -> IoResult<RpcOutcome>,
{
    let dir = match make_temp_dir() {
        Ok(d) => d,
        Err(e) => return io_err_outcome(&e),
    };
    match body(&dir) {
        Ok(outcome) => outcome,
        Err(e) => io_err_outcome(&e),
    }
}

pub(super) const fn file_type_code(ft: FileType) -> u8 {
    match ft {
        FileType::File => 0,
        FileType::Directory => 1,
        FileType::Symlink => 2,
        FileType::Other => 3,
    }
}

pub(super) fn rel_unix_path(base: Path<'_>, target: Path<'_>) -> String {
    if let Some(rel) = target.relative_to(base) {
        return rel.as_str().replace('\\', "/");
    }
    target.as_str().replace('\\', "/")
}
