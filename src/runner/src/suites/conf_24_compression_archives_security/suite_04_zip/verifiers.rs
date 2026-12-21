use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

pub fn verify_updated_zip(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 欠落"))?;
    let mut base: Option<&RpcOutcome> = None;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let count = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        if count != 2 {
            return Err(format!(
                "[{env}] Update 後エントリ数が 2 ではありません: {count}"
            ));
        }
        let n1 = r.read_string().map_err(|e| format!("[{env}] {e}"))?;
        let _d1 = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let _l1 = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        let _c1 = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let b1 = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        let n2 = r.read_string().map_err(|e| format!("[{env}] {e}"))?;
        let _d2 = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let _l2 = r.read_u64().map_err(|e| format!("[{env}] {e}"))?;
        let _c2 = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let b2 = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if n1 != "keep.txt"
            || b1 != b"keep-body"
            || n2 != "added_日本語.txt"
            || b2 != b"new-updated-body"
        {
            return Err(format!("[{env}] Update 結果不一致: ({n1}, {n2})"));
        }
        if let Some(prev) = base {
            if out.payload != prev.payload {
                return Err(format!("[{env}] 4 環境間バイト不一致"));
            }
        } else {
            base = Some(out);
        }
    }
    Ok(())
}

pub fn verify_legacy_dual(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = resp
        .original
        .as_ref()
        .ok_or_else(|| String::from("csharp 欠落"))?;
    let mut base: Option<&RpcOutcome> = None;
    for (env, res) in [
        ("csharp", orig),
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let bit11_off = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let x7075_ok = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let x7075_names = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        let cp932_names = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        let contents = r.read_bytes_array().map_err(|e| format!("[{env}] {e}"))?;
        r.ensure_exhausted().map_err(|e| format!("[{env}] {e}"))?;
        if !bit11_off || !x7075_ok {
            return Err(format!(
                "[{env}] Bit11OFF={bit11_off}, 0x7075Valid={x7075_ok}"
            ));
        }
        if x7075_names.first().map(String::as_str) != Some("報告書〜2026/データ一覧.txt")
            || cp932_names.first().map(String::as_str) != Some("報告書～2026/データ一覧.txt")
            || contents.first().map(Vec::as_slice)
                != Some(b"LegacyJapaneseDual interoperability payload 2026".as_slice())
        {
            return Err(format!(
                "[{env}] 復元不一致: x7075={x7075_names:?}, cp932={cp932_names:?}"
            ));
        }
        if let Some(b) = base {
            if out.payload != b.payload {
                return Err(format!("[{env}] 4 環境間バイト不一致"));
            }
        } else {
            base = Some(out);
        }
    }
    Ok(())
}

pub fn verify_dotrs_restores_jp_name(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let _is_macos = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let names = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if names.first().map(String::as_str) != Some("日本語.txt") {
            return Err(format!("[{env}] 復元名不一致: {names:?}"));
        }
    }
    Ok(())
}

pub fn verify_dotrs_restores_cp437(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let _is_macos = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let names = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if names.first().map(String::as_str) != Some("café.txt") {
            return Err(format!("[{env}] CP437 復元名不一致: {names:?}"));
        }
    }
    Ok(())
}

pub fn verify_x7075_fallback(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let _is_macos = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let names = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if names.first().map(String::as_str) != Some("fallback.txt") {
            return Err(format!("[{env}] fallback 不一致: {names:?}"));
        }
    }
    Ok(())
}

pub fn verify_zip_nfd_composed(resp: &FourEnvResponses) -> Result<(), String> {
    let expected_exact = "がぎパ_単独か゛_半角ｶﾞ.txt";
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let paths = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if paths.first().map(String::as_str) != Some(expected_exact) {
            return Err(format!(
                "[{env}] NFD 合成結果不一致: {paths:?} != {expected_exact}"
            ));
        }
    }
    Ok(())
}

pub fn verify_zip_nfd_preserved(resp: &FourEnvResponses) -> Result<(), String> {
    let expected = "か\u{3099}き\u{3099}ハ\u{309A}_単独か゛_半角ｶﾞ.txt";
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let paths = r.read_string_array().map_err(|e| format!("[{env}] {e}"))?;
        if paths.first().map(String::as_str) != Some(expected) {
            return Err(format!("[{env}] NFD Preserve 結果不一致: {paths:?}"));
        }
    }
    Ok(())
}

pub fn verify_dotrs_rejected(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::ExpectedError {
            return Err(format!(
                "[{env}] 遮断 (ExpectedError) を期待しましたが {:?} でした",
                out.status
            ));
        }
    }
    Ok(())
}

pub fn verify_symlink_trap_blocked(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let kind = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        let created = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let intact = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        if !intact {
            return Err(format!("[{env}] 外部ディレクトリが汚染されました"));
        }
        if created && kind != "UnsafePath" {
            return Err(format!(
                "[{env}] Symlink 踏台が UnsafePath で遮断されませんでした: {kind}"
            ));
        }
        if !created && env != "dotrs-win" {
            return Err(format!(
                "[{env}] Linux で symlink 作成に失敗しました: {kind}"
            ));
        }
    }
    Ok(())
}

pub fn verify_quota_exceeded(resp: &FourEnvResponses) -> Result<(), String> {
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let rejected = r.read_bool().map_err(|e| format!("[{env}] {e}"))?;
        let kind = r.read_str().map_err(|e| format!("[{env}] {e}"))?;
        let leftovers = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        if !rejected || kind != "QuotaExceeded" || leftovers != 0 {
            return Err(format!(
                "[{env}] Quota 検証不一致: rejected={rejected}, kind={kind}, leftovers={leftovers}"
            ));
        }
    }
    Ok(())
}

pub fn verify_method93(resp: &FourEnvResponses) -> Result<(), String> {
    let mut base: Option<&RpcOutcome> = None;
    for (env, res) in [
        ("dotrs-win", &resp.win),
        ("dotrs-glibc", &resp.glibc),
        ("dotrs-musl", &resp.musl),
    ] {
        let out = res.as_ref().map_err(|e| format!("[{env}] {e}"))?;
        if out.status != RpcStatus::Ok {
            return Err(format!("[{env}] 失敗: {:?}", out.status));
        }
        let mut r = PayloadReader::new(&out.payload);
        let method = r.read_u16().map_err(|e| format!("[{env}] {e}"))?;
        let _crc = r.read_u32().map_err(|e| format!("[{env}] {e}"))?;
        let _data = r.read_bytes().map_err(|e| format!("[{env}] {e}"))?;
        if method != 93 {
            return Err(format!("[{env}] method={method} != 93"));
        }
        if let Some(b) = base {
            if out.payload != b.payload {
                return Err(format!("[{env}] 3 環境間不一致"));
            }
        } else {
            base = Some(out);
        }
    }
    Ok(())
}
