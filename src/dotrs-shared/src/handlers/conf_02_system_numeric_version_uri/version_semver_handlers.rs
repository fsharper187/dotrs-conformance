use alloc::string::{String, ToString};
use alloc::vec::Vec;
use dotrs::System::{SemVer, Version, VersionParseError};

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register(
        "System.Version.ParseNormalized",
        handle_version_parse_normalized,
    );
    reg.register("System.Version.RawParts", handle_version_raw_parts);
    reg.register("System.Version.Construct", handle_version_construct);
    reg.register("System.Version.Compare", handle_version_compare);
    reg.register(
        "System.Version.DotrsParseDetail",
        handle_version_dotrs_detail,
    );

    reg.register("System.SemVer.Parse", handle_semver_parse);
    reg.register(
        "System.SemVer.BuildAndInspect",
        handle_semver_build_and_inspect,
    );
    reg.register("System.SemVer.Compare", handle_semver_compare);
    reg.register("System.SemVer.SortList", handle_semver_sort_list);
}

fn version_err_name(err: VersionParseError) -> &'static str {
    match err {
        VersionParseError::Empty => "Empty",
        VersionParseError::InvalidComponentCount => "InvalidComponentCount",
        VersionParseError::InvalidNumber => "InvalidNumber",
        VersionParseError::InvalidPreRelease => "InvalidPreRelease",
        VersionParseError::InvalidBuildMetadata => "InvalidBuildMetadata",
    }
}

fn write_version_normalized(w: &mut PayloadWriter, v: &Version) {
    w.write_u32(v.major());
    w.write_u32(v.minor());
    let b = v.build();
    let r = v.revision();
    w.write_option(b.as_ref(), |wr, val| wr.write_u32(*val));
    w.write_option(r.as_ref(), |wr, val| wr.write_u32(*val));
    w.write_str(&v.to_string());
}

fn handle_version_parse_normalized(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match Version::parse(text) {
        Ok(v) => RpcOutcome::ok_with(|w| write_version_normalized(w, &v)),
        Err(e) => RpcOutcome::expected_error(version_err_name(e)),
    }
}

fn handle_version_raw_parts(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match Version::parse(text) {
        Ok(v) => RpcOutcome::ok_with(|w| write_version_normalized(w, &v)),
        Err(e) => RpcOutcome::expected_error(version_err_name(e)),
    }
}

fn handle_version_construct(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let parts = match reader.read_i32_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let v = match parts.as_slice() {
        [p0, p1] => {
            let (Ok(maj), Ok(min)) = (u32::try_from(*p0), u32::try_from(*p1)) else {
                return RpcOutcome::expected_error("NegativeVersionComponent");
            };
            Version::new(maj, min)
        }
        [p0, p1, p2] => {
            let (Ok(maj), Ok(min), Ok(bld)) =
                (u32::try_from(*p0), u32::try_from(*p1), u32::try_from(*p2))
            else {
                return RpcOutcome::expected_error("NegativeVersionComponent");
            };
            Version::with_build(maj, min, bld)
        }
        [p0, p1, p2, p3] => {
            let (Ok(maj), Ok(min), Ok(bld), Ok(rev)) = (
                u32::try_from(*p0),
                u32::try_from(*p1),
                u32::try_from(*p2),
                u32::try_from(*p3),
            ) else {
                return RpcOutcome::expected_error("NegativeVersionComponent");
            };
            Version::with_revision(maj, min, bld, rev)
        }
        _ => return RpcOutcome::fatal("Version.Construct の要素数は 2〜4 である必要があります"),
    };
    RpcOutcome::ok_with(|w| write_version_normalized(w, &v))
}

fn handle_version_compare(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match Version::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(version_err_name(e)),
    };
    let b = match Version::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(version_err_name(e)),
    };
    let cmp = match a.cmp(&b) {
        core::cmp::Ordering::Less => -1i32,
        core::cmp::Ordering::Equal => 0i32,
        core::cmp::Ordering::Greater => 1i32,
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(a == b);
        w.write_i32(cmp);
    })
}

fn handle_version_dotrs_detail(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let p = Version::parse(text);
    let tp = Version::try_parse(text);
    let fs = text.parse::<Version>();
    RpcOutcome::ok_with(|w| match p {
        Ok(v) => {
            w.write_bool(true);
            w.write_str(&v.to_string());
            w.write_bool(tp == Some(v));
            w.write_bool(fs == Ok(v));
        }
        Err(e) => {
            w.write_bool(false);
            w.write_str(version_err_name(e));
            w.write_bool(tp.is_none());
            w.write_bool(fs == Err(e));
        }
    })
}

fn write_semver(w: &mut PayloadWriter, sv: &SemVer) {
    w.write_str(&sv.to_string());
    w.write_u64(sv.major());
    w.write_u64(sv.minor());
    w.write_u64(sv.patch());
    let pre = sv.pre_release();
    let bld = sv.build_metadata();
    w.write_option(pre.as_ref(), |wr, s| wr.write_str(s));
    w.write_option(bld.as_ref(), |wr, s| wr.write_str(s));
    w.write_bool(sv.is_prerelease());
}

fn handle_semver_parse(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let text = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let parsed = SemVer::parse(text);
    let tried = SemVer::try_parse(text);
    let from_str = text.parse::<SemVer>();
    match parsed {
        Ok(sv) => {
            if tried.as_ref() != Some(&sv) || from_str.as_ref() != Ok(&sv) {
                return RpcOutcome::fatal("SemVer parse / try_parse / FromStr 結果が不一致です");
            }
            RpcOutcome::ok_with(|w| write_semver(w, &sv))
        }
        Err(e) => {
            if tried.is_some() || from_str != Err(e) {
                return RpcOutcome::fatal("SemVer エラー時の try_parse / FromStr 結果が不一致です");
            }
            RpcOutcome::expected_error(version_err_name(e))
        }
    }
}

fn handle_semver_build_and_inspect(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let major = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let minor = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let patch = match reader.read_u64() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let pre = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let build = match reader.read_option(|r| r.read_string()) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut sv = SemVer::new(major, minor, patch);
    if let Some(p) = pre.as_deref() {
        let Some(next) = sv.with_pre_release(p) else {
            return RpcOutcome::expected_error("InvalidPreRelease");
        };
        sv = next;
    }
    if let Some(b) = build.as_deref() {
        let Some(next) = sv.with_build_metadata(b) else {
            return RpcOutcome::expected_error("InvalidBuildMetadata");
        };
        sv = next;
    }
    RpcOutcome::ok_with(|w| write_semver(w, &sv))
}

fn handle_semver_compare(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let a_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b_str = match reader.read_str() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let a = match SemVer::parse(a_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(version_err_name(e)),
    };
    let b = match SemVer::parse(b_str) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::expected_error(version_err_name(e)),
    };
    let cmp = match a.cmp(&b) {
        core::cmp::Ordering::Less => -1i32,
        core::cmp::Ordering::Equal => 0i32,
        core::cmp::Ordering::Greater => 1i32,
    };
    RpcOutcome::ok_with(|w| {
        w.write_bool(a == b);
        w.write_i32(cmp);
        w.write_bool(a.exact_eq(&b));
        w.write_bool(a.is_compatible_with(&b));
        w.write_bool(b.is_compatible_with(&a));
    })
}

fn handle_semver_sort_list(reader: &mut PayloadReader<'_>) -> RpcOutcome {
    let items = match reader.read_string_array() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = reader.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let mut vers: Vec<SemVer> = Vec::with_capacity(items.len());
    for raw in &items {
        match SemVer::parse(raw) {
            Ok(v) => vers.push(v),
            Err(e) => return RpcOutcome::expected_error(version_err_name(e)),
        }
    }
    vers.sort();
    let out: Vec<String> = vers.iter().map(ToString::to_string).collect();
    RpcOutcome::ok_with(|w| w.write_string_array(&out))
}
