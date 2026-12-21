use alloc::format;
use alloc::string::String;
use dotrs_conformance_shared::PayloadReader;

use super::{
    NS, ensure_dotrs_three_error, ensure_dotrs_three_ok, expect_err_env, expect_ok_env, expect_orig,
};
use crate::client::FourEnvResponses;
use crate::engine::{CompareMode, SuiteRegistry};

pub fn register(reg: &mut SuiteRegistry) {
    // Version::ParseNormalized
    for (name, input) in [
        ("two_part", "1.2"),
        ("three_part", "1.2.3"),
        ("four_part", "1.2.0.14"),
        ("trimmed_four_part", " 1.2.0.1 "),
    ] {
        reg.add(
            NS,
            "System.Version.ParseNormalized",
            name,
            CompareMode::Exact,
            format!("input={input:?}"),
            |w| w.write_str(input),
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Version.ParseNormalized",
        "u32_above_i32_max_changed",
        CompareMode::Changed,
        "2147483648.0 (.NET i32 overflow vs dotrs u32 Ok)",
        |w| w.write_str("2147483648.0"),
        verify_version_u32_above_i32,
    );

    let ver_err_cases = [
        ("empty", ""),
        ("whitespace", "   "),
        ("single_component", "1"),
        ("five_components", "1.2.3.4.5"),
        ("minus_sign", "1.-2"),
        ("alpha_char", "1.2a"),
        ("empty_component_mid", "1..2"),
        ("trailing_dot", "1.2."),
        ("leading_dot", ".1.2"),
        ("u32_overflow", "4294967296.0"),
    ];
    for (name, input) in ver_err_cases {
        reg.add(
            NS,
            "System.Version.ParseNormalized",
            name,
            CompareMode::Error,
            format!("input={input:?}"),
            |w| w.write_str(input),
        );
    }

    reg.add_with_verifier(
        NS,
        "System.Version.ParseNormalized",
        "plus_sign",
        CompareMode::Changed,
        "input=\"1.+2\" (.NET は 1.2 受理 vs dotrs 符号付き表記 InvalidNumber 拒否)",
        |w| w.write_str("1.+2"),
        verify_version_plus_sign_changed,
    );

    // Version::RawParts (Changed: Option<u32> vs -1)
    reg.add_with_verifier(
        NS,
        "System.Version.RawParts",
        "two_part_none_vs_minus_one",
        CompareMode::Changed,
        "1.2 (C# build=-1, rev=-1 vs dotrs None, None)",
        |w| w.write_str("1.2"),
        verify_raw_parts_two,
    );
    reg.add_with_verifier(
        NS,
        "System.Version.RawParts",
        "three_part_rev_none_vs_minus_one",
        CompareMode::Changed,
        "1.2.3 (C# rev=-1 vs dotrs None)",
        |w| w.write_str("1.2.3"),
        verify_raw_parts_three,
    );

    // Version::Construct
    reg.add(
        NS,
        "System.Version.Construct",
        "new_2_5",
        CompareMode::Exact,
        "Version::new(2, 5)",
        |w| w.write_i32_array(&[2, 5]),
    );
    reg.add(
        NS,
        "System.Version.Construct",
        "with_build_1_2_3",
        CompareMode::Exact,
        "Version::with_build(1, 2, 3)",
        |w| w.write_i32_array(&[1, 2, 3]),
    );
    reg.add(
        NS,
        "System.Version.Construct",
        "with_revision_1_2_0_14",
        CompareMode::Exact,
        "Version::with_revision(1, 2, 0, 14)",
        |w| w.write_i32_array(&[1, 2, 0, 14]),
    );
    reg.add(
        NS,
        "System.Version.Construct",
        "negative_component_error",
        CompareMode::Error,
        "[-1, 0]",
        |w| w.write_i32_array(&[-1, 0]),
    );

    // Version::Compare
    for (name, a, b) in [
        ("1_2_vs_1_2_0", "1.2", "1.2.0"),
        ("1_2_0_vs_1_2_0_0", "1.2.0", "1.2.0.0"),
        ("1_2_0_0_vs_1_2_0_1", "1.2.0.0", "1.2.0.1"),
        ("eq_1_2_3", "1.2.3", "1.2.3"),
        ("gt_2_0_vs_1_9_9_9", "2.0", "1.9.9.9"),
    ] {
        reg.add(
            NS,
            "System.Version.Compare",
            name,
            CompareMode::Exact,
            format!("a={a}, b={b}"),
            |w| {
                w.write_str(a);
                w.write_str(b);
            },
        );
    }

    // Version::DotrsParseDetail (DotrsOnly)
    let ver_details: &[(&str, &str, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("ok", "1.2.3", |r| verify_ver_detail(r, true, "1.2.3")),
        ("empty", "  ", |r| verify_ver_detail(r, false, "Empty")),
        ("bad_count", "1.2.3.4.5", |r| {
            verify_ver_detail(r, false, "InvalidComponentCount")
        }),
        ("bad_num", "1.+2", |r| {
            verify_ver_detail(r, false, "InvalidNumber")
        }),
    ];
    for &(name, input, verifier) in ver_details {
        reg.add_with_verifier(
            NS,
            "System.Version.DotrsParseDetail",
            name,
            CompareMode::DotrsOnly,
            format!("input={input:?}"),
            |w| w.write_str(input),
            verifier,
        );
    }

    // SemVer::Parse (DotrsOnly)
    let semver_ok_cases: &[(&str, &str, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("basic_1_0_0", "1.0.0", verify_semver_1_0_0),
        (
            "full_trimmed",
            " 2.3.4-alpha.1+build.001 ",
            verify_semver_full,
        ),
        ("alnum_leading_zero_allowed", "1.0.0-01a", verify_semver_01a),
        ("single_zero_pre_allowed", "1.0.0-0", verify_semver_pre_zero),
        (
            "u64_max_major",
            "18446744073709551615.0.0",
            verify_semver_u64_max,
        ),
    ];
    for &(name, input, verifier) in semver_ok_cases {
        reg.add_with_verifier(
            NS,
            "System.SemVer.Parse",
            name,
            CompareMode::DotrsOnly,
            format!("input={input:?}"),
            |w| w.write_str(input),
            verifier,
        );
    }

    let semver_err_cases: &[(&str, &str, fn(&FourEnvResponses) -> Result<(), String>)] = &[
        ("empty", "", |r| ensure_dotrs_three_error(r, Some("Empty"))),
        ("two_parts", "1.0", |r| {
            ensure_dotrs_three_error(r, Some("InvalidComponentCount"))
        }),
        ("four_parts", "1.0.0.0", |r| {
            ensure_dotrs_three_error(r, Some("InvalidComponentCount"))
        }),
        ("leading_zero_major", "01.0.0", |r| {
            ensure_dotrs_three_error(r, Some("InvalidNumber"))
        }),
        ("leading_zero_minor", "1.02.0", |r| {
            ensure_dotrs_three_error(r, Some("InvalidNumber"))
        }),
        ("missing_core", "+build", |r| {
            ensure_dotrs_three_error(r, Some("InvalidNumber"))
        }),
        ("u64_overflow", "18446744073709551616.0.0", |r| {
            ensure_dotrs_three_error(r, Some("InvalidNumber"))
        }),
        ("empty_pre", "1.0.0-", |r| {
            ensure_dotrs_three_error(r, Some("InvalidPreRelease"))
        }),
        ("leading_zero_pre_01", "1.0.0-01", |r| {
            ensure_dotrs_three_error(r, Some("InvalidPreRelease"))
        }),
        ("leading_zero_pre_dot_01", "1.0.0-alpha.01", |r| {
            ensure_dotrs_three_error(r, Some("InvalidPreRelease"))
        }),
        ("invalid_char_pre", "1.0.0-alpha_1", |r| {
            ensure_dotrs_three_error(r, Some("InvalidPreRelease"))
        }),
        ("empty_build", "1.0.0+", |r| {
            ensure_dotrs_three_error(r, Some("InvalidBuildMetadata"))
        }),
        ("empty_build_seg", "1.0.0+build..1", |r| {
            ensure_dotrs_three_error(r, Some("InvalidBuildMetadata"))
        }),
        ("invalid_char_build", "1.0.0+build_1", |r| {
            ensure_dotrs_three_error(r, Some("InvalidBuildMetadata"))
        }),
    ];
    for &(name, input, verifier) in semver_err_cases {
        reg.add_with_verifier(
            NS,
            "System.SemVer.Parse",
            name,
            CompareMode::DotrsOnly,
            format!("input={input:?}"),
            |w| w.write_str(input),
            verifier,
        );
    }

    // SemVer::BuildAndInspect
    reg.add_with_verifier(
        NS,
        "System.SemVer.BuildAndInspect",
        "with_pre_and_build",
        CompareMode::DotrsOnly,
        "SemVer::new(2,0,0).with_pre_release(\"rc.1\").with_build_metadata(\"build.001\")",
        |w| {
            w.write_u64(2);
            w.write_u64(0);
            w.write_u64(0);
            w.write_bool(true);
            w.write_str("rc.1");
            w.write_bool(true);
            w.write_str("build.001");
        },
        verify_semver_built_rc,
    );
    reg.add_with_verifier(
        NS,
        "System.SemVer.BuildAndInspect",
        "invalid_pre_leading_zero",
        CompareMode::DotrsOnly,
        "with_pre_release(\"01\") -> None",
        |w| {
            w.write_u64(2);
            w.write_u64(0);
            w.write_u64(0);
            w.write_bool(true);
            w.write_str("01");
            w.write_bool(false);
        },
        |r| ensure_dotrs_three_error(r, Some("InvalidPreRelease")),
    );
    reg.add_with_verifier(
        NS,
        "System.SemVer.BuildAndInspect",
        "invalid_build_empty_segment",
        CompareMode::DotrsOnly,
        "with_build_metadata(\"a..b\") -> None",
        |w| {
            w.write_u64(2);
            w.write_u64(0);
            w.write_u64(0);
            w.write_bool(false);
            w.write_bool(true);
            w.write_str("a..b");
        },
        |r| ensure_dotrs_three_error(r, Some("InvalidBuildMetadata")),
    );

    // SemVer::Compare
    let semver_cmp_cases: &[(
        &str,
        &str,
        &str,
        fn(&FourEnvResponses) -> Result<(), String>,
    )] = &[
        (
            "ignore_build_metadata_eq",
            "1.2.3+build.1",
            "1.2.3+build.2",
            |r| verify_semver_cmp(r, true, 0, false, true, true),
        ),
        ("exact_eq_same_build", "1.2.3+a", "1.2.3+a", |r| {
            verify_semver_cmp(r, true, 0, true, true, true)
        }),
        ("numeric_lt_alpha_pre", "1.0.0-1", "1.0.0-alpha", |r| {
            verify_semver_cmp(r, false, -1, false, false, true)
        }),
        (
            "numeric_pre_2_lt_11",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            |r| verify_semver_cmp(r, false, -1, false, false, true),
        ),
        ("compat_major_1_minor_upgrade", "1.5.0", "1.2.0", |r| {
            verify_semver_cmp(r, false, 1, false, true, false)
        }),
        ("incompat_major_2_vs_1", "2.0.0", "1.2.0", |r| {
            verify_semver_cmp(r, false, 1, false, false, false)
        }),
        ("compat_0_2_x_patch", "0.2.5", "0.2.0", |r| {
            verify_semver_cmp(r, false, 1, false, true, false)
        }),
        ("incompat_0_3_vs_0_2", "0.3.0", "0.2.0", |r| {
            verify_semver_cmp(r, false, 1, false, false, false)
        }),
        ("prerelease_lt_release", "1.2.0-alpha.1", "1.2.0", |r| {
            verify_semver_cmp(r, false, -1, false, false, true)
        }),
    ];
    for &(name, a, b, verifier) in semver_cmp_cases {
        reg.add_with_verifier(
            NS,
            "System.SemVer.Compare",
            name,
            CompareMode::DotrsOnly,
            format!("a={a}, b={b}"),
            |w| {
                w.write_str(a);
                w.write_str(b);
            },
            verifier,
        );
    }

    // SemVer::SortList
    reg.add_with_verifier(
        NS,
        "System.SemVer.SortList",
        "semver_2_0_0_precedence_order",
        CompareMode::DotrsOnly,
        "SemVer 2.0.0 規定の全優先順位ソート検証",
        |w| {
            w.write_str_array(&[
                "1.0.0",
                "1.0.0-rc.1",
                "1.0.0-beta.11",
                "1.0.0-beta.2",
                "1.0.0-beta",
                "1.0.0-alpha.beta",
                "1.0.0-alpha.1",
                "1.0.0-alpha",
            ]);
        },
        verify_semver_sorted_list,
    );
}

fn verify_version_u32_above_i32(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let _ = expect_err_env("csharp", orig)?;
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let maj = r.read_u32()?;
    let min = r.read_u32()?;
    let bld = r.read_option(|rd| rd.read_u32())?;
    let rev = r.read_option(|rd| rd.read_u32())?;
    let formatted = r.read_str()?;
    r.ensure_exhausted()?;
    if maj != 2_147_483_648
        || min != 0
        || bld.is_some()
        || rev.is_some()
        || formatted != "2147483648.0"
    {
        return Err(format!(
            "dotrs Version u32 パース結果が不正です: {formatted}"
        ));
    }
    Ok(())
}

fn verify_raw_parts_two(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&o_out.payload);
    let (omaj, omin, obld, orev, ofmt) = (
        ro.read_i32()?,
        ro.read_i32()?,
        ro.read_i32()?,
        ro.read_i32()?,
        ro.read_str()?,
    );
    ro.ensure_exhausted()?;
    if (omaj, omin, obld, orev, ofmt) != (1, 2, -1, -1, "1.2") {
        return Err(format!(
            "[csharp] Version RawParts 不一致: ({omaj},{omin},{obld},{orev}) {ofmt}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let (maj, min, bld, rev, fmt) = (
        r.read_u32()?,
        r.read_u32()?,
        r.read_option(|rd| rd.read_u32())?,
        r.read_option(|rd| rd.read_u32())?,
        r.read_str()?,
    );
    r.ensure_exhausted()?;
    if (maj, min, bld, rev, fmt) != (1, 2, None, None, "1.2") {
        return Err(format!(
            "[dotrs] Version RawParts 不一致: ({maj},{min},{bld:?},{rev:?}) {fmt}"
        ));
    }
    Ok(())
}

fn verify_raw_parts_three(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&o_out.payload);
    let (omaj, omin, obld, orev, ofmt) = (
        ro.read_i32()?,
        ro.read_i32()?,
        ro.read_i32()?,
        ro.read_i32()?,
        ro.read_str()?,
    );
    ro.ensure_exhausted()?;
    if (omaj, omin, obld, orev, ofmt) != (1, 2, 3, -1, "1.2.3") {
        return Err(format!(
            "[csharp] Version RawParts 不一致: ({omaj},{omin},{obld},{orev}) {ofmt}"
        ));
    }

    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let (maj, min, bld, rev, fmt) = (
        r.read_u32()?,
        r.read_u32()?,
        r.read_option(|rd| rd.read_u32())?,
        r.read_option(|rd| rd.read_u32())?,
        r.read_str()?,
    );
    r.ensure_exhausted()?;
    if (maj, min, bld, rev, fmt) != (1, 2, Some(3), None, "1.2.3") {
        return Err(format!(
            "[dotrs] Version RawParts 不一致: ({maj},{min},{bld:?},{rev:?}) {fmt}"
        ));
    }
    Ok(())
}

fn verify_ver_detail(
    resp: &FourEnvResponses,
    expect_ok: bool,
    exp_str: &str,
) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let is_ok = r.read_bool()?;
    let detail = r.read_str()?;
    let try_ok = r.read_bool()?;
    let fs_ok = r.read_bool()?;
    r.ensure_exhausted()?;
    if is_ok != expect_ok || detail != exp_str || !try_ok || !fs_ok {
        return Err(format!(
            "Version detail 不一致: is_ok={is_ok}, detail={detail}, try_ok={try_ok}, fs_ok={fs_ok}"
        ));
    }
    Ok(())
}

fn check_semver_tuple(
    resp: &FourEnvResponses,
    exp_fmt: &str,
    exp_maj: u64,
    exp_min: u64,
    exp_pat: u64,
    exp_pre: Option<&str>,
    exp_bld: Option<&str>,
    exp_is_pre: bool,
) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let fmt = r.read_str()?;
    let maj = r.read_u64()?;
    let min = r.read_u64()?;
    let pat = r.read_u64()?;
    let pre = r.read_option(|rd| rd.read_string())?;
    let bld = r.read_option(|rd| rd.read_string())?;
    let is_pre = r.read_bool()?;
    r.ensure_exhausted()?;
    if fmt != exp_fmt
        || maj != exp_maj
        || min != exp_min
        || pat != exp_pat
        || pre.as_deref() != exp_pre
        || bld.as_deref() != exp_bld
        || is_pre != exp_is_pre
    {
        return Err(format!(
            "SemVer 不一致: actual=({fmt}, {maj}.{min}.{pat}, pre={pre:?}, bld={bld:?}, is_pre={is_pre})"
        ));
    }
    Ok(())
}

fn verify_semver_1_0_0(r: &FourEnvResponses) -> Result<(), String> {
    check_semver_tuple(r, "1.0.0", 1, 0, 0, None, None, false)
}

fn verify_semver_full(r: &FourEnvResponses) -> Result<(), String> {
    check_semver_tuple(
        r,
        "2.3.4-alpha.1+build.001",
        2,
        3,
        4,
        Some("alpha.1"),
        Some("build.001"),
        true,
    )
}

fn verify_semver_01a(r: &FourEnvResponses) -> Result<(), String> {
    check_semver_tuple(r, "1.0.0-01a", 1, 0, 0, Some("01a"), None, true)
}

fn verify_semver_pre_zero(r: &FourEnvResponses) -> Result<(), String> {
    check_semver_tuple(r, "1.0.0-0", 1, 0, 0, Some("0"), None, true)
}

fn verify_semver_u64_max(r: &FourEnvResponses) -> Result<(), String> {
    check_semver_tuple(
        r,
        "18446744073709551615.0.0",
        u64::MAX,
        0,
        0,
        None,
        None,
        false,
    )
}

fn verify_semver_built_rc(r: &FourEnvResponses) -> Result<(), String> {
    check_semver_tuple(
        r,
        "2.0.0-rc.1+build.001",
        2,
        0,
        0,
        Some("rc.1"),
        Some("build.001"),
        true,
    )
}

fn verify_semver_cmp(
    resp: &FourEnvResponses,
    exp_eq: bool,
    exp_cmp: i32,
    exp_exact: bool,
    exp_a_compat_b: bool,
    exp_b_compat_a: bool,
) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let eq = r.read_bool()?;
    let cmp = r.read_i32()?;
    let exact = r.read_bool()?;
    let a_c_b = r.read_bool()?;
    let b_c_a = r.read_bool()?;
    r.ensure_exhausted()?;
    if (eq, cmp, exact, a_c_b, b_c_a)
        != (exp_eq, exp_cmp, exp_exact, exp_a_compat_b, exp_b_compat_a)
    {
        return Err(format!(
            "SemVer Compare 不一致: actual=({eq},{cmp},{exact},{a_c_b},{b_c_a})"
        ));
    }
    Ok(())
}

fn verify_semver_sorted_list(resp: &FourEnvResponses) -> Result<(), String> {
    let payload = ensure_dotrs_three_ok(resp)?;
    let mut r = PayloadReader::new(payload);
    let sorted = r.read_string_array()?;
    r.ensure_exhausted()?;
    let expected = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ];
    if sorted.len() != expected.len() {
        return Err(format!("ソート後要素数不一致: {}", sorted.len()));
    }
    for (idx, exp) in expected.iter().enumerate() {
        let actual = sorted.get(idx).map(|s| s.as_str()).unwrap_or("");
        if actual != *exp {
            return Err(format!(
                "SemVer ソート順不一致 [{idx}]: actual={actual}, expected={exp}"
            ));
        }
    }
    Ok(())
}

fn verify_version_plus_sign_changed(resp: &FourEnvResponses) -> Result<(), String> {
    let orig = expect_orig(resp)?;
    let o_out = expect_ok_env("csharp", orig)?;
    let mut ro = PayloadReader::new(&o_out.payload);
    let maj = ro.read_u32()?;
    let min = ro.read_u32()?;
    let bld = ro.read_option(|rd| rd.read_u32())?;
    let rev = ro.read_option(|rd| rd.read_u32())?;
    let fmt = ro.read_str()?;
    ro.ensure_exhausted()?;
    if (maj, min, bld, rev, fmt) != (1, 2, None, None, "1.2") {
        return Err(format!(
            "[csharp] Version.Parse(\"1.+2\") 期待値不一致: ({maj},{min},{bld:?},{rev:?}) {fmt}"
        ));
    }
    ensure_dotrs_three_error(resp, Some("InvalidNumber"))
}
