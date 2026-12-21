use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_conformance_shared::{PayloadReader, RpcOutcome, RpcStatus};

use crate::client::FourEnvResponses;

/// v1.1 数学・Numerics の ULP 検証カテゴリです。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UlpCategory {
    MathIeeeExact,
    MathF64Trans,
    MathF64Composite,
    MathFIeeeExact,
    MathFF32Trans,
    MathFF32Composite,
    NumericsBitOps,
    NumericsComplex,
    NumericsVectorsPlane,
    NumericsMatricesQuat,
    NumericsBigInteger,
    NumericsBigIntegerLog,
}

impl UlpCategory {
    /// 全 12 カテゴリの一覧を返します。
    pub const fn all() -> [Self; 12] {
        [
            Self::MathIeeeExact,
            Self::MathF64Trans,
            Self::MathF64Composite,
            Self::MathFIeeeExact,
            Self::MathFF32Trans,
            Self::MathFF32Composite,
            Self::NumericsBitOps,
            Self::NumericsComplex,
            Self::NumericsVectorsPlane,
            Self::NumericsMatricesQuat,
            Self::NumericsBigInteger,
            Self::NumericsBigIntegerLog,
        ]
    }

    /// レポート表示用のカテゴリ名を返します。
    pub const fn label(self) -> &'static str {
        match self {
            Self::MathIeeeExact => "System.Math (f64) IEEE 754 操作・FMA・Sqrt・整数補助・特殊値",
            Self::MathF64Trans => "System.Math (f64) 単一超越関数・Payne-Hanek 大引数",
            Self::MathF64Composite => "System.Math (f64) 複合超越 (pow / log_with_base)",
            Self::MathFIeeeExact => "System.MathF (f32) IEEE 754 操作・FMA・Sqrt・特殊値",
            Self::MathFF32Trans => "System.MathF (f32) 単一超越関数・大引数",
            Self::MathFF32Composite => "System.MathF (f32) 複合超越 (pow / log_with_base)",
            Self::NumericsBitOps => "System.Numerics.BitOperations",
            Self::NumericsComplex => "System.Numerics.Complex",
            Self::NumericsVectorsPlane => "System.Numerics (Vector2 / Vector3 / Vector4 / Plane)",
            Self::NumericsMatricesQuat => "System.Numerics (Matrix3x2 / Matrix4x4 / Quaternion)",
            Self::NumericsBigInteger => {
                "System.Numerics.BigInteger (演算・バイト変換・ビット・文字列)"
            }
            Self::NumericsBigIntegerLog => "System.Numerics.BigInteger (Log / Log10 / Log2)",
        }
    }

    /// レポート表示用の許容上限 ULP を返します。
    pub const fn default_max_ulp(self) -> u64 {
        match self {
            Self::MathIeeeExact
            | Self::MathFIeeeExact
            | Self::NumericsBitOps
            | Self::NumericsBigInteger => 0,
            Self::MathFF32Trans => 1,
            Self::MathF64Trans => 2,
            Self::MathF64Composite
            | Self::MathFF32Composite
            | Self::NumericsComplex
            | Self::NumericsVectorsPlane
            | Self::NumericsMatricesQuat
            | Self::NumericsBigIntegerLog => 4,
        }
    }

    /// 集計テーブルの固定配列インデックスを返します。
    pub const fn index(self) -> usize {
        match self {
            Self::MathIeeeExact => 0,
            Self::MathF64Trans => 1,
            Self::MathF64Composite => 2,
            Self::MathFIeeeExact => 3,
            Self::MathFF32Trans => 4,
            Self::MathFF32Composite => 5,
            Self::NumericsBitOps => 6,
            Self::NumericsComplex => 7,
            Self::NumericsVectorsPlane => 8,
            Self::NumericsMatricesQuat => 9,
            Self::NumericsBigInteger => 10,
            Self::NumericsBigIntegerLog => 11,
        }
    }
}

/// レスポンスペイロードの ULP 比較レイアウトです。
#[derive(Clone, Copy, Debug)]
pub enum PayloadLayout {
    RawExact,
    F64(usize),
    F32(usize),
    OptionF32(usize),
}

/// 2 段階 ULP 検証仕様です。
#[derive(Clone, Copy, Debug)]
pub struct UlpSpec {
    pub category: UlpCategory,
    pub layout: PayloadLayout,
    pub max_ulp: u64,
    pub allow_zero_cancel: bool,
}

/// 単一テストケースの ULP 実測記録です。
#[derive(Clone, Copy, Debug)]
pub struct UlpMeasurement {
    pub category: UlpCategory,
    pub dotrs_consistent: bool,
    pub csharp_max_ulp: u64,
    pub zero_cancel_hits: usize,
}

impl UlpMeasurement {
    const fn empty(category: UlpCategory, dotrs_consistent: bool) -> Self {
        Self {
            category,
            dotrs_consistent,
            csharp_max_ulp: 0,
            zero_cancel_hits: 0,
        }
    }
}

/// IEEE 754 `f64` ビット列を符号付き順序整数へ写像します（`-0.0` と `+0.0` は同値 `0`）。
const fn ordered_f64(bits: u64) -> i128 {
    if (bits & (1u64 << 63)) == 0 {
        bits as i128
    } else {
        -((bits & 0x7FFF_FFFF_FFFF_FFFF) as i128)
    }
}

/// IEEE 754 `f32` ビット列を符号付き順序整数へ写像します（`-0.0` と `+0.0` は同値 `0`）。
const fn ordered_f32(bits: u32) -> i64 {
    if (bits & (1u32 << 31)) == 0 {
        bits as i64
    } else {
        -((bits & 0x7FFF_FFFF) as i64)
    }
}

/// 2 つの有限 `f64` ビット列の IEEE 754 ULP 距離を算出します。
pub const fn f64_ulp_distance(a_bits: u64, b_bits: u64) -> u64 {
    let diff = ordered_f64(a_bits) - ordered_f64(b_bits);
    let abs = diff.unsigned_abs();
    if abs > u64::MAX as u128 {
        u64::MAX
    } else {
        abs as u64
    }
}

/// 2 つの有限 `f32` ビット列の IEEE 754 ULP 距離を算出します。
pub const fn f32_ulp_distance(a_bits: u32, b_bits: u32) -> u64 {
    (ordered_f32(a_bits) - ordered_f32(b_bits)).unsigned_abs()
}

/// 2 段階 ULP 検証を実行します。
pub fn evaluate_ulp_case(
    spec: UlpSpec,
    resp: &FourEnvResponses,
) -> Result<UlpMeasurement, (UlpMeasurement, String)> {
    let orig_res = match resp.original.as_ref() {
        Some(r) => r,
        None => {
            return Err((
                UlpMeasurement::empty(spec.category, false),
                String::from("Original (.NET 11) 応答が欠落しています"),
            ));
        }
    };

    let o = require_ok("csharp", orig_res, spec.category)?;
    let w = require_ok("dotrs-win", &resp.win, spec.category)?;
    let g = require_ok("dotrs-glibc", &resp.glibc, spec.category)?;
    let m = require_ok("dotrs-musl", &resp.musl, spec.category)?;

    match spec.layout {
        PayloadLayout::RawExact => {
            evaluate_raw_exact(spec, &o.payload, &w.payload, &g.payload, &m.payload)
        }
        PayloadLayout::F64(count) => {
            evaluate_f64_vec(spec, count, &o.payload, &w.payload, &g.payload, &m.payload)
        }
        PayloadLayout::F32(count) => {
            evaluate_f32_vec(spec, count, &o.payload, &w.payload, &g.payload, &m.payload)
        }
        PayloadLayout::OptionF32(count) => {
            evaluate_option_f32(spec, count, &o.payload, &w.payload, &g.payload, &m.payload)
        }
    }
}

fn require_ok<'a>(
    env: &str,
    res: &'a Result<RpcOutcome, String>,
    category: UlpCategory,
) -> Result<&'a RpcOutcome, (UlpMeasurement, String)> {
    match res {
        Ok(out) if out.status == RpcStatus::Ok => Ok(out),
        Ok(out) => {
            let detail = String::from_utf8_lossy(&out.payload);
            Err((
                UlpMeasurement::empty(category, false),
                format!(
                    "[{env}] Status=0 (Ok) を期待しましたが {:?} でした: {detail}",
                    out.status
                ),
            ))
        }
        Err(e) => Err((
            UlpMeasurement::empty(category, false),
            format!("[{env}] 通信エラー: {e}"),
        )),
    }
}

fn evaluate_raw_exact(
    spec: UlpSpec,
    o: &[u8],
    w: &[u8],
    g: &[u8],
    m: &[u8],
) -> Result<UlpMeasurement, (UlpMeasurement, String)> {
    // 第 1 段階: dotrs 3 環境間の完全一致
    if w != g || w != m {
        return Err((
            UlpMeasurement::empty(spec.category, false),
            format!(
                "dotrs 3 環境間不一致 (RawExact): win={}, glibc={}, musl={}",
                format_hex_preview(w),
                format_hex_preview(g),
                format_hex_preview(m)
            ),
        ));
    }

    // 第 2 段階: 対 .NET 11 完全一致
    if w != o {
        let diff_pos = first_diff_offset(w, o);
        return Err((
            UlpMeasurement::empty(spec.category, true),
            format!(
                "対 .NET 11 バイト不一致 (first_diff_byte={diff_pos}, max_ulp=0): csharp={}, win={}, glibc={}, musl={}",
                format_hex_preview(o),
                format_hex_preview(w),
                format_hex_preview(g),
                format_hex_preview(m)
            ),
        ));
    }

    Ok(UlpMeasurement::empty(spec.category, true))
}

fn evaluate_f64_vec(
    spec: UlpSpec,
    count: usize,
    o_raw: &[u8],
    w_raw: &[u8],
    g_raw: &[u8],
    m_raw: &[u8],
) -> Result<UlpMeasurement, (UlpMeasurement, String)> {
    let o_vals = decode_f64_slice("csharp", o_raw, count, spec.category)?;
    let w_vals = decode_f64_slice("dotrs-win", w_raw, count, spec.category)?;
    let g_vals = decode_f64_slice("dotrs-glibc", g_raw, count, spec.category)?;
    let m_vals = decode_f64_slice("dotrs-musl", m_raw, count, spec.category)?;

    let mut meas = UlpMeasurement::empty(spec.category, true);

    for i in 0..count {
        let ob = o_vals.get(i).copied().unwrap_or(0);
        let wb = w_vals.get(i).copied().unwrap_or(0);
        let gb = g_vals.get(i).copied().unwrap_or(0);
        let mb = m_vals.get(i).copied().unwrap_or(0);

        if !f64_bits_deterministic_eq(wb, gb) || !f64_bits_deterministic_eq(wb, mb) {
            meas.dotrs_consistent = false;
            return Err((
                meas,
                format!(
                    "dotrs 3 環境間 0 ULP 不一致 (f64 成分 {i}): {}",
                    format_f64_four_env(ob, wb, gb, mb)
                ),
            ));
        }

        let (ulp, hit_cancel) = match compare_f64_against_orig(spec, ob, wb) {
            Ok(pair) => pair,
            Err((finite_ulp, msg)) => {
                if let Some(u) = finite_ulp {
                    if u > meas.csharp_max_ulp {
                        meas.csharp_max_ulp = u;
                    }
                }
                return Err((
                    meas,
                    format!(
                        "対 .NET 11 精度/仕様不一致 (f64 成分 {i}, 許容={} ULP): {msg} | {}",
                        spec.max_ulp,
                        format_f64_four_env(ob, wb, gb, mb)
                    ),
                ));
            }
        };
        if hit_cancel {
            meas.zero_cancel_hits = meas.zero_cancel_hits.saturating_add(1);
        } else if ulp > meas.csharp_max_ulp {
            meas.csharp_max_ulp = ulp;
        }
    }

    Ok(meas)
}

fn evaluate_f32_vec(
    spec: UlpSpec,
    count: usize,
    o_raw: &[u8],
    w_raw: &[u8],
    g_raw: &[u8],
    m_raw: &[u8],
) -> Result<UlpMeasurement, (UlpMeasurement, String)> {
    let o_vals = decode_f32_slice("csharp", o_raw, count, spec.category)?;
    let w_vals = decode_f32_slice("dotrs-win", w_raw, count, spec.category)?;
    let g_vals = decode_f32_slice("dotrs-glibc", g_raw, count, spec.category)?;
    let m_vals = decode_f32_slice("dotrs-musl", m_raw, count, spec.category)?;

    compare_f32_slices(spec, &o_vals, &w_vals, &g_vals, &m_vals)
}

fn evaluate_option_f32(
    spec: UlpSpec,
    count: usize,
    o_raw: &[u8],
    w_raw: &[u8],
    g_raw: &[u8],
    m_raw: &[u8],
) -> Result<UlpMeasurement, (UlpMeasurement, String)> {
    let (o_has, o_vals) = decode_option_f32("csharp", o_raw, count, spec.category)?;
    let (w_has, w_vals) = decode_option_f32("dotrs-win", w_raw, count, spec.category)?;
    let (g_has, g_vals) = decode_option_f32("dotrs-glibc", g_raw, count, spec.category)?;
    let (m_has, m_vals) = decode_option_f32("dotrs-musl", m_raw, count, spec.category)?;

    if w_has != g_has || w_has != m_has {
        return Err((
            UlpMeasurement::empty(spec.category, false),
            format!("dotrs 3 環境間 Option タグ不一致: win={w_has}, glibc={g_has}, musl={m_has}"),
        ));
    }
    if w_has != o_has {
        return Err((
            UlpMeasurement::empty(spec.category, true),
            format!(
                "対 .NET 11 Option タグ不一致: csharp={o_has}, win={w_has}, glibc={g_has}, musl={m_has}"
            ),
        ));
    }
    if !o_has {
        return Ok(UlpMeasurement::empty(spec.category, true));
    }
    compare_f32_slices(spec, &o_vals, &w_vals, &g_vals, &m_vals)
}

fn compare_f32_slices(
    spec: UlpSpec,
    o_vals: &[u32],
    w_vals: &[u32],
    g_vals: &[u32],
    m_vals: &[u32],
) -> Result<UlpMeasurement, (UlpMeasurement, String)> {
    let count = o_vals.len();
    let mut meas = UlpMeasurement::empty(spec.category, true);

    for i in 0..count {
        let ob = o_vals.get(i).copied().unwrap_or(0);
        let wb = w_vals.get(i).copied().unwrap_or(0);
        let gb = g_vals.get(i).copied().unwrap_or(0);
        let mb = m_vals.get(i).copied().unwrap_or(0);

        if !f32_bits_deterministic_eq(wb, gb) || !f32_bits_deterministic_eq(wb, mb) {
            meas.dotrs_consistent = false;
            return Err((
                meas,
                format!(
                    "dotrs 3 環境間 0 ULP 不一致 (f32 成分 {i}): {}",
                    format_f32_four_env(ob, wb, gb, mb)
                ),
            ));
        }

        let (ulp, hit_cancel) = match compare_f32_against_orig(spec, ob, wb) {
            Ok(pair) => pair,
            Err((finite_ulp, msg)) => {
                if let Some(u) = finite_ulp {
                    if u > meas.csharp_max_ulp {
                        meas.csharp_max_ulp = u;
                    }
                }
                return Err((
                    meas,
                    format!(
                        "対 .NET 11 精度/仕様不一致 (f32 成分 {i}, 許容={} ULP): {msg} | {}",
                        spec.max_ulp,
                        format_f32_four_env(ob, wb, gb, mb)
                    ),
                ));
            }
        };
        if hit_cancel {
            meas.zero_cancel_hits = meas.zero_cancel_hits.saturating_add(1);
        } else if ulp > meas.csharp_max_ulp {
            meas.csharp_max_ulp = ulp;
        }
    }

    Ok(meas)
}

fn f64_bits_deterministic_eq(a: u64, b: u64) -> bool {
    if f64::from_bits(a).is_nan() && f64::from_bits(b).is_nan() {
        true
    } else {
        a == b
    }
}

fn f32_bits_deterministic_eq(a: u32, b: u32) -> bool {
    if f32::from_bits(a).is_nan() && f32::from_bits(b).is_nan() {
        true
    } else {
        a == b
    }
}

fn compare_f64_against_orig(
    spec: UlpSpec,
    o_bits: u64,
    d_bits: u64,
) -> Result<(u64, bool), (Option<u64>, String)> {
    let o_val = f64::from_bits(o_bits);
    let d_val = f64::from_bits(d_bits);

    if o_val.is_nan() && d_val.is_nan() {
        return Ok((0, false));
    }
    if o_val.is_nan() || d_val.is_nan() {
        return Err((None, String::from("NaN の有無が一致しません")));
    }
    if o_val.is_infinite() || d_val.is_infinite() {
        if o_bits == d_bits {
            return Ok((0, false));
        }
        return Err((None, String::from("無限大の有無または符号が一致しません")));
    }

    let sign_diff = ((o_bits ^ d_bits) & (1u64 << 63)) != 0;
    if o_val == 0.0 && d_val == 0.0 {
        if !spec.allow_zero_cancel && sign_diff {
            return Err((
                Some(0),
                String::from("ゼロの符号ビット (+0.0 vs -0.0) が不一致です"),
            ));
        }
        return Ok((0, false));
    }
    if !spec.allow_zero_cancel && (o_val == 0.0 || d_val == 0.0) && sign_diff {
        let ulp = f64_ulp_distance(d_bits, o_bits);
        return Err((
            Some(ulp),
            format!("ゼロ境界の符号ビット不一致 (実測={ulp} ULP)"),
        ));
    }

    let ulp = f64_ulp_distance(d_bits, o_bits);
    if ulp <= spec.max_ulp {
        return Ok((ulp, false));
    }
    let guard = 8.0 * f64::EPSILON;
    if spec.allow_zero_cancel
        && d_val.abs() <= guard
        && o_val.abs() <= guard
        && (d_val - o_val).abs() <= guard
    {
        return Ok((ulp, true));
    }
    Err((
        Some(ulp),
        format!("実測={ulp} ULP が許容上限 {} ULP を超過", spec.max_ulp),
    ))
}

fn compare_f32_against_orig(
    spec: UlpSpec,
    o_bits: u32,
    d_bits: u32,
) -> Result<(u64, bool), (Option<u64>, String)> {
    let o_val = f32::from_bits(o_bits);
    let d_val = f32::from_bits(d_bits);

    if o_val.is_nan() && d_val.is_nan() {
        return Ok((0, false));
    }
    if o_val.is_nan() || d_val.is_nan() {
        return Err((None, String::from("NaN の有無が一致しません")));
    }
    if o_val.is_infinite() || d_val.is_infinite() {
        if o_bits == d_bits {
            return Ok((0, false));
        }
        return Err((None, String::from("無限大の有無または符号が一致しません")));
    }

    let sign_diff = ((o_bits ^ d_bits) & (1u32 << 31)) != 0;
    if o_val == 0.0 && d_val == 0.0 {
        if !spec.allow_zero_cancel && sign_diff {
            return Err((
                Some(0),
                String::from("ゼロの符号ビット (+0.0f vs -0.0f) が不一致です"),
            ));
        }
        return Ok((0, false));
    }
    if !spec.allow_zero_cancel && (o_val == 0.0 || d_val == 0.0) && sign_diff {
        let ulp = f32_ulp_distance(d_bits, o_bits);
        return Err((
            Some(ulp),
            format!("ゼロ境界の符号ビット不一致 (実測={ulp} ULP)"),
        ));
    }

    let ulp = f32_ulp_distance(d_bits, o_bits);
    if ulp <= spec.max_ulp {
        return Ok((ulp, false));
    }
    let guard = 4.0 * f32::EPSILON;
    if spec.allow_zero_cancel
        && d_val.abs() <= guard
        && o_val.abs() <= guard
        && (d_val - o_val).abs() <= guard
    {
        return Ok((ulp, true));
    }
    Err((
        Some(ulp),
        format!("実測={ulp} ULP が許容上限 {} ULP を超過", spec.max_ulp),
    ))
}

fn decode_f64_slice(
    env: &str,
    raw: &[u8],
    count: usize,
    category: UlpCategory,
) -> Result<Vec<u64>, (UlpMeasurement, String)> {
    let mut reader = PayloadReader::new(raw);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let bits = reader.read_u64().map_err(|e| {
            (
                UlpMeasurement::empty(category, false),
                format!("[{env}] f64 ペイロードデコード失敗: {e}"),
            )
        })?;
        out.push(bits);
    }
    reader.ensure_exhausted().map_err(|e| {
        (
            UlpMeasurement::empty(category, false),
            format!("[{env}] f64 ペイロード末尾余剰: {e}"),
        )
    })?;
    Ok(out)
}

fn decode_f32_slice(
    env: &str,
    raw: &[u8],
    count: usize,
    category: UlpCategory,
) -> Result<Vec<u32>, (UlpMeasurement, String)> {
    let mut reader = PayloadReader::new(raw);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let bits = reader.read_u32().map_err(|e| {
            (
                UlpMeasurement::empty(category, false),
                format!("[{env}] f32 ペイロードデコード失敗: {e}"),
            )
        })?;
        out.push(bits);
    }
    reader.ensure_exhausted().map_err(|e| {
        (
            UlpMeasurement::empty(category, false),
            format!("[{env}] f32 ペイロード末尾余剰: {e}"),
        )
    })?;
    Ok(out)
}

fn decode_option_f32(
    env: &str,
    raw: &[u8],
    count: usize,
    category: UlpCategory,
) -> Result<(bool, Vec<u32>), (UlpMeasurement, String)> {
    let mut reader = PayloadReader::new(raw);
    let has_value = reader.read_bool().map_err(|e| {
        (
            UlpMeasurement::empty(category, false),
            format!("[{env}] Option タグデコード失敗: {e}"),
        )
    })?;
    let mut out = Vec::new();
    if has_value {
        out.reserve(count);
        for _ in 0..count {
            let bits = reader.read_u32().map_err(|e| {
                (
                    UlpMeasurement::empty(category, false),
                    format!("[{env}] Option<f32[]> デコード失敗: {e}"),
                )
            })?;
            out.push(bits);
        }
    }
    reader.ensure_exhausted().map_err(|e| {
        (
            UlpMeasurement::empty(category, false),
            format!("[{env}] Option<f32[]> 末尾余剰: {e}"),
        )
    })?;
    Ok((has_value, out))
}

fn format_f64_four_env(ob: u64, wb: u64, gb: u64, mb: u64) -> String {
    let ulp = f64_ulp_distance(wb, ob);
    format!(
        "csharp={:?}(0x{ob:016X}), win={:?}(0x{wb:016X}), glibc={:?}(0x{gb:016X}), musl={:?}(0x{mb:016X}), ulp(win-csharp)={ulp}",
        f64::from_bits(ob),
        f64::from_bits(wb),
        f64::from_bits(gb),
        f64::from_bits(mb)
    )
}

fn format_f32_four_env(ob: u32, wb: u32, gb: u32, mb: u32) -> String {
    let ulp = f32_ulp_distance(wb, ob);
    format!(
        "csharp={:?}(0x{ob:08X}), win={:?}(0x{wb:08X}), glibc={:?}(0x{gb:08X}), musl={:?}(0x{mb:08X}), ulp(win-csharp)={ulp}",
        f32::from_bits(ob),
        f32::from_bits(wb),
        f32::from_bits(gb),
        f32::from_bits(mb)
    )
}

fn format_hex_preview(bytes: &[u8]) -> String {
    let preview_len = bytes.len().min(24);
    let mut hex = String::with_capacity(preview_len.saturating_mul(2));
    for b in bytes.iter().take(preview_len) {
        hex.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > preview_len {
        format!("0x{hex}...({}B)", bytes.len())
    } else {
        format!("0x{hex}({}B)", bytes.len())
    }
}

fn first_diff_offset(a: &[u8], b: &[u8]) -> usize {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a.get(i) != b.get(i) {
            return i;
        }
    }
    min_len
}
