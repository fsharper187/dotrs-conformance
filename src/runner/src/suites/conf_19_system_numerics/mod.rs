mod part1_bitops_complex;
mod part2_vectors_plane;
mod part3_matrices_quat;
mod part4_biginteger;

use crate::engine::SuiteRegistry;
use dotrs_conformance_shared::PayloadWriter;

pub const NS: &str = "System.Numerics";

/// ユニット `conf-19`（`System.Numerics` 全 10 型）の適合テスト群を登録します。
pub fn register(reg: &mut SuiteRegistry) {
    part1_bitops_complex::register(reg);
    part2_vectors_plane::register(reg);
    part3_matrices_quat::register(reg);
    part4_biginteger::register(reg);
}

pub(super) fn write_f32_slice(w: &mut PayloadWriter, vals: &[f32]) {
    for &v in vals {
        w.write_u32(v.to_bits());
    }
}
