mod part1_bitops_complex;
mod part2_vectors_plane;
mod part3_matrices_quat;
mod part4_biginteger;

use crate::server::HandlerRegistry;

/// ユニット `conf-19`（`System.Numerics` 全 10 型）の全ハンドラを登録します。
pub fn register(reg: &mut HandlerRegistry) {
    part1_bitops_complex::register(reg);
    part2_vectors_plane::register(reg);
    part3_matrices_quat::register(reg);
    part4_biginteger::register(reg);
}
