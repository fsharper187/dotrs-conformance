use alloc::format;

use super::{NS, write_f32_slice};
use crate::engine::{CompareMode, SuiteRegistry};
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec};

const fn mat_spec(count: usize) -> UlpSpec {
    UlpSpec {
        category: UlpCategory::NumericsMatricesQuat,
        layout: PayloadLayout::F32(count),
        max_ulp: 4,
        allow_zero_cancel: true,
    }
}

const fn opt_mat_spec(count: usize) -> UlpSpec {
    UlpSpec {
        category: UlpCategory::NumericsMatricesQuat,
        layout: PayloadLayout::OptionF32(count),
        max_ulp: 4,
        allow_zero_cancel: true,
    }
}

pub fn register(reg: &mut SuiteRegistry) {
    register_mat3x2(reg);
    register_mat4x4_core(reg);
    register_mat4x4_builders(reg);
    register_quaternion(reg);
}

fn register_mat3x2(reg: &mut SuiteRegistry) {
    let a = [2.0_f32, 0.5, -0.25, 1.5, 10.0, -4.0];
    let b = [0.75_f32, -1.0, 0.5, 2.0, -3.0, 7.0];
    let singular = [1.0_f32, 2.0, 2.0, 4.0, 5.0, 6.0];
    let s = 0.4_f32;

    for &(name, op, spec) in &[
        ("mul", 0u8, mat_spec(6)),
        ("add", 1, mat_spec(6)),
        ("sub", 2, mat_spec(6)),
        ("neg", 3, mat_spec(6)),
        ("mul_scalar", 4, mat_spec(6)),
        ("lerp", 5, mat_spec(6)),
        ("det", 6, mat_spec(1)),
        ("invert_ok", 7, opt_mat_spec(6)),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.Matrix3x2.Core",
            name,
            spec,
            format!("Matrix3x2 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &a);
                write_f32_slice(w, &b);
                w.write_u32(s.to_bits());
            },
        );
    }
    reg.add_ulp(
        NS,
        "System.Numerics.Matrix3x2.Core",
        "invert_singular",
        opt_mat_spec(6),
        "Matrix3x2 invert (singular -> None)",
        |w| {
            w.write_u8(7);
            write_f32_slice(w, &singular);
            write_f32_slice(w, &b);
            w.write_u32(0);
        },
    );

    let center = [2.0_f32, -3.0];
    for &(name, op, x, y) in &[
        ("translation", 0u8, 5.0_f32, -7.0_f32),
        ("scale", 1, 2.5, 3.5),
        ("scale_center", 2, 2.5, 3.5),
        ("skew", 3, 0.3, -0.2),
        ("skew_center", 4, 0.3, -0.2),
        ("rotation", 5, 0.75, 0.0),
        ("rotation_center", 6, 0.75, 0.0),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.Matrix3x2.Create",
            name,
            mat_spec(6),
            format!("Matrix3x2 create {name}"),
            |w| {
                w.write_u8(op);
                w.write_u32(x.to_bits());
                w.write_u32(y.to_bits());
                write_f32_slice(w, &center);
            },
        );
    }
}

fn register_mat4x4_core(reg: &mut SuiteRegistry) {
    let a = [
        2.0_f32, 0.25, -0.5, 0.0, -0.25, 1.5, 0.75, 0.0, 0.5, -0.5, 3.0, 0.0, 4.0, -5.0, 6.0, 1.0,
    ];
    let b = [
        1.0_f32, 0.5, 0.0, 0.25, -0.5, 2.0, 0.25, 0.0, 0.0, -0.25, 1.5, 0.5, 1.0, 2.0, -3.0, 1.0,
    ];
    let singular = [
        1.0_f32, 2.0, 3.0, 0.0, 2.0, 4.0, 6.0, 0.0, 3.0, 6.0, 9.0, 0.0, 1.0, 2.0, 3.0, 1.0,
    ];
    let trs_ok = [
        1.6_f32, 1.2, 0.0, 0.0, -1.8, 2.4, 0.0, 0.0, 0.0, 0.0, 4.0, 0.0, 7.0, -8.0, 9.0, 1.0,
    ];
    let q = [0.25_f32, -0.5, 0.5, 0.661_437_8];
    let s = 0.3_f32;

    for &(name, op, spec) in &[
        ("mul", 0u8, mat_spec(16)),
        ("add", 1, mat_spec(16)),
        ("sub", 2, mat_spec(16)),
        ("neg", 3, mat_spec(16)),
        ("mul_scalar", 4, mat_spec(16)),
        ("transpose", 5, mat_spec(16)),
        ("transform_quat", 6, mat_spec(16)),
        ("lerp", 7, mat_spec(16)),
        ("det", 8, mat_spec(1)),
        ("invert_ok", 9, opt_mat_spec(16)),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.Matrix4x4.Core",
            name,
            spec,
            format!("Matrix4x4 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &a);
                write_f32_slice(w, &b);
                write_f32_slice(w, &q);
                w.write_u32(s.to_bits());
            },
        );
    }
    reg.add_ulp(
        NS,
        "System.Numerics.Matrix4x4.Core",
        "invert_singular",
        opt_mat_spec(16),
        "Matrix4x4 invert (singular -> None)",
        |w| {
            w.write_u8(9);
            write_f32_slice(w, &singular);
            write_f32_slice(w, &b);
            write_f32_slice(w, &q);
            w.write_u32(0);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Matrix4x4.Core",
        "decompose_ok",
        opt_mat_spec(10),
        "Matrix4x4 decompose (valid TRS)",
        |w| {
            w.write_u8(10);
            write_f32_slice(w, &trs_ok);
            write_f32_slice(w, &b);
            write_f32_slice(w, &q);
            w.write_u32(0);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Matrix4x4.Core",
        "decompose_fail_zero_scale",
        opt_mat_spec(10),
        "Matrix4x4 decompose (zero scale row -> None)",
        |w| {
            let zero_row = [
                0.0_f32, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 2.0, 3.0, 1.0,
            ];
            w.write_u8(10);
            write_f32_slice(w, &zero_row);
            write_f32_slice(w, &b);
            write_f32_slice(w, &q);
            w.write_u32(0);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Matrix4x4.Core",
        "decompose_fail_all_zero_scale",
        opt_mat_spec(10),
        "Matrix4x4 decompose (all zero scale rows -> None)",
        |w| {
            let all_zero_scale = [
                0.0_f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 2.0, 3.0, 1.0,
            ];
            w.write_u8(10);
            write_f32_slice(w, &all_zero_scale);
            write_f32_slice(w, &b);
            write_f32_slice(w, &q);
            w.write_u32(0);
        },
    );
}

fn register_mat4x4_builders(reg: &mut SuiteRegistry) {
    let v1 = [1.0_f32, 2.0, 3.0];
    let v2 = [0.0_f32, 0.0, -1.0];
    let v3 = [0.0_f32, 1.0, 0.0];
    let v4 = [0.0_f32, 0.0, -1.0];
    let v5 = [1.0_f32, 0.0, 0.0];
    let q = [0.25_f32, -0.5, 0.5, 0.661_437_8];
    let plane = [0.0_f32, 1.0, 0.0, -2.0];
    let angle = 0.65_f32;
    let axis = [0.6_f32, 0.8, 0.0];

    for &(name, op) in &[
        ("translation", 0u8),
        ("scale", 1),
        ("scale_center", 2),
        ("rot_x", 3),
        ("rot_x_center", 4),
        ("rot_y", 5),
        ("rot_y_center", 6),
        ("rot_z", 7),
        ("rot_z_center", 8),
        ("axis_angle", 9),
        ("yaw_pitch_roll", 10),
        ("from_quat", 11),
        ("world", 12),
        ("billboard", 13),
        ("constrained_billboard", 14),
        ("shadow", 15),
        ("reflection", 16),
    ] {
        let pv1 = if op == 9 {
            axis
        } else if op == 10 {
            [0.3, -0.4, 0.5]
        } else if op == 15 {
            [0.0, -1.0, 0.5]
        } else {
            v1
        };
        let pv2 = if op == 13 || op == 14 {
            [4.0, 1.0, 6.0]
        } else if op == 2 || op == 4 || op == 6 || op == 8 {
            [1.0, -2.0, 0.5]
        } else {
            v2
        };
        let pv3 = if op == 14 { [0.0, 1.0, 0.0] } else { v3 };
        reg.add_ulp(
            NS,
            "System.Numerics.Matrix4x4.CreateBasic",
            name,
            mat_spec(16),
            format!("Matrix4x4 create_{name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &pv1);
                write_f32_slice(w, &pv2);
                write_f32_slice(w, &pv3);
                write_f32_slice(w, &v4);
                write_f32_slice(w, &v5);
                write_f32_slice(w, &q);
                write_f32_slice(w, &plane);
                w.write_u32(angle.to_bits());
            },
        );
    }

    // View & Projection (RH / LH 両方)
    let eye = [0.0_f32, 3.0, 10.0];
    let target = [0.0_f32, 0.0, 0.0];
    let up = [0.0_f32, 1.0, 0.0];
    let dir = [0.0_f32, -0.3, -0.95];
    let view_proj_cases: &[(&str, u8, [f32; 6])] = &[
        ("look_at_rh", 0, [0.0; 6]),
        ("look_at_lh", 1, [0.0; 6]),
        ("look_to_rh", 2, [0.0; 6]),
        ("look_to_lh", 3, [0.0; 6]),
        ("persp_fov_rh", 4, [1.0, 16.0 / 9.0, 0.1, 100.0, 0.0, 0.0]),
        ("persp_fov_lh", 5, [1.0, 16.0 / 9.0, 0.1, 100.0, 0.0, 0.0]),
        ("persp_rh", 6, [8.0, 6.0, 0.5, 50.0, 0.0, 0.0]),
        ("persp_lh", 7, [8.0, 6.0, 0.5, 50.0, 0.0, 0.0]),
        ("persp_off_rh", 8, [-2.0, 4.0, -3.0, 5.0, 1.0, 100.0]),
        ("persp_off_lh", 9, [-2.0, 4.0, -3.0, 5.0, 1.0, 100.0]),
        ("ortho_rh", 10, [10.0, 8.0, 0.1, 100.0, 0.0, 0.0]),
        ("ortho_lh", 11, [10.0, 8.0, 0.1, 100.0, 0.0, 0.0]),
        ("ortho_off_rh", 12, [-5.0, 7.0, -4.0, 6.0, 0.5, 50.0]),
        ("ortho_off_lh", 13, [-5.0, 7.0, -4.0, 6.0, 0.5, 50.0]),
    ];
    for &(name, op, params) in view_proj_cases {
        let vt = if op == 2 || op == 3 { dir } else { target };
        reg.add_ulp(
            NS,
            "System.Numerics.Matrix4x4.CreateViewProj",
            name,
            mat_spec(16),
            format!("Matrix4x4 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &eye);
                write_f32_slice(w, &vt);
                write_f32_slice(w, &up);
                write_f32_slice(w, &params);
            },
        );
    }

    // 範囲外引数 Error 突合
    let err_cases: &[(&str, u8, [f32; 6])] = &[
        ("persp_fov_zero", 4, [0.0, 1.5, 0.1, 10.0, 0.0, 0.0]),
        (
            "persp_fov_pi",
            4,
            [core::f32::consts::PI, 1.5, 0.1, 10.0, 0.0, 0.0],
        ),
        ("persp_fov_near_ge_far", 5, [1.0, 1.5, 10.0, 10.0, 0.0, 0.0]),
        ("persp_near_neg", 6, [4.0, 3.0, -1.0, 10.0, 0.0, 0.0]),
        ("persp_off_near_ge_far", 8, [-1.0, 1.0, -1.0, 1.0, 5.0, 2.0]),
    ];
    for &(name, op, params) in err_cases {
        reg.add(
            NS,
            "System.Numerics.Matrix4x4.CreateViewProj",
            name,
            CompareMode::Error,
            format!("Matrix4x4 error {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &eye);
                write_f32_slice(w, &target);
                write_f32_slice(w, &up);
                write_f32_slice(w, &params);
            },
        );
    }
}

fn register_quaternion(reg: &mut SuiteRegistry) {
    let a = [0.25_f32, -0.5, 0.5, 0.661_437_8];
    let b = [-0.1_f32, 0.3, -0.4, 0.860_232_5];
    let b_tiny = [0.250_01_f32, -0.5, 0.5, 0.661_434];
    let b_opp = [-0.25_f32, 0.5, -0.5, -0.661_437_8];
    let axis = [0.6_f32, 0.8, 0.0];

    for &(name, op, qb, s, out_len) in &[
        ("mul", 0u8, b, 0.0_f32, 4),
        ("div", 1, b, 0.0, 4),
        ("add", 2, b, 0.0, 4),
        ("sub", 3, b, 0.0, 4),
        ("neg", 4, b, 0.0, 4),
        ("conjugate", 5, b, 0.0, 4),
        ("inverse", 6, b, 0.0, 4),
        ("normalize", 7, b, 0.0, 4),
        ("slerp_normal", 8, b, 0.35, 4),
        ("slerp_tiny", 8, b_tiny, 0.5, 4),
        ("slerp_opposite", 8, b_opp, 0.4, 4),
        ("lerp_pos_dot", 9, b, 0.4, 4),
        ("lerp_neg_dot", 9, b_opp, 0.4, 4),
        ("concatenate", 10, b, 0.0, 4),
        ("from_axis_angle", 11, b, 0.8, 4),
        ("from_yaw_pitch_roll", 12, b, 0.0, 4),
        ("dot", 14, b, 0.0, 1),
        ("length", 15, b, 0.0, 1),
        ("length_sq", 16, b, 0.0, 1),
    ] {
        let v = if op == 12 { [0.3_f32, -0.4, 0.5] } else { axis };
        reg.add_ulp(
            NS,
            "System.Numerics.Quaternion.Ops",
            name,
            mat_spec(out_len),
            format!("Quaternion {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &a);
                write_f32_slice(w, &qb);
                write_f32_slice(w, &v);
                w.write_u32(s.to_bits());
            },
        );
    }

    // CreateFromRotationMatrix の全 4 分岐 (trace > 0, m11 最大, m22 最大, m33 最大)
    let rot_matrices: &[(&str, [f32; 16])] = &[
        (
            "from_mat_trace_pos",
            [
                0.866_025_4,
                0.5,
                0.0,
                0.0,
                -0.5,
                0.866_025_4,
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
            ],
        ),
        (
            "from_mat_m11_max",
            [
                1.0,
                0.0,
                0.0,
                0.0,
                0.0,
                -0.99,
                0.141_067_36,
                0.0,
                0.0,
                -0.141_067_36,
                -0.99,
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
            ],
        ),
        (
            "from_mat_m22_max",
            [
                -0.99,
                0.0,
                -0.141_067_36,
                0.0,
                0.0,
                1.0,
                0.0,
                0.0,
                0.141_067_36,
                0.0,
                -0.99,
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
            ],
        ),
        (
            "from_mat_m33_max",
            [
                -0.99,
                0.141_067_36,
                0.0,
                0.0,
                -0.141_067_36,
                -0.99,
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
                0.0,
                0.0,
                0.0,
                0.0,
                1.0,
            ],
        ),
    ];
    for &(name, mat) in rot_matrices {
        reg.add_ulp(
            NS,
            "System.Numerics.Quaternion.Ops",
            name,
            mat_spec(4),
            format!("Quaternion {name}"),
            |w| {
                w.write_u8(13);
                write_f32_slice(w, &a);
                write_f32_slice(w, &b);
                write_f32_slice(w, &axis);
                w.write_u32(0);
                write_f32_slice(w, &mat);
            },
        );
    }
}
