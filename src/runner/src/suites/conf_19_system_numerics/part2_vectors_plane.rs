use alloc::format;

use super::{NS, write_f32_slice};
use crate::engine::SuiteRegistry;
use crate::ulp::{PayloadLayout, UlpCategory, UlpSpec};

const fn vec_spec(count: usize) -> UlpSpec {
    UlpSpec {
        category: UlpCategory::NumericsVectorsPlane,
        layout: PayloadLayout::F32(count),
        max_ulp: 4,
        allow_zero_cancel: true,
    }
}

pub fn register(reg: &mut SuiteRegistry) {
    let m32: [f32; 6] = [1.5, -0.5, 0.75, 2.0, 10.0, -3.5];
    let m44: [f32; 16] = [
        2.0, 0.25, -0.5, 0.0, -0.25, 1.5, 0.75, 0.0, 0.5, -0.5, 3.0, 0.0, 4.0, -5.0, 6.0, 1.0,
    ];
    let q: [f32; 4] = [0.25, -0.5, 0.5, 0.661_437_8];

    register_vec2(reg, &m32, &m44, &q);
    register_vec3(reg, &m44, &q);
    register_vec4(reg, &m44, &q);
    register_plane(reg, &m44, &q);
}

fn register_vec2(reg: &mut SuiteRegistry, m32: &[f32; 6], m44: &[f32; 16], q: &[f32; 4]) {
    let a = [3.0_f32, -4.0];
    let b = [-1.5_f32, 2.5];
    let c = [2.0_f32, 1.0];
    let s = 0.35_f32;
    let ops: &[(&str, u8, usize)] = &[
        ("add", 0, 2),
        ("sub", 1, 2),
        ("mul", 2, 2),
        ("div", 3, 2),
        ("mul_scalar", 4, 2),
        ("div_scalar", 5, 2),
        ("neg", 6, 2),
        ("dot", 7, 1),
        ("distance", 8, 1),
        ("distance_sq", 9, 1),
        ("length", 10, 1),
        ("length_sq", 11, 1),
        ("normalize", 12, 2),
        ("reflect", 13, 2),
        ("min", 14, 2),
        ("max", 15, 2),
        ("clamp", 16, 2),
        ("lerp", 17, 2),
        ("abs", 18, 2),
        ("sqrt", 19, 2),
        ("fma", 20, 2),
        ("madd_est", 21, 2),
    ];
    for &(name, op, out_len) in ops {
        let va = if op == 19 { [4.0_f32, 9.0] } else { a };
        let vb = if op == 16 { [-2.0_f32, -5.0] } else { b };
        let vc = if op == 16 { [2.0_f32, 0.0] } else { c };
        reg.add_ulp(
            NS,
            "System.Numerics.Vector2.Ops",
            name,
            vec_spec(out_len),
            format!("Vector2 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &va);
                write_f32_slice(w, &vb);
                write_f32_slice(w, &vc);
                w.write_u32(s.to_bits());
            },
        );
    }

    for &(name, op) in &[
        ("transform_m32", 0u8),
        ("transform_normal_m32", 1),
        ("transform_m44", 2),
        ("transform_normal_m44", 3),
        ("transform_quat", 4),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.Vector2.Transform",
            name,
            vec_spec(2),
            format!("Vector2 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &a);
                match op {
                    0 | 1 => write_f32_slice(w, m32),
                    2 | 3 => write_f32_slice(w, m44),
                    _ => write_f32_slice(w, q),
                }
            },
        );
    }
}

fn register_vec3(reg: &mut SuiteRegistry, m44: &[f32; 16], q: &[f32; 4]) {
    let a = [1.0_f32, -2.0, 3.0];
    let b = [4.0_f32, 0.5, -2.0];
    let c = [-1.0_f32, 2.0, 1.5];
    let s = 0.6_f32;
    let ops: &[(&str, u8, usize)] = &[
        ("add", 0, 3),
        ("sub", 1, 3),
        ("mul", 2, 3),
        ("div", 3, 3),
        ("mul_scalar", 4, 3),
        ("div_scalar", 5, 3),
        ("neg", 6, 3),
        ("dot", 7, 1),
        ("cross", 8, 3),
        ("distance", 9, 1),
        ("distance_sq", 10, 1),
        ("length", 11, 1),
        ("length_sq", 12, 1),
        ("normalize", 13, 3),
        ("reflect", 14, 3),
        ("min", 15, 3),
        ("max", 16, 3),
        ("clamp", 17, 3),
        ("lerp", 18, 3),
        ("abs", 19, 3),
        ("sqrt", 20, 3),
        ("fma", 21, 3),
        ("madd_est", 22, 3),
    ];
    for &(name, op, out_len) in ops {
        let va = if op == 20 { [4.0_f32, 9.0, 16.0] } else { a };
        let vb = if op == 17 { [-2.0_f32, -1.0, 0.0] } else { b };
        let vc = if op == 17 { [0.5_f32, 1.0, 5.0] } else { c };
        reg.add_ulp(
            NS,
            "System.Numerics.Vector3.Ops",
            name,
            vec_spec(out_len),
            format!("Vector3 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &va);
                write_f32_slice(w, &vb);
                write_f32_slice(w, &vc);
                w.write_u32(s.to_bits());
            },
        );
    }

    for &(name, op) in &[
        ("transform_m44", 0u8),
        ("transform_normal_m44", 1),
        ("transform_quat", 2),
    ] {
        reg.add_ulp(
            NS,
            "System.Numerics.Vector3.Transform",
            name,
            vec_spec(3),
            format!("Vector3 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &a);
                if op == 2 {
                    write_f32_slice(w, q);
                } else {
                    write_f32_slice(w, m44);
                }
            },
        );
    }
}

fn register_vec4(reg: &mut SuiteRegistry, m44: &[f32; 16], q: &[f32; 4]) {
    let a = [1.0_f32, -2.0, 3.0, -4.0];
    let b = [0.5_f32, 1.5, -2.5, 2.0];
    let c = [-0.5_f32, 0.5, 1.0, -1.0];
    let s = 0.25_f32;
    let ops: &[(&str, u8, usize)] = &[
        ("add", 0, 4),
        ("sub", 1, 4),
        ("mul", 2, 4),
        ("div", 3, 4),
        ("mul_scalar", 4, 4),
        ("div_scalar", 5, 4),
        ("neg", 6, 4),
        ("dot", 7, 1),
        ("distance", 8, 1),
        ("distance_sq", 9, 1),
        ("length", 10, 1),
        ("length_sq", 11, 1),
        ("normalize", 12, 4),
        ("min", 13, 4),
        ("max", 14, 4),
        ("clamp", 15, 4),
        ("lerp", 16, 4),
        ("abs", 17, 4),
        ("sqrt", 18, 4),
        ("fma", 19, 4),
        ("madd_est", 20, 4),
    ];
    for &(name, op, out_len) in ops {
        let va = if op == 18 {
            [1.0_f32, 4.0, 9.0, 16.0]
        } else {
            a
        };
        let vb = if op == 15 {
            [0.0_f32, -1.0, 0.0, -5.0]
        } else {
            b
        };
        let vc = if op == 15 {
            [2.0_f32, 1.0, 2.0, -2.0]
        } else {
            c
        };
        reg.add_ulp(
            NS,
            "System.Numerics.Vector4.Ops",
            name,
            vec_spec(out_len),
            format!("Vector4 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &va);
                write_f32_slice(w, &vb);
                write_f32_slice(w, &vc);
                w.write_u32(s.to_bits());
            },
        );
    }

    for &(name, op) in &[("transform_m44", 0u8), ("transform_quat", 1)] {
        reg.add_ulp(
            NS,
            "System.Numerics.Vector4.Transform",
            name,
            vec_spec(4),
            format!("Vector4 {name}"),
            |w| {
                w.write_u8(op);
                write_f32_slice(w, &a);
                if op == 1 {
                    write_f32_slice(w, q);
                } else {
                    write_f32_slice(w, m44);
                }
            },
        );
    }
}

fn register_plane(reg: &mut SuiteRegistry, m44: &[f32; 16], q: &[f32; 4]) {
    let p_unnorm = [2.0_f32, -3.0, 6.0, -14.0];
    let p_norm = [0.6_f32, 0.8, 0.0, -2.5];

    reg.add_ulp(
        NS,
        "System.Numerics.Plane.Ops",
        "create_from_vertices",
        vec_spec(4),
        "Plane::create_from_vertices",
        |w| {
            w.write_u8(0);
            write_f32_slice(w, &[1.0, 0.0, 0.0]);
            write_f32_slice(w, &[0.0, 2.0, 0.0]);
            write_f32_slice(w, &[0.0, 0.0, 3.0]);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Plane.Ops",
        "normalize",
        vec_spec(4),
        "Plane::normalize",
        |w| {
            w.write_u8(1);
            write_f32_slice(w, &p_unnorm);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Plane.Ops",
        "dots",
        vec_spec(3),
        "Plane::dot / dot_coordinate / dot_normal",
        |w| {
            w.write_u8(2);
            write_f32_slice(w, &p_norm);
            write_f32_slice(w, &[2.0, -1.0, 4.0, 0.5]);
            write_f32_slice(w, &[2.0, -1.0, 4.0]);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Plane.Ops",
        "transform_mat4x4",
        vec_spec(4),
        "Plane::transform_mat4x4",
        |w| {
            w.write_u8(3);
            write_f32_slice(w, &p_norm);
            write_f32_slice(w, m44);
        },
    );
    reg.add_ulp(
        NS,
        "System.Numerics.Plane.Ops",
        "transform_quat",
        vec_spec(4),
        "Plane::transform_quat",
        |w| {
            w.write_u8(4);
            write_f32_slice(w, &p_norm);
            write_f32_slice(w, q);
        },
    );
}
