use alloc::format;
use dotrs::System::Numerics::{Matrix3x2, Matrix4x4, Quaternion};

use super::part2_vectors_plane::{
    read_f32_bits, read_mat3x2, read_mat4x4, read_plane, read_quat, read_vec2, read_vec3,
    write_f32_bits, write_vec3,
};
use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Numerics.Matrix3x2.Core", handle_mat3x2_core);
    reg.register("System.Numerics.Matrix3x2.Create", handle_mat3x2_create);
    reg.register("System.Numerics.Matrix4x4.Core", handle_mat4x4_core);
    reg.register(
        "System.Numerics.Matrix4x4.CreateBasic",
        handle_mat4x4_create_basic,
    );
    reg.register(
        "System.Numerics.Matrix4x4.CreateViewProj",
        handle_mat4x4_create_view_proj,
    );
    reg.register("System.Numerics.Quaternion.Ops", handle_quat_ops);
}

fn write_mat3x2(w: &mut PayloadWriter, m: Matrix3x2) {
    for v in m.to_array() {
        write_f32_bits(w, v);
    }
}

fn write_mat4x4(w: &mut PayloadWriter, m: Matrix4x4) {
    for v in m.to_array() {
        write_f32_bits(w, v);
    }
}

fn write_quat(w: &mut PayloadWriter, q: Quaternion) {
    write_f32_bits(w, q.x);
    write_f32_bits(w, q.y);
    write_f32_bits(w, q.z);
    write_f32_bits(w, q.w);
}

fn handle_mat3x2_core(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match read_mat3x2(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match read_mat3x2(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let s = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => RpcOutcome::ok_with(|w| write_mat3x2(w, a * b)),
        1 => RpcOutcome::ok_with(|w| write_mat3x2(w, a + b)),
        2 => RpcOutcome::ok_with(|w| write_mat3x2(w, a - b)),
        3 => RpcOutcome::ok_with(|w| write_mat3x2(w, -a)),
        4 => RpcOutcome::ok_with(|w| write_mat3x2(w, a * s)),
        5 => RpcOutcome::ok_with(|w| write_mat3x2(w, a.lerp(b, s))),
        6 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.get_determinant())),
        7 => RpcOutcome::ok_with(|w| match a.invert() {
            Some(inv) => {
                w.write_bool(true);
                write_mat3x2(w, inv);
            }
            None => w.write_bool(false),
        }),
        _ => RpcOutcome::fatal(&format!("不正な Matrix3x2.Core op です: {op}")),
    }
}

fn handle_mat3x2_create(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let x = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let y = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let c = match read_vec2(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let m = match op {
        0 => Matrix3x2::create_translation_xy(x, y),
        1 => Matrix3x2::create_scale(x, y),
        2 => Matrix3x2::create_scale_center(x, y, c),
        3 => Matrix3x2::create_skew(x, y),
        4 => Matrix3x2::create_skew_center(x, y, c),
        5 => Matrix3x2::create_rotation(x),
        6 => Matrix3x2::create_rotation_center(x, c),
        _ => return RpcOutcome::fatal(&format!("不正な Matrix3x2.Create op です: {op}")),
    };
    RpcOutcome::ok_with(|w| write_mat3x2(w, m))
}

fn handle_mat4x4_core(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match read_mat4x4(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match read_mat4x4(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let q = match read_quat(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let s = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => RpcOutcome::ok_with(|w| write_mat4x4(w, a * b)),
        1 => RpcOutcome::ok_with(|w| write_mat4x4(w, a + b)),
        2 => RpcOutcome::ok_with(|w| write_mat4x4(w, a - b)),
        3 => RpcOutcome::ok_with(|w| write_mat4x4(w, -a)),
        4 => RpcOutcome::ok_with(|w| write_mat4x4(w, a * s)),
        5 => RpcOutcome::ok_with(|w| write_mat4x4(w, a.transpose())),
        6 => RpcOutcome::ok_with(|w| write_mat4x4(w, Matrix4x4::transform(a, q))),
        7 => RpcOutcome::ok_with(|w| write_mat4x4(w, a.lerp(b, s))),
        8 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.get_determinant())),
        9 => RpcOutcome::ok_with(|w| match a.invert() {
            Some(inv) => {
                w.write_bool(true);
                write_mat4x4(w, inv);
            }
            None => w.write_bool(false),
        }),
        10 => RpcOutcome::ok_with(|w| match a.decompose() {
            Some((sc, rot, tr)) => {
                w.write_bool(true);
                write_vec3(w, sc);
                write_quat(w, rot);
                write_vec3(w, tr);
            }
            None => w.write_bool(false),
        }),
        _ => RpcOutcome::fatal(&format!("不正な Matrix4x4.Core op です: {op}")),
    }
}

fn handle_mat4x4_create_basic(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v1 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v2 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v3 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v4 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v5 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let q = match read_quat(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p = match read_plane(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let f1 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let m = match op {
        0 => Matrix4x4::create_translation(v1),
        1 => Matrix4x4::create_scale_vec(v1),
        2 => Matrix4x4::create_scale_center(v1.x, v1.y, v1.z, v2),
        3 => Matrix4x4::create_rotation_x(f1),
        4 => Matrix4x4::create_rotation_x_center(f1, v2),
        5 => Matrix4x4::create_rotation_y(f1),
        6 => Matrix4x4::create_rotation_y_center(f1, v2),
        7 => Matrix4x4::create_rotation_z(f1),
        8 => Matrix4x4::create_rotation_z_center(f1, v2),
        9 => Matrix4x4::create_from_axis_angle(v1, f1),
        10 => Matrix4x4::create_from_yaw_pitch_roll(v1.x, v1.y, v1.z),
        11 => Matrix4x4::create_from_quaternion(q),
        12 => Matrix4x4::create_world(v1, v2, v3),
        13 => Matrix4x4::create_billboard(v1, v2, v3, v4),
        14 => Matrix4x4::create_constrained_billboard(v1, v2, v3, v4, v5),
        15 => Matrix4x4::create_shadow(v1, p),
        16 => Matrix4x4::create_reflection(p),
        _ => return RpcOutcome::fatal(&format!("不正な Matrix4x4.CreateBasic op です: {op}")),
    };
    RpcOutcome::ok_with(|w| write_mat4x4(w, m))
}

fn handle_mat4x4_create_view_proj(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v1 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v2 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v3 = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p1 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p2 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p3 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p4 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p5 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let p6 = match read_f32_bits(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    let res = match op {
        0 => Ok(Matrix4x4::create_look_at(v1, v2, v3)),
        1 => Ok(Matrix4x4::create_look_at_left_handed(v1, v2, v3)),
        2 => Ok(Matrix4x4::create_look_to(v1, v2, v3)),
        3 => Ok(Matrix4x4::create_look_to_left_handed(v1, v2, v3)),
        4 => Matrix4x4::create_perspective_field_of_view(p1, p2, p3, p4),
        5 => Matrix4x4::create_perspective_field_of_view_left_handed(p1, p2, p3, p4),
        6 => Matrix4x4::create_perspective(p1, p2, p3, p4),
        7 => Matrix4x4::create_perspective_left_handed(p1, p2, p3, p4),
        8 => Matrix4x4::create_perspective_off_center(p1, p2, p3, p4, p5, p6),
        9 => Matrix4x4::create_perspective_off_center_left_handed(p1, p2, p3, p4, p5, p6),
        10 => Matrix4x4::create_orthographic(p1, p2, p3, p4),
        11 => Matrix4x4::create_orthographic_left_handed(p1, p2, p3, p4),
        12 => Matrix4x4::create_orthographic_off_center(p1, p2, p3, p4, p5, p6),
        13 => Matrix4x4::create_orthographic_off_center_left_handed(p1, p2, p3, p4, p5, p6),
        _ => return RpcOutcome::fatal(&format!("不正な Matrix4x4.CreateViewProj op です: {op}")),
    };
    match res {
        Ok(m) => RpcOutcome::ok_with(|w| write_mat4x4(w, m)),
        Err(err) => RpcOutcome::expected_error(err.message()),
    }
}

fn handle_quat_ops(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match read_quat(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match read_quat(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v = match read_vec3(r) {
        Ok(val) => val,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let s = match read_f32_bits(r) {
        Ok(val) => val,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if op == 13 {
        let m = match read_mat4x4(r) {
            Ok(val) => val,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        if let Err(e) = r.ensure_exhausted() {
            return RpcOutcome::fatal(&e);
        }
        return RpcOutcome::ok_with(|w| write_quat(w, Quaternion::create_from_rotation_matrix(m)));
    }
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }

    match op {
        0 => RpcOutcome::ok_with(|w| write_quat(w, a * b)),
        1 => RpcOutcome::ok_with(|w| write_quat(w, a / b)),
        2 => RpcOutcome::ok_with(|w| write_quat(w, a + b)),
        3 => RpcOutcome::ok_with(|w| write_quat(w, a - b)),
        4 => RpcOutcome::ok_with(|w| write_quat(w, -a)),
        5 => RpcOutcome::ok_with(|w| write_quat(w, a.conjugate())),
        6 => RpcOutcome::ok_with(|w| write_quat(w, a.inverse())),
        7 => RpcOutcome::ok_with(|w| write_quat(w, a.normalize())),
        8 => RpcOutcome::ok_with(|w| write_quat(w, Quaternion::slerp(a, b, s))),
        9 => RpcOutcome::ok_with(|w| write_quat(w, Quaternion::lerp(a, b, s))),
        10 => RpcOutcome::ok_with(|w| write_quat(w, Quaternion::concatenate(a, b))),
        11 => RpcOutcome::ok_with(|w| write_quat(w, Quaternion::create_from_axis_angle(v, s))),
        12 => RpcOutcome::ok_with(|w| {
            write_quat(w, Quaternion::create_from_yaw_pitch_roll(v.x, v.y, v.z))
        }),
        14 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.dot(b))),
        15 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length())),
        16 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length_squared())),
        _ => RpcOutcome::fatal(&format!("不正な Quaternion.Ops op です: {op}")),
    }
}
