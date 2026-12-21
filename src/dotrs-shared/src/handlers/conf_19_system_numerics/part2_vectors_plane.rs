use alloc::format;
use alloc::string::String;
use dotrs::System::Numerics::{Matrix3x2, Matrix4x4, Plane, Quaternion, Vector2, Vector3, Vector4};

use crate::protocol::{PayloadReader, PayloadWriter, RpcOutcome};
use crate::server::HandlerRegistry;

pub fn register(reg: &mut HandlerRegistry) {
    reg.register("System.Numerics.Vector2.Ops", handle_vec2_ops);
    reg.register("System.Numerics.Vector2.Transform", handle_vec2_transform);
    reg.register("System.Numerics.Vector3.Ops", handle_vec3_ops);
    reg.register("System.Numerics.Vector3.Transform", handle_vec3_transform);
    reg.register("System.Numerics.Vector4.Ops", handle_vec4_ops);
    reg.register("System.Numerics.Vector4.Transform", handle_vec4_transform);
    reg.register("System.Numerics.Plane.Ops", handle_plane_ops);
}

pub(super) fn read_f32_bits(r: &mut PayloadReader<'_>) -> Result<f32, String> {
    r.read_u32().map(f32::from_bits)
}

pub(super) fn write_f32_bits(w: &mut PayloadWriter, v: f32) {
    w.write_u32(v.to_bits());
}

pub(super) fn read_vec2(r: &mut PayloadReader<'_>) -> Result<Vector2, String> {
    Ok(Vector2::new(read_f32_bits(r)?, read_f32_bits(r)?))
}

pub(super) fn read_vec3(r: &mut PayloadReader<'_>) -> Result<Vector3, String> {
    Ok(Vector3::new(
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
    ))
}

pub(super) fn read_vec4(r: &mut PayloadReader<'_>) -> Result<Vector4, String> {
    Ok(Vector4::new(
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
    ))
}

pub(super) fn read_quat(r: &mut PayloadReader<'_>) -> Result<Quaternion, String> {
    Ok(Quaternion::new(
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
    ))
}

pub(super) fn read_plane(r: &mut PayloadReader<'_>) -> Result<Plane, String> {
    Ok(Plane::from_xyzd(
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
    ))
}

pub(super) fn read_mat3x2(r: &mut PayloadReader<'_>) -> Result<Matrix3x2, String> {
    Ok(Matrix3x2::new(
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
    ))
}

pub(super) fn read_mat4x4(r: &mut PayloadReader<'_>) -> Result<Matrix4x4, String> {
    Ok(Matrix4x4::new(
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
        read_f32_bits(r)?,
    ))
}

pub(super) fn write_vec2(w: &mut PayloadWriter, v: Vector2) {
    write_f32_bits(w, v.x);
    write_f32_bits(w, v.y);
}

pub(super) fn write_vec3(w: &mut PayloadWriter, v: Vector3) {
    write_f32_bits(w, v.x);
    write_f32_bits(w, v.y);
    write_f32_bits(w, v.z);
}

pub(super) fn write_vec4(w: &mut PayloadWriter, v: Vector4) {
    write_f32_bits(w, v.x);
    write_f32_bits(w, v.y);
    write_f32_bits(w, v.z);
    write_f32_bits(w, v.w);
}

pub(super) fn write_plane(w: &mut PayloadWriter, p: Plane) {
    write_vec3(w, p.normal);
    write_f32_bits(w, p.d);
}

fn handle_vec2_ops(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match read_vec2(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match read_vec2(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let c = match read_vec2(r) {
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
        0 => RpcOutcome::ok_with(|w| write_vec2(w, a + b)),
        1 => RpcOutcome::ok_with(|w| write_vec2(w, a - b)),
        2 => RpcOutcome::ok_with(|w| write_vec2(w, a * b)),
        3 => RpcOutcome::ok_with(|w| write_vec2(w, a / b)),
        4 => RpcOutcome::ok_with(|w| write_vec2(w, a * s)),
        5 => RpcOutcome::ok_with(|w| write_vec2(w, a / s)),
        6 => RpcOutcome::ok_with(|w| write_vec2(w, -a)),
        7 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.dot(b))),
        8 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.distance(b))),
        9 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.distance_squared(b))),
        10 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length())),
        11 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length_squared())),
        12 => RpcOutcome::ok_with(|w| write_vec2(w, a.normalize())),
        13 => RpcOutcome::ok_with(|w| write_vec2(w, a.reflect(b))),
        14 => RpcOutcome::ok_with(|w| write_vec2(w, a.min(b))),
        15 => RpcOutcome::ok_with(|w| write_vec2(w, a.max(b))),
        16 => RpcOutcome::ok_with(|w| write_vec2(w, a.clamp(b, c))),
        17 => RpcOutcome::ok_with(|w| write_vec2(w, a.lerp(b, s))),
        18 => RpcOutcome::ok_with(|w| write_vec2(w, a.abs())),
        19 => RpcOutcome::ok_with(|w| write_vec2(w, a.sqrt())),
        20 => RpcOutcome::ok_with(|w| write_vec2(w, Vector2::fma(a, b, c))),
        21 => RpcOutcome::ok_with(|w| write_vec2(w, Vector2::multiply_add_estimate(a, b, c))),
        _ => RpcOutcome::fatal(&format!("不正な Vector2.Ops op です: {op}")),
    }
}

fn handle_vec2_transform(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v = match read_vec2(r) {
        Ok(val) => val,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    match op {
        0 | 1 => {
            let m = match read_mat3x2(r) {
                Ok(val) => val,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            let res = if op == 0 {
                v.transform_mat3x2(m)
            } else {
                v.transform_normal_mat3x2(m)
            };
            RpcOutcome::ok_with(|w| write_vec2(w, res))
        }
        2 | 3 => {
            let m = match read_mat4x4(r) {
                Ok(val) => val,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            let res = if op == 2 {
                v.transform_mat4x4(m)
            } else {
                v.transform_normal_mat4x4(m)
            };
            RpcOutcome::ok_with(|w| write_vec2(w, res))
        }
        4 => {
            let q = match read_quat(r) {
                Ok(val) => val,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_vec2(w, v.transform_quat(q)))
        }
        _ => RpcOutcome::fatal(&format!("不正な Vector2.Transform op です: {op}")),
    }
}

fn handle_vec3_ops(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match read_vec3(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let c = match read_vec3(r) {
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
        0 => RpcOutcome::ok_with(|w| write_vec3(w, a + b)),
        1 => RpcOutcome::ok_with(|w| write_vec3(w, a - b)),
        2 => RpcOutcome::ok_with(|w| write_vec3(w, a * b)),
        3 => RpcOutcome::ok_with(|w| write_vec3(w, a / b)),
        4 => RpcOutcome::ok_with(|w| write_vec3(w, a * s)),
        5 => RpcOutcome::ok_with(|w| write_vec3(w, a / s)),
        6 => RpcOutcome::ok_with(|w| write_vec3(w, -a)),
        7 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.dot(b))),
        8 => RpcOutcome::ok_with(|w| write_vec3(w, a.cross(b))),
        9 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.distance(b))),
        10 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.distance_squared(b))),
        11 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length())),
        12 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length_squared())),
        13 => RpcOutcome::ok_with(|w| write_vec3(w, a.normalize())),
        14 => RpcOutcome::ok_with(|w| write_vec3(w, a.reflect(b))),
        15 => RpcOutcome::ok_with(|w| write_vec3(w, a.min(b))),
        16 => RpcOutcome::ok_with(|w| write_vec3(w, a.max(b))),
        17 => RpcOutcome::ok_with(|w| write_vec3(w, a.clamp(b, c))),
        18 => RpcOutcome::ok_with(|w| write_vec3(w, a.lerp(b, s))),
        19 => RpcOutcome::ok_with(|w| write_vec3(w, a.abs())),
        20 => RpcOutcome::ok_with(|w| write_vec3(w, a.sqrt())),
        21 => RpcOutcome::ok_with(|w| write_vec3(w, Vector3::fma(a, b, c))),
        22 => RpcOutcome::ok_with(|w| write_vec3(w, Vector3::multiply_add_estimate(a, b, c))),
        _ => RpcOutcome::fatal(&format!("不正な Vector3.Ops op です: {op}")),
    }
}

fn handle_vec3_transform(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v = match read_vec3(r) {
        Ok(val) => val,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if op == 2 {
        let q = match read_quat(r) {
            Ok(val) => val,
            Err(e) => return RpcOutcome::fatal(&e),
        };
        if let Err(e) = r.ensure_exhausted() {
            return RpcOutcome::fatal(&e);
        }
        return RpcOutcome::ok_with(|w| write_vec3(w, v.transform_quat(q)));
    }
    let m = match read_mat4x4(r) {
        Ok(val) => val,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    if let Err(e) = r.ensure_exhausted() {
        return RpcOutcome::fatal(&e);
    }
    match op {
        0 => RpcOutcome::ok_with(|w| write_vec3(w, v.transform_mat4x4(m))),
        1 => RpcOutcome::ok_with(|w| write_vec3(w, v.transform_normal_mat4x4(m))),
        _ => RpcOutcome::fatal(&format!("不正な Vector3.Transform op です: {op}")),
    }
}

fn handle_vec4_ops(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let a = match read_vec4(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let b = match read_vec4(r) {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let c = match read_vec4(r) {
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
        0 => RpcOutcome::ok_with(|w| write_vec4(w, a + b)),
        1 => RpcOutcome::ok_with(|w| write_vec4(w, a - b)),
        2 => RpcOutcome::ok_with(|w| write_vec4(w, a * b)),
        3 => RpcOutcome::ok_with(|w| write_vec4(w, a / b)),
        4 => RpcOutcome::ok_with(|w| write_vec4(w, a * s)),
        5 => RpcOutcome::ok_with(|w| write_vec4(w, a / s)),
        6 => RpcOutcome::ok_with(|w| write_vec4(w, -a)),
        7 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.dot(b))),
        8 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.distance(b))),
        9 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.distance_squared(b))),
        10 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length())),
        11 => RpcOutcome::ok_with(|w| write_f32_bits(w, a.length_squared())),
        12 => RpcOutcome::ok_with(|w| write_vec4(w, a.normalize())),
        13 => RpcOutcome::ok_with(|w| write_vec4(w, a.min(b))),
        14 => RpcOutcome::ok_with(|w| write_vec4(w, a.max(b))),
        15 => RpcOutcome::ok_with(|w| write_vec4(w, a.clamp(b, c))),
        16 => RpcOutcome::ok_with(|w| write_vec4(w, a.lerp(b, s))),
        17 => RpcOutcome::ok_with(|w| write_vec4(w, a.abs())),
        18 => RpcOutcome::ok_with(|w| write_vec4(w, a.sqrt())),
        19 => RpcOutcome::ok_with(|w| write_vec4(w, Vector4::fma(a, b, c))),
        20 => RpcOutcome::ok_with(|w| write_vec4(w, Vector4::multiply_add_estimate(a, b, c))),
        _ => RpcOutcome::fatal(&format!("不正な Vector4.Ops op です: {op}")),
    }
}

fn handle_vec4_transform(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    let v = match read_vec4(r) {
        Ok(val) => val,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    match op {
        0 => {
            let m = match read_mat4x4(r) {
                Ok(val) => val,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_vec4(w, v.transform_mat4x4(m)))
        }
        1 => {
            let q = match read_quat(r) {
                Ok(val) => val,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_vec4(w, v.transform_quat(q)))
        }
        _ => RpcOutcome::fatal(&format!("不正な Vector4.Transform op です: {op}")),
    }
}

fn handle_plane_ops(r: &mut PayloadReader<'_>) -> RpcOutcome {
    let op = match r.read_u8() {
        Ok(v) => v,
        Err(e) => return RpcOutcome::fatal(&e),
    };
    match op {
        0 => {
            let p1 = match read_vec3(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let p2 = match read_vec3(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let p3 = match read_vec3(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_plane(w, Plane::create_from_vertices(p1, p2, p3)))
        }
        1 => {
            let p = match read_plane(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_plane(w, p.normalize()))
        }
        2 => {
            let p = match read_plane(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let v4 = match read_vec4(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let v3 = match read_vec3(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| {
                write_f32_bits(w, p.dot(v4));
                write_f32_bits(w, p.dot_coordinate(v3));
                write_f32_bits(w, p.dot_normal(v3));
            })
        }
        3 => {
            let p = match read_plane(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let m = match read_mat4x4(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_plane(w, p.transform_mat4x4(m)))
        }
        4 => {
            let p = match read_plane(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            let q = match read_quat(r) {
                Ok(v) => v,
                Err(e) => return RpcOutcome::fatal(&e),
            };
            if let Err(e) = r.ensure_exhausted() {
                return RpcOutcome::fatal(&e);
            }
            RpcOutcome::ok_with(|w| write_plane(w, p.transform_quat(q)))
        }
        _ => RpcOutcome::fatal(&format!("不正な Plane.Ops op です: {op}")),
    }
}
