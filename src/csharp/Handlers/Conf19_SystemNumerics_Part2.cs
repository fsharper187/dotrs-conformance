using System.Numerics;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-19 Part 2（Vector2 / Vector3 / Vector4 / Plane）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf19_SystemNumerics_Part2 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Numerics.Vector2.Ops", HandleVec2Ops);
        registry.Register("System.Numerics.Vector2.Transform", HandleVec2Transform);
        registry.Register("System.Numerics.Vector3.Ops", HandleVec3Ops);
        registry.Register("System.Numerics.Vector3.Transform", HandleVec3Transform);
        registry.Register("System.Numerics.Vector4.Ops", HandleVec4Ops);
        registry.Register("System.Numerics.Vector4.Transform", HandleVec4Transform);
        registry.Register("System.Numerics.Plane.Ops", HandlePlaneOps);
    }

    internal static float ReadF32Bits(BinaryPayloadReader r) => BitConverter.UInt32BitsToSingle(r.ReadU32());
    internal static void WriteF32Bits(BinaryPayloadWriter w, float v) => w.WriteU32(BitConverter.SingleToUInt32Bits(v));

    internal static Vector2 ReadVec2(BinaryPayloadReader r) => new(ReadF32Bits(r), ReadF32Bits(r));
    internal static Vector3 ReadVec3(BinaryPayloadReader r) => new(ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r));
    internal static Vector4 ReadVec4(BinaryPayloadReader r) => new(ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r));
    internal static Quaternion ReadQuat(BinaryPayloadReader r) => new(ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r));
    internal static Plane ReadPlane(BinaryPayloadReader r) => new(ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r));

    internal static Matrix3x2 ReadMat3x2(BinaryPayloadReader r) => new(
        ReadF32Bits(r), ReadF32Bits(r),
        ReadF32Bits(r), ReadF32Bits(r),
        ReadF32Bits(r), ReadF32Bits(r));

    internal static Matrix4x4 ReadMat4x4(BinaryPayloadReader r) => new(
        ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r),
        ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r),
        ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r),
        ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r), ReadF32Bits(r));

    internal static void WriteVec2(BinaryPayloadWriter w, Vector2 v)
    {
        WriteF32Bits(w, v.X);
        WriteF32Bits(w, v.Y);
    }

    internal static void WriteVec3(BinaryPayloadWriter w, Vector3 v)
    {
        WriteF32Bits(w, v.X);
        WriteF32Bits(w, v.Y);
        WriteF32Bits(w, v.Z);
    }

    internal static void WriteVec4(BinaryPayloadWriter w, Vector4 v)
    {
        WriteF32Bits(w, v.X);
        WriteF32Bits(w, v.Y);
        WriteF32Bits(w, v.Z);
        WriteF32Bits(w, v.W);
    }

    internal static void WritePlane(BinaryPayloadWriter w, Plane p)
    {
        WriteVec3(w, p.Normal);
        WriteF32Bits(w, p.D);
    }

    private static RpcOutcome HandleVec2Ops(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector2 a = ReadVec2(r);
        Vector2 b = ReadVec2(r);
        Vector2 c = ReadVec2(r);
        float s = ReadF32Bits(r);
        r.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => WriteVec2(w, a + b)),
            1 => RpcOutcome.Ok(w => WriteVec2(w, a - b)),
            2 => RpcOutcome.Ok(w => WriteVec2(w, a * b)),
            3 => RpcOutcome.Ok(w => WriteVec2(w, a / b)),
            4 => RpcOutcome.Ok(w => WriteVec2(w, a * s)),
            5 => RpcOutcome.Ok(w => WriteVec2(w, a / s)),
            6 => RpcOutcome.Ok(w => WriteVec2(w, -a)),
            7 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector2.Dot(a, b))),
            8 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector2.Distance(a, b))),
            9 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector2.DistanceSquared(a, b))),
            10 => RpcOutcome.Ok(w => WriteF32Bits(w, a.Length())),
            11 => RpcOutcome.Ok(w => WriteF32Bits(w, a.LengthSquared())),
            12 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Normalize(a))),
            13 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Reflect(a, b))),
            14 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Min(a, b))),
            15 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Max(a, b))),
            16 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Clamp(a, b, c))),
            17 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Lerp(a, b, s))),
            18 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.Abs(a))),
            19 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.SquareRoot(a))),
            20 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.FusedMultiplyAdd(a, b, c))),
            21 => RpcOutcome.Ok(w => WriteVec2(w, Vector2.MultiplyAddEstimate(a, b, c))),
            _ => throw new RpcProtocolException($"不正な Vector2.Ops op です: {op}")
        };
    }

    private static RpcOutcome HandleVec2Transform(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector2 v = ReadVec2(r);
        return op switch
        {
            0 => Transform2By3x2(r, v, normal: false),
            1 => Transform2By3x2(r, v, normal: true),
            2 => Transform2By4x4(r, v, normal: false),
            3 => Transform2By4x4(r, v, normal: true),
            4 => Transform2ByQuat(r, v),
            _ => throw new RpcProtocolException($"不正な Vector2.Transform op です: {op}")
        };
    }

    private static RpcOutcome Transform2By3x2(BinaryPayloadReader r, Vector2 v, bool normal)
    {
        Matrix3x2 m = ReadMat3x2(r);
        r.EnsureExhausted();
        Vector2 res = normal ? Vector2.TransformNormal(v, m) : Vector2.Transform(v, m);
        return RpcOutcome.Ok(w => WriteVec2(w, res));
    }

    private static RpcOutcome Transform2By4x4(BinaryPayloadReader r, Vector2 v, bool normal)
    {
        Matrix4x4 m = ReadMat4x4(r);
        r.EnsureExhausted();
        Vector2 res = normal ? Vector2.TransformNormal(v, m) : Vector2.Transform(v, m);
        return RpcOutcome.Ok(w => WriteVec2(w, res));
    }

    private static RpcOutcome Transform2ByQuat(BinaryPayloadReader r, Vector2 v)
    {
        Quaternion q = ReadQuat(r);
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => WriteVec2(w, Vector2.Transform(v, q)));
    }

    private static RpcOutcome HandleVec3Ops(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector3 a = ReadVec3(r);
        Vector3 b = ReadVec3(r);
        Vector3 c = ReadVec3(r);
        float s = ReadF32Bits(r);
        r.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => WriteVec3(w, a + b)),
            1 => RpcOutcome.Ok(w => WriteVec3(w, a - b)),
            2 => RpcOutcome.Ok(w => WriteVec3(w, a * b)),
            3 => RpcOutcome.Ok(w => WriteVec3(w, a / b)),
            4 => RpcOutcome.Ok(w => WriteVec3(w, a * s)),
            5 => RpcOutcome.Ok(w => WriteVec3(w, a / s)),
            6 => RpcOutcome.Ok(w => WriteVec3(w, -a)),
            7 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector3.Dot(a, b))),
            8 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Cross(a, b))),
            9 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector3.Distance(a, b))),
            10 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector3.DistanceSquared(a, b))),
            11 => RpcOutcome.Ok(w => WriteF32Bits(w, a.Length())),
            12 => RpcOutcome.Ok(w => WriteF32Bits(w, a.LengthSquared())),
            13 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Normalize(a))),
            14 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Reflect(a, b))),
            15 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Min(a, b))),
            16 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Max(a, b))),
            17 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Clamp(a, b, c))),
            18 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Lerp(a, b, s))),
            19 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.Abs(a))),
            20 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.SquareRoot(a))),
            21 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.FusedMultiplyAdd(a, b, c))),
            22 => RpcOutcome.Ok(w => WriteVec3(w, Vector3.MultiplyAddEstimate(a, b, c))),
            _ => throw new RpcProtocolException($"不正な Vector3.Ops op です: {op}")
        };
    }

    private static RpcOutcome HandleVec3Transform(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector3 v = ReadVec3(r);
        if (op == 2)
        {
            Quaternion q = ReadQuat(r);
            r.EnsureExhausted();
            return RpcOutcome.Ok(w => WriteVec3(w, Vector3.Transform(v, q)));
        }
        Matrix4x4 m = ReadMat4x4(r);
        r.EnsureExhausted();
        Vector3 res = op switch
        {
            0 => Vector3.Transform(v, m),
            1 => Vector3.TransformNormal(v, m),
            _ => throw new RpcProtocolException($"不正な Vector3.Transform op です: {op}")
        };
        return RpcOutcome.Ok(w => WriteVec3(w, res));
    }

    private static RpcOutcome HandleVec4Ops(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector4 a = ReadVec4(r);
        Vector4 b = ReadVec4(r);
        Vector4 c = ReadVec4(r);
        float s = ReadF32Bits(r);
        r.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => WriteVec4(w, a + b)),
            1 => RpcOutcome.Ok(w => WriteVec4(w, a - b)),
            2 => RpcOutcome.Ok(w => WriteVec4(w, a * b)),
            3 => RpcOutcome.Ok(w => WriteVec4(w, a / b)),
            4 => RpcOutcome.Ok(w => WriteVec4(w, a * s)),
            5 => RpcOutcome.Ok(w => WriteVec4(w, a / s)),
            6 => RpcOutcome.Ok(w => WriteVec4(w, -a)),
            7 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector4.Dot(a, b))),
            8 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector4.Distance(a, b))),
            9 => RpcOutcome.Ok(w => WriteF32Bits(w, Vector4.DistanceSquared(a, b))),
            10 => RpcOutcome.Ok(w => WriteF32Bits(w, a.Length())),
            11 => RpcOutcome.Ok(w => WriteF32Bits(w, a.LengthSquared())),
            12 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.Normalize(a))),
            13 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.Min(a, b))),
            14 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.Max(a, b))),
            15 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.Clamp(a, b, c))),
            16 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.Lerp(a, b, s))),
            17 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.Abs(a))),
            18 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.SquareRoot(a))),
            19 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.FusedMultiplyAdd(a, b, c))),
            20 => RpcOutcome.Ok(w => WriteVec4(w, Vector4.MultiplyAddEstimate(a, b, c))),
            _ => throw new RpcProtocolException($"不正な Vector4.Ops op です: {op}")
        };
    }

    private static RpcOutcome HandleVec4Transform(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector4 v = ReadVec4(r);
        if (op == 1)
        {
            Quaternion q = ReadQuat(r);
            r.EnsureExhausted();
            return RpcOutcome.Ok(w => WriteVec4(w, Vector4.Transform(v, q)));
        }
        if (op == 0)
        {
            Matrix4x4 m = ReadMat4x4(r);
            r.EnsureExhausted();
            return RpcOutcome.Ok(w => WriteVec4(w, Vector4.Transform(v, m)));
        }
        throw new RpcProtocolException($"不正な Vector4.Transform op です: {op}");
    }

    private static RpcOutcome HandlePlaneOps(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        return op switch
        {
            0 => PlaneCreateFromVertices(r),
            1 => PlaneNormalize(r),
            2 => PlaneDots(r),
            3 => PlaneTransformMat4x4(r),
            4 => PlaneTransformQuat(r),
            _ => throw new RpcProtocolException($"不正な Plane.Ops op です: {op}")
        };
    }

    private static RpcOutcome PlaneCreateFromVertices(BinaryPayloadReader r)
    {
        Vector3 p1 = ReadVec3(r);
        Vector3 p2 = ReadVec3(r);
        Vector3 p3 = ReadVec3(r);
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => WritePlane(w, Plane.CreateFromVertices(p1, p2, p3)));
    }

    private static RpcOutcome PlaneNormalize(BinaryPayloadReader r)
    {
        Plane p = ReadPlane(r);
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => WritePlane(w, Plane.Normalize(p)));
    }

    private static RpcOutcome PlaneDots(BinaryPayloadReader r)
    {
        Plane p = ReadPlane(r);
        Vector4 v4 = ReadVec4(r);
        Vector3 v3 = ReadVec3(r);
        r.EnsureExhausted();
        return RpcOutcome.Ok(w =>
        {
            WriteF32Bits(w, Plane.Dot(p, v4));
            WriteF32Bits(w, Plane.DotCoordinate(p, v3));
            WriteF32Bits(w, Plane.DotNormal(p, v3));
        });
    }

    private static RpcOutcome PlaneTransformMat4x4(BinaryPayloadReader r)
    {
        Plane p = ReadPlane(r);
        Matrix4x4 m = ReadMat4x4(r);
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => WritePlane(w, Plane.Transform(p, m)));
    }

    private static RpcOutcome PlaneTransformQuat(BinaryPayloadReader r)
    {
        Plane p = ReadPlane(r);
        Quaternion q = ReadQuat(r);
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => WritePlane(w, Plane.Transform(p, q)));
    }
}
