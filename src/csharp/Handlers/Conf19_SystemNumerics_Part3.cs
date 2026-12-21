using System.Numerics;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-19 Part 3（Matrix3x2 / Matrix4x4 / Quaternion）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf19_SystemNumerics_Part3 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Numerics.Matrix3x2.Core", HandleMat3x2Core);
        registry.Register("System.Numerics.Matrix3x2.Create", HandleMat3x2Create);
        registry.Register("System.Numerics.Matrix4x4.Core", HandleMat4x4Core);
        registry.Register("System.Numerics.Matrix4x4.CreateBasic", HandleMat4x4CreateBasic);
        registry.Register("System.Numerics.Matrix4x4.CreateViewProj", HandleMat4x4CreateViewProj);
        registry.Register("System.Numerics.Quaternion.Ops", HandleQuatOps);
    }

    private static float ReadF(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadF32Bits(r);
    private static void WriteF(BinaryPayloadWriter w, float v) => Conf19_SystemNumerics_Part2.WriteF32Bits(w, v);
    private static Vector2 ReadV2(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadVec2(r);
    private static Vector3 ReadV3(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadVec3(r);
    private static Quaternion ReadQ(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadQuat(r);
    private static Plane ReadP(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadPlane(r);
    private static Matrix3x2 ReadM32(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadMat3x2(r);
    private static Matrix4x4 ReadM44(BinaryPayloadReader r) => Conf19_SystemNumerics_Part2.ReadMat4x4(r);

    private static void WriteM32(BinaryPayloadWriter w, Matrix3x2 m)
    {
        WriteF(w, m.M11); WriteF(w, m.M12);
        WriteF(w, m.M21); WriteF(w, m.M22);
        WriteF(w, m.M31); WriteF(w, m.M32);
    }

    private static void WriteM44(BinaryPayloadWriter w, Matrix4x4 m)
    {
        WriteF(w, m.M11); WriteF(w, m.M12); WriteF(w, m.M13); WriteF(w, m.M14);
        WriteF(w, m.M21); WriteF(w, m.M22); WriteF(w, m.M23); WriteF(w, m.M24);
        WriteF(w, m.M31); WriteF(w, m.M32); WriteF(w, m.M33); WriteF(w, m.M34);
        WriteF(w, m.M41); WriteF(w, m.M42); WriteF(w, m.M43); WriteF(w, m.M44);
    }

    private static void WriteQ(BinaryPayloadWriter w, Quaternion q)
    {
        WriteF(w, q.X); WriteF(w, q.Y); WriteF(w, q.Z); WriteF(w, q.W);
    }

    private static RpcOutcome HandleMat3x2Core(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Matrix3x2 a = ReadM32(r);
        Matrix3x2 b = ReadM32(r);
        float s = ReadF(r);
        r.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => WriteM32(w, a * b)),
            1 => RpcOutcome.Ok(w => WriteM32(w, a + b)),
            2 => RpcOutcome.Ok(w => WriteM32(w, a - b)),
            3 => RpcOutcome.Ok(w => WriteM32(w, -a)),
            4 => RpcOutcome.Ok(w => WriteM32(w, a * s)),
            5 => RpcOutcome.Ok(w => WriteM32(w, Matrix3x2.Lerp(a, b, s))),
            6 => RpcOutcome.Ok(w => WriteF(w, a.GetDeterminant())),
            7 => RpcOutcome.Ok(w =>
            {
                if (Matrix3x2.Invert(a, out Matrix3x2 inv))
                {
                    w.WriteBool(true);
                    WriteM32(w, inv);
                }
                else
                {
                    w.WriteBool(false);
                }
            }),
            _ => throw new RpcProtocolException($"不正な Matrix3x2.Core op です: {op}")
        };
    }

    private static RpcOutcome HandleMat3x2Create(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        float x = ReadF(r);
        float y = ReadF(r);
        Vector2 c = ReadV2(r);
        r.EnsureExhausted();

        Matrix3x2 m = op switch
        {
            0 => Matrix3x2.CreateTranslation(x, y),
            1 => Matrix3x2.CreateScale(x, y),
            2 => Matrix3x2.CreateScale(x, y, c),
            3 => Matrix3x2.CreateSkew(x, y),
            4 => Matrix3x2.CreateSkew(x, y, c),
            5 => Matrix3x2.CreateRotation(x),
            6 => Matrix3x2.CreateRotation(x, c),
            _ => throw new RpcProtocolException($"不正な Matrix3x2.Create op です: {op}")
        };
        return RpcOutcome.Ok(w => WriteM32(w, m));
    }

    private static RpcOutcome HandleMat4x4Core(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Matrix4x4 a = ReadM44(r);
        Matrix4x4 b = ReadM44(r);
        Quaternion q = ReadQ(r);
        float s = ReadF(r);
        r.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => WriteM44(w, a * b)),
            1 => RpcOutcome.Ok(w => WriteM44(w, a + b)),
            2 => RpcOutcome.Ok(w => WriteM44(w, a - b)),
            3 => RpcOutcome.Ok(w => WriteM44(w, -a)),
            4 => RpcOutcome.Ok(w => WriteM44(w, a * s)),
            5 => RpcOutcome.Ok(w => WriteM44(w, Matrix4x4.Transpose(a))),
            6 => RpcOutcome.Ok(w => WriteM44(w, Matrix4x4.Transform(a, q))),
            7 => RpcOutcome.Ok(w => WriteM44(w, Matrix4x4.Lerp(a, b, s))),
            8 => RpcOutcome.Ok(w => WriteF(w, a.GetDeterminant())),
            9 => RpcOutcome.Ok(w =>
            {
                if (Matrix4x4.Invert(a, out Matrix4x4 inv))
                {
                    w.WriteBool(true);
                    WriteM44(w, inv);
                }
                else
                {
                    w.WriteBool(false);
                }
            }),
            10 => RpcOutcome.Ok(w =>
            {
                if (Matrix4x4.Decompose(a, out Vector3 sc, out Quaternion rot, out Vector3 tr))
                {
                    w.WriteBool(true);
                    Conf19_SystemNumerics_Part2.WriteVec3(w, sc);
                    WriteQ(w, rot);
                    Conf19_SystemNumerics_Part2.WriteVec3(w, tr);
                }
                else
                {
                    w.WriteBool(false);
                }
            }),
            _ => throw new RpcProtocolException($"不正な Matrix4x4.Core op です: {op}")
        };
    }

    private static RpcOutcome HandleMat4x4CreateBasic(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector3 v1 = ReadV3(r);
        Vector3 v2 = ReadV3(r);
        Vector3 v3 = ReadV3(r);
        Vector3 v4 = ReadV3(r);
        Vector3 v5 = ReadV3(r);
        Quaternion q = ReadQ(r);
        Plane p = ReadP(r);
        float f1 = ReadF(r);
        r.EnsureExhausted();

        Matrix4x4 m = op switch
        {
            0 => Matrix4x4.CreateTranslation(v1),
            1 => Matrix4x4.CreateScale(v1),
            2 => Matrix4x4.CreateScale(v1.X, v1.Y, v1.Z, v2),
            3 => Matrix4x4.CreateRotationX(f1),
            4 => Matrix4x4.CreateRotationX(f1, v2),
            5 => Matrix4x4.CreateRotationY(f1),
            6 => Matrix4x4.CreateRotationY(f1, v2),
            7 => Matrix4x4.CreateRotationZ(f1),
            8 => Matrix4x4.CreateRotationZ(f1, v2),
            9 => Matrix4x4.CreateFromAxisAngle(v1, f1),
            10 => Matrix4x4.CreateFromYawPitchRoll(v1.X, v1.Y, v1.Z),
            11 => Matrix4x4.CreateFromQuaternion(q),
            12 => Matrix4x4.CreateWorld(v1, v2, v3),
            13 => Matrix4x4.CreateBillboard(v1, v2, v3, v4),
            14 => Matrix4x4.CreateConstrainedBillboard(v1, v2, v3, v4, v5),
            15 => Matrix4x4.CreateShadow(v1, p),
            16 => Matrix4x4.CreateReflection(p),
            _ => throw new RpcProtocolException($"不正な Matrix4x4.CreateBasic op です: {op}")
        };
        return RpcOutcome.Ok(w => WriteM44(w, m));
    }

    private static RpcOutcome HandleMat4x4CreateViewProj(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Vector3 v1 = ReadV3(r);
        Vector3 v2 = ReadV3(r);
        Vector3 v3 = ReadV3(r);
        float p1 = ReadF(r);
        float p2 = ReadF(r);
        float p3 = ReadF(r);
        float p4 = ReadF(r);
        float p5 = ReadF(r);
        float p6 = ReadF(r);
        r.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Matrix4x4 m = op switch
            {
                0 => Matrix4x4.CreateLookAt(v1, v2, v3),
                1 => Matrix4x4.CreateLookAtLeftHanded(v1, v2, v3),
                2 => Matrix4x4.CreateLookTo(v1, v2, v3),
                3 => Matrix4x4.CreateLookToLeftHanded(v1, v2, v3),
                4 => Matrix4x4.CreatePerspectiveFieldOfView(p1, p2, p3, p4),
                5 => Matrix4x4.CreatePerspectiveFieldOfViewLeftHanded(p1, p2, p3, p4),
                6 => Matrix4x4.CreatePerspective(p1, p2, p3, p4),
                7 => Matrix4x4.CreatePerspectiveLeftHanded(p1, p2, p3, p4),
                8 => Matrix4x4.CreatePerspectiveOffCenter(p1, p2, p3, p4, p5, p6),
                9 => Matrix4x4.CreatePerspectiveOffCenterLeftHanded(p1, p2, p3, p4, p5, p6),
                10 => Matrix4x4.CreateOrthographic(p1, p2, p3, p4),
                11 => Matrix4x4.CreateOrthographicLeftHanded(p1, p2, p3, p4),
                12 => Matrix4x4.CreateOrthographicOffCenter(p1, p2, p3, p4, p5, p6),
                13 => Matrix4x4.CreateOrthographicOffCenterLeftHanded(p1, p2, p3, p4, p5, p6),
                _ => throw new RpcProtocolException($"不正な Matrix4x4.CreateViewProj op です: {op}")
            };
            return RpcOutcome.Ok(w => WriteM44(w, m));
        });
    }

    private static RpcOutcome HandleQuatOps(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        Quaternion a = ReadQ(r);
        Quaternion b = ReadQ(r);
        Vector3 v = ReadV3(r);
        float s = ReadF(r);
        if (op == 13)
        {
            Matrix4x4 m = ReadM44(r);
            r.EnsureExhausted();
            return RpcOutcome.Ok(w => WriteQ(w, Quaternion.CreateFromRotationMatrix(m)));
        }
        r.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => WriteQ(w, a * b)),
            1 => RpcOutcome.Ok(w => WriteQ(w, a / b)),
            2 => RpcOutcome.Ok(w => WriteQ(w, a + b)),
            3 => RpcOutcome.Ok(w => WriteQ(w, a - b)),
            4 => RpcOutcome.Ok(w => WriteQ(w, -a)),
            5 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.Conjugate(a))),
            6 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.Inverse(a))),
            7 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.Normalize(a))),
            8 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.Slerp(a, b, s))),
            9 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.Lerp(a, b, s))),
            10 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.Concatenate(a, b))),
            11 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.CreateFromAxisAngle(v, s))),
            12 => RpcOutcome.Ok(w => WriteQ(w, Quaternion.CreateFromYawPitchRoll(v.X, v.Y, v.Z))),
            14 => RpcOutcome.Ok(w => WriteF(w, Quaternion.Dot(a, b))),
            15 => RpcOutcome.Ok(w => WriteF(w, a.Length())),
            16 => RpcOutcome.Ok(w => WriteF(w, a.LengthSquared())),
            _ => throw new RpcProtocolException($"不正な Quaternion.Ops op です: {op}")
        };
    }
}
