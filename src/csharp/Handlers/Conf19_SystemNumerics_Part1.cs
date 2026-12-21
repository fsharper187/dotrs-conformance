using System.Numerics;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-19 Part 1（BitOperations ＆ Complex）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf19_SystemNumerics_Part1 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Numerics.BitOperations.U32", HandleBitOpsU32);
        registry.Register("System.Numerics.BitOperations.U64", HandleBitOpsU64);
        registry.Register("System.Numerics.BitOperations.SignedIsPow2", HandleSignedIsPow2);

        registry.Register("System.Numerics.Complex.Binary", HandleComplexBinary);
        registry.Register("System.Numerics.Complex.Unary", HandleComplexUnary);
        registry.Register("System.Numerics.Complex.ScalarProps", HandleComplexScalarProps);
    }

    private static RpcOutcome HandleBitOpsU32(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        uint val = reader.ReadU32();
        int offset = reader.ReadI32();
        reader.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.LeadingZeroCount(val))),
            1 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.TrailingZeroCount(val))),
            2 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.PopCount(val))),
            3 => RpcOutcome.Ok(w => w.WriteU32(BitOperations.RotateLeft(val, offset))),
            4 => RpcOutcome.Ok(w => w.WriteU32(BitOperations.RotateRight(val, offset))),
            5 => RpcOutcome.Ok(w => w.WriteBool(BitOperations.IsPow2(val))),
            6 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.Log2(val))),
            7 => RpcOutcome.Ok(w => w.WriteU32(BitOperations.RoundUpToPowerOf2(val))),
            _ => throw new RpcProtocolException($"不正な BitOperations.U32 op です: {op}")
        };
    }

    private static RpcOutcome HandleBitOpsU64(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        ulong val = reader.ReadU64();
        int offset = reader.ReadI32();
        reader.EnsureExhausted();

        return op switch
        {
            0 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.LeadingZeroCount(val))),
            1 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.TrailingZeroCount(val))),
            2 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.PopCount(val))),
            3 => RpcOutcome.Ok(w => w.WriteU64(BitOperations.RotateLeft(val, offset))),
            4 => RpcOutcome.Ok(w => w.WriteU64(BitOperations.RotateRight(val, offset))),
            5 => RpcOutcome.Ok(w => w.WriteBool(BitOperations.IsPow2(val))),
            6 => RpcOutcome.Ok(w => w.WriteI32(BitOperations.Log2(val))),
            7 => RpcOutcome.Ok(w => w.WriteU64(BitOperations.RoundUpToPowerOf2(val))),
            _ => throw new RpcProtocolException($"不正な BitOperations.U64 op です: {op}")
        };
    }

    private static RpcOutcome HandleSignedIsPow2(BinaryPayloadReader reader)
    {
        int v32 = reader.ReadI32();
        long v64 = reader.ReadI64();
        reader.EnsureExhausted();

        return RpcOutcome.Ok(w =>
        {
            w.WriteBool(BitOperations.IsPow2(v32));
            w.WriteBool(BitOperations.IsPow2(v64));
        });
    }

    private static void WriteComplex(BinaryPayloadWriter w, Complex c)
    {
        w.WriteU64(BitConverter.DoubleToUInt64Bits(c.Real));
        w.WriteU64(BitConverter.DoubleToUInt64Bits(c.Imaginary));
    }

    private static RpcOutcome HandleComplexBinary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        double ar = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double ai = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double br = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double bi = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        var a = new Complex(ar, ai);
        var b = new Complex(br, bi);

        Complex res = op switch
        {
            0 => a + b,
            1 => a - b,
            2 => a * b,
            3 => a / b,
            4 => Complex.Pow(a, b),
            5 => Complex.Pow(a, br),
            6 => Complex.Log(a, br),
            7 => Complex.FromPolarCoordinates(ar, ai),
            _ => throw new RpcProtocolException($"不正な Complex.Binary op です: {op}")
        };
        return RpcOutcome.Ok(w => WriteComplex(w, res));
    }

    private static RpcOutcome HandleComplexUnary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        double ar = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double ai = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        var a = new Complex(ar, ai);

        Complex res = op switch
        {
            0 => -a,
            1 => Complex.Conjugate(a),
            2 => Complex.Reciprocal(a),
            3 => Complex.Sqrt(a),
            4 => Complex.Exp(a),
            5 => Complex.Log(a),
            6 => Complex.Log10(a),
            7 => Complex.Sin(a),
            8 => Complex.Cos(a),
            9 => Complex.Tan(a),
            10 => Complex.Sinh(a),
            11 => Complex.Cosh(a),
            12 => Complex.Tanh(a),
            13 => Complex.Asin(a),
            14 => Complex.Acos(a),
            15 => Complex.Atan(a),
            _ => throw new RpcProtocolException($"不正な Complex.Unary op です: {op}")
        };
        return RpcOutcome.Ok(w => WriteComplex(w, res));
    }

    private static RpcOutcome HandleComplexScalarProps(BinaryPayloadReader reader)
    {
        double ar = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double ai = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        var a = new Complex(ar, ai);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU64(BitConverter.DoubleToUInt64Bits(Complex.Abs(a)));
            w.WriteU64(BitConverter.DoubleToUInt64Bits(a.Phase));
        });
    }
}
