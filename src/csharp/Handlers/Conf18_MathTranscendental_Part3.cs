using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-18 Part 3（System.MathF f32 全超越関数）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf18_MathTranscendental_Part3 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.MathF.TransUnary", HandleTransUnary);
        registry.Register("System.MathF.SinCos", HandleSinCos);
        registry.Register("System.MathF.TransBinary", HandleTransBinary);
    }

    private static RpcOutcome HandleTransUnary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        float x = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        reader.EnsureExhausted();

        float res = op switch
        {
            0 => float.Sin(x),
            1 => float.Cos(x),
            2 => float.Tan(x),
            3 => float.SinPi(x),
            4 => float.CosPi(x),
            5 => float.TanPi(x),
            6 => float.Asin(x),
            7 => float.Acos(x),
            8 => float.Atan(x),
            9 => float.Exp(x),
            10 => float.Exp2(x),
            11 => float.Exp10(x),
            12 => float.ExpM1(x),
            13 => float.Log(x),
            14 => float.LogP1(x),
            15 => float.Log2(x),
            16 => float.Log10(x),
            17 => float.Cbrt(x),
            18 => float.Sinh(x),
            19 => float.Cosh(x),
            20 => float.Tanh(x),
            21 => float.Asinh(x),
            22 => float.Acosh(x),
            23 => float.Atanh(x),
            _ => throw new RpcProtocolException($"不正な MathF.TransUnary op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(res)));
    }

    private static RpcOutcome HandleSinCos(BinaryPayloadReader reader)
    {
        float x = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        reader.EnsureExhausted();

        (float s, float c) = float.SinCos(x);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU32(BitConverter.SingleToUInt32Bits(s));
            w.WriteU32(BitConverter.SingleToUInt32Bits(c));
        });
    }

    private static RpcOutcome HandleTransBinary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        float x = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        float y = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        reader.EnsureExhausted();

        float res = op switch
        {
            0 => float.Atan2(x, y),
            1 => MathF.Log(x, y),
            2 => float.Pow(x, y),
            3 => float.Hypot(x, y),
            _ => throw new RpcProtocolException($"不正な MathF.TransBinary op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(res)));
    }
}
