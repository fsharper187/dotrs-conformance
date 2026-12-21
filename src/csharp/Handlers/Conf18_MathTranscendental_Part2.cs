using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-18 Part 2（System.Math f64 三角・逆三角・指数・対数・累乗・双曲線）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf18_MathTranscendental_Part2 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Math.TrigUnary", HandleTrigUnary);
        registry.Register("System.Math.SinCos", HandleSinCos);
        registry.Register("System.Math.Atan2", HandleAtan2);
        registry.Register("System.Math.ExpLogHypUnary", HandleExpLogHypUnary);
        registry.Register("System.Math.ExpLogHypBinary", HandleExpLogHypBinary);
    }

    private static RpcOutcome HandleTrigUnary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        double res = op switch
        {
            0 => double.Sin(x),
            1 => double.Cos(x),
            2 => double.Tan(x),
            3 => double.SinPi(x),
            4 => double.CosPi(x),
            5 => double.TanPi(x),
            6 => double.Asin(x),
            7 => double.Acos(x),
            8 => double.Atan(x),
            _ => throw new RpcProtocolException($"不正な Math.TrigUnary op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }

    private static RpcOutcome HandleSinCos(BinaryPayloadReader reader)
    {
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        (double s, double c) = double.SinCos(x);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU64(BitConverter.DoubleToUInt64Bits(s));
            w.WriteU64(BitConverter.DoubleToUInt64Bits(c));
        });
    }

    private static RpcOutcome HandleAtan2(BinaryPayloadReader reader)
    {
        double y = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        double res = double.Atan2(y, x);
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }

    private static RpcOutcome HandleExpLogHypUnary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        double res = op switch
        {
            0 => double.Exp(x),
            1 => double.Exp2(x),
            2 => double.Exp10(x),
            3 => double.ExpM1(x),
            4 => double.Log(x),
            5 => double.LogP1(x),
            6 => double.Log2(x),
            7 => double.Log10(x),
            8 => double.Cbrt(x),
            9 => double.Sinh(x),
            10 => double.Cosh(x),
            11 => double.Tanh(x),
            12 => double.Asinh(x),
            13 => double.Acosh(x),
            14 => double.Atanh(x),
            _ => throw new RpcProtocolException($"不正な Math.ExpLogHypUnary op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }

    private static RpcOutcome HandleExpLogHypBinary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double y = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        double res = op switch
        {
            0 => Math.Log(x, y),
            1 => double.Pow(x, y),
            2 => double.Hypot(x, y),
            _ => throw new RpcProtocolException($"不正な Math.ExpLogHypBinary op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }
}
