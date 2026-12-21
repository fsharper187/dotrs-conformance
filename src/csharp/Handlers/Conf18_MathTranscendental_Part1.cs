using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-18 Part 1（System.Math / System.MathF の IEEE 754 操作・FMA・整数補助）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf18_MathTranscendental_Part1 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Math.IeeeOps", HandleMathIeeeOps);
        registry.Register("System.Math.ILogB", HandleMathILogB);
        registry.Register("System.Math.IntHelpers", HandleMathIntHelpers);
        registry.Register("System.MathF.IeeeOps", HandleMathFIeeeOps);
        registry.Register("System.MathF.ILogB", HandleMathFILogB);
    }

    private static RpcOutcome HandleMathIeeeOps(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double y = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        double z = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        int n = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            double res = op switch
            {
                0 => Math.FusedMultiplyAdd(x, y, z),
                1 => Math.BitIncrement(x),
                2 => Math.BitDecrement(x),
                3 => Math.ScaleB(x, n),
                4 => Math.CopySign(x, y),
                5 => Math.IEEERemainder(x, y),
                6 => Math.Min(x, y),
                7 => Math.Max(x, y),
                8 => Math.MinMagnitude(x, y),
                9 => Math.MaxMagnitude(x, y),
                10 => Math.Clamp(x, y, z),
                _ => throw new RpcProtocolException($"不正な Math.IeeeOps op です: {op}")
            };
            return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
        });
    }

    private static RpcOutcome HandleMathILogB(BinaryPayloadReader reader)
    {
        double x = BitConverter.UInt64BitsToDouble(reader.ReadU64());
        reader.EnsureExhausted();

        int res = Math.ILogB(x);
        return RpcOutcome.Ok(w => w.WriteI32(res));
    }

    private static RpcOutcome HandleMathIntHelpers(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        return op switch
        {
            0 => HandleDivRemI32(reader),
            1 => HandleDivRemI64(reader),
            2 => HandleDivRemI128(reader),
            3 => HandleBigMulI64(reader),
            4 => HandleBigMulU64(reader),
            _ => throw new RpcProtocolException($"不正な Math.IntHelpers op です: {op}")
        };
    }

    private static RpcOutcome HandleDivRemI32(BinaryPayloadReader reader)
    {
        int a = reader.ReadI32();
        int b = reader.ReadI32();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            (int q, int r) = Math.DivRem(a, b);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(q);
                w.WriteI32(r);
            });
        });
    }

    private static RpcOutcome HandleDivRemI64(BinaryPayloadReader reader)
    {
        long a = reader.ReadI64();
        long b = reader.ReadI64();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            (long q, long r) = Math.DivRem(a, b);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(q);
                w.WriteI64(r);
            });
        });
    }

    private static RpcOutcome HandleDivRemI128(BinaryPayloadReader reader)
    {
        Int128 a = reader.ReadI128();
        Int128 b = reader.ReadI128();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            (Int128 q, Int128 r) = Int128.DivRem(a, b);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI128(q);
                w.WriteI128(r);
            });
        });
    }

    private static RpcOutcome HandleBigMulI64(BinaryPayloadReader reader)
    {
        long a = reader.ReadI64();
        long b = reader.ReadI64();
        reader.EnsureExhausted();
        Int128 res = Math.BigMul(a, b);
        return RpcOutcome.Ok(w => w.WriteI128(res));
    }

    private static RpcOutcome HandleBigMulU64(BinaryPayloadReader reader)
    {
        ulong a = reader.ReadU64();
        ulong b = reader.ReadU64();
        reader.EnsureExhausted();
        UInt128 res = Math.BigMul(a, b);
        return RpcOutcome.Ok(w => w.WriteU128(res));
    }

    private static RpcOutcome HandleMathFIeeeOps(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        float x = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        float y = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        float z = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        int n = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            float res = op switch
            {
                0 => MathF.FusedMultiplyAdd(x, y, z),
                1 => MathF.BitIncrement(x),
                2 => MathF.BitDecrement(x),
                3 => MathF.ScaleB(x, n),
                4 => MathF.CopySign(x, y),
                5 => MathF.IEEERemainder(x, y),
                6 => MathF.Min(x, y),
                7 => MathF.Max(x, y),
                8 => MathF.MinMagnitude(x, y),
                9 => MathF.MaxMagnitude(x, y),
                10 => Math.Clamp(x, y, z),
                _ => throw new RpcProtocolException($"不正な MathF.IeeeOps op です: {op}")
            };
            return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(res)));
        });
    }

    private static RpcOutcome HandleMathFILogB(BinaryPayloadReader reader)
    {
        float x = BitConverter.UInt32BitsToSingle(reader.ReadU32());
        reader.EnsureExhausted();

        int res = MathF.ILogB(x);
        return RpcOutcome.Ok(w => w.WriteI32(res));
    }
}
