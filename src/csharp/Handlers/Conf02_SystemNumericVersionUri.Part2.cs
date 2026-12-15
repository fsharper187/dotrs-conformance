using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-02 の .NET 11 (Original) 側ハンドラ（Math / MathF / Version 部）です。
/// </summary>
public sealed partial class Conf02_SystemNumericVersionUri
{
    private static RpcOutcome HandleMathConstants(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            double val = kind switch
            {
                0 => Math.PI,
                1 => Math.E,
                2 => Math.Tau,
                _ => throw new InvalidOperationException($"ドット固有定数または未知の定数種別です: {kind}")
            };
            return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(val)));
        });
    }

    private static RpcOutcome HandleMathUnary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        ulong xBits = reader.ReadU64();
        reader.EnsureExhausted();

        double x = BitConverter.UInt64BitsToDouble(xBits);
        double res = op switch
        {
            0 => Math.Abs(x),
            1 => Math.Truncate(x),
            2 => Math.Floor(x),
            3 => Math.Ceiling(x),
            4 => Math.Round(x),
            5 => Math.Round(x, MidpointRounding.AwayFromZero),
            6 => Math.Sqrt(x),
            _ => throw new RpcProtocolException($"不正な Math op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }

    private static RpcOutcome HandleMathCopySign(BinaryPayloadReader reader)
    {
        ulong xBits = reader.ReadU64();
        ulong yBits = reader.ReadU64();
        reader.EnsureExhausted();

        double x = BitConverter.UInt64BitsToDouble(xBits);
        double y = BitConverter.UInt64BitsToDouble(yBits);
        double res = Math.CopySign(x, y);
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }

    private static RpcOutcome HandleMathRoundWithMode(BinaryPayloadReader reader)
    {
        ulong xBits = reader.ReadU64();
        byte modeRaw = reader.ReadU8();
        reader.EnsureExhausted();

        MidpointRounding mode = ParseRoundingMode(modeRaw);
        double x = BitConverter.UInt64BitsToDouble(xBits);
        double res = Math.Round(x, mode);
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }

    private static RpcOutcome HandleMathSignum(BinaryPayloadReader reader)
    {
        ulong xBits = reader.ReadU64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            double x = BitConverter.UInt64BitsToDouble(xBits);
            int sign = Math.Sign(x);
            return RpcOutcome.Ok(w => w.WriteI32(sign));
        });
    }

    private static RpcOutcome HandleMathFConstants(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            float val = kind switch
            {
                0 => MathF.PI,
                1 => MathF.E,
                2 => MathF.Tau,
                _ => throw new InvalidOperationException($"ドット固有定数または未知の定数種別です: {kind}")
            };
            return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(val)));
        });
    }

    private static RpcOutcome HandleMathFUnary(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        uint xBits = reader.ReadU32();
        reader.EnsureExhausted();

        float x = BitConverter.UInt32BitsToSingle(xBits);
        float res = op switch
        {
            0 => MathF.Abs(x),
            1 => MathF.Truncate(x),
            2 => MathF.Floor(x),
            3 => MathF.Ceiling(x),
            4 => MathF.Round(x),
            5 => MathF.Round(x, MidpointRounding.AwayFromZero),
            6 => MathF.Sqrt(x),
            _ => throw new RpcProtocolException($"不正な MathF op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(res)));
    }

    private static RpcOutcome HandleMathFCopySign(BinaryPayloadReader reader)
    {
        uint xBits = reader.ReadU32();
        uint yBits = reader.ReadU32();
        reader.EnsureExhausted();

        float x = BitConverter.UInt32BitsToSingle(xBits);
        float y = BitConverter.UInt32BitsToSingle(yBits);
        float res = MathF.CopySign(x, y);
        return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(res)));
    }

    private static RpcOutcome HandleMathFRoundWithMode(BinaryPayloadReader reader)
    {
        uint xBits = reader.ReadU32();
        byte modeRaw = reader.ReadU8();
        reader.EnsureExhausted();

        MidpointRounding mode = ParseRoundingMode(modeRaw);
        float x = BitConverter.UInt32BitsToSingle(xBits);
        float res = MathF.Round(x, mode);
        return RpcOutcome.Ok(w => w.WriteU32(BitConverter.SingleToUInt32Bits(res)));
    }

    private static RpcOutcome HandleMathFSignum(BinaryPayloadReader reader)
    {
        uint xBits = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            float x = BitConverter.UInt32BitsToSingle(xBits);
            int sign = MathF.Sign(x);
            return RpcOutcome.Ok(w => w.WriteI32(sign));
        });
    }

    private static void WriteVersionNormalized(BinaryPayloadWriter w, Version v)
    {
        w.WriteU32(checked((uint)v.Major));
        w.WriteU32(checked((uint)v.Minor));
        uint? build = v.Build >= 0 ? (uint)v.Build : null;
        uint? revision = v.Revision >= 0 ? (uint)v.Revision : null;
        w.WriteOption(build, static (wr, val) => wr.WriteU32(val));
        w.WriteOption(revision, static (wr, val) => wr.WriteU32(val));
        w.WriteString(v.ToString());
    }

    private static RpcOutcome HandleVersionParseNormalized(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Version v = Version.Parse(text);
            return RpcOutcome.Ok(w => WriteVersionNormalized(w, v));
        });
    }

    private static RpcOutcome HandleVersionRawParts(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Version v = Version.Parse(text);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(v.Major);
                w.WriteI32(v.Minor);
                w.WriteI32(v.Build);
                w.WriteI32(v.Revision);
                w.WriteString(v.ToString());
            });
        });
    }

    private static RpcOutcome HandleVersionConstruct(BinaryPayloadReader reader)
    {
        int[] parts = reader.ReadI32Array();
        reader.EnsureExhausted();
        if (parts.Length < 2 || parts.Length > 4)
        {
            throw new RpcProtocolException($"Version.Construct の要素数は 2〜4 である必要があります: {parts.Length}");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Version v = parts.Length switch
            {
                2 => new Version(parts[0], parts[1]),
                3 => new Version(parts[0], parts[1], parts[2]),
                4 => new Version(parts[0], parts[1], parts[2], parts[3]),
                _ => throw new InvalidOperationException()
            };
            return RpcOutcome.Ok(w => WriteVersionNormalized(w, v));
        });
    }

    private static RpcOutcome HandleVersionCompare(BinaryPayloadReader reader)
    {
        string aStr = reader.ReadString();
        string bStr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Version a = Version.Parse(aStr);
            Version b = Version.Parse(bStr);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(a == b);
                w.WriteI32(Math.Sign(a.CompareTo(b)));
            });
        });
    }
}
