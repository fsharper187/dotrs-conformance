using System.Globalization;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-02（System 数値・バージョン・URI）の .NET 11 (Original) 側ハンドラ（Decimal 部）です。
/// </summary>
public sealed partial class Conf02_SystemNumericVersionUri : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        // Decimal
        registry.Register("System.Decimal.FromParts", HandleDecimalFromParts);
        registry.Register("System.Decimal.FromBits", HandleDecimalFromBits);
        registry.Register("System.Decimal.Parse", HandleDecimalParse);
        registry.Register("System.Decimal.Inspect", HandleDecimalInspect);
        registry.Register("System.Decimal.Conversions", HandleDecimalConversions);
        registry.Register("System.Decimal.CheckedArith", HandleDecimalCheckedArith);
        registry.Register("System.Decimal.SaturatingOrOp", HandleDecimalSaturatingOrOp);
        registry.Register("System.Decimal.Round", HandleDecimalRound);
        registry.Register("System.Decimal.IntegralOps", HandleDecimalIntegralOps);
        registry.Register("System.Decimal.Compare", HandleDecimalCompare);

        // Math / MathF
        registry.Register("System.Math.Constants", HandleMathConstants);
        registry.Register("System.Math.Unary", HandleMathUnary);
        registry.Register("System.Math.CopySign", HandleMathCopySign);
        registry.Register("System.Math.RoundWithMode", HandleMathRoundWithMode);
        registry.Register("System.Math.Signum", HandleMathSignum);
        registry.Register("System.MathF.Constants", HandleMathFConstants);
        registry.Register("System.MathF.Unary", HandleMathFUnary);
        registry.Register("System.MathF.CopySign", HandleMathFCopySign);
        registry.Register("System.MathF.RoundWithMode", HandleMathFRoundWithMode);
        registry.Register("System.MathF.Signum", HandleMathFSignum);

        // Version
        registry.Register("System.Version.ParseNormalized", HandleVersionParseNormalized);
        registry.Register("System.Version.RawParts", HandleVersionRawParts);
        registry.Register("System.Version.Construct", HandleVersionConstruct);
        registry.Register("System.Version.Compare", HandleVersionCompare);

        // Uri / UriBuilder / QueryParams
        registry.Register("System.Uri.ParseComponents", HandleUriParseComponents);
        registry.Register("System.Uri.ParseDotrsDetails", HandleUriParseDotrsDetails);
        registry.Register("System.Uri.Resolve", HandleUriResolve);
        registry.Register("System.Uri.EncodeComponent", HandleUriEncodeComponent);
        registry.Register("System.Uri.DecodeComponent", HandleUriDecodeComponent);
        registry.Register("System.Uri.FilePathRoundTrip", HandleUriFilePathRoundTrip);
        registry.Register("System.UriBuilder.Modify", HandleUriBuilderModify);
        registry.Register("System.QueryParams.ParseCompare", HandleQueryParamsParseCompare);
    }

    private static MidpointRounding ParseRoundingMode(byte mode) => mode switch
    {
        0 => MidpointRounding.ToEven,
        1 => MidpointRounding.AwayFromZero,
        2 => MidpointRounding.ToZero,
        3 => MidpointRounding.ToNegativeInfinity,
        4 => MidpointRounding.ToPositiveInfinity,
        _ => throw new RpcProtocolException($"不正な MidpointRounding 値です: {mode}")
    };

    private static void WriteDecimal(BinaryPayloadWriter w, decimal value)
    {
        w.WriteI32Array(decimal.GetBits(value));
        w.WriteString(value.ToString(CultureInfo.InvariantCulture));
    }

    private static RpcOutcome HandleDecimalFromParts(BinaryPayloadReader reader)
    {
        int lo = reader.ReadI32();
        int mid = reader.ReadI32();
        int hi = reader.ReadI32();
        bool isNegative = reader.ReadBool();
        byte scale = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var d = new decimal(lo, mid, hi, isNegative, scale);
            int[] bits = decimal.GetBits(d);
            int flags = bits[3];
            bool outNeg = (flags & unchecked((int)0x8000_0000)) != 0;
            byte outScale = (byte)((flags >> 16) & 0xFF);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(bits[0]);
                w.WriteI32(bits[1]);
                w.WriteI32(bits[2]);
                w.WriteBool(outNeg);
                w.WriteU8(outScale);
                w.WriteString(d.ToString(CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleDecimalFromBits(BinaryPayloadReader reader)
    {
        int[] bits = reader.ReadI32Array();
        reader.EnsureExhausted();
        if (bits.Length != 4)
        {
            throw new RpcProtocolException($"FromBits の配列長は 4 である必要があります: {bits.Length}");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var d = new decimal(bits);
            return RpcOutcome.Ok(w => WriteDecimal(w, d));
        });
    }

    private static RpcOutcome HandleDecimalParse(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            decimal d = decimal.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32Array(decimal.GetBits(d));
                w.WriteU8(d.Scale);
                w.WriteString(d.ToString(CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleDecimalInspect(BinaryPayloadReader reader)
    {
        int lo = reader.ReadI32();
        int mid = reader.ReadI32();
        int hi = reader.ReadI32();
        bool isNegative = reader.ReadBool();
        byte scale = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var d = new decimal(lo, mid, hi, isNegative, scale);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(d.Scale);
                w.WriteBool(d == 0m);
                w.WriteBool(decimal.IsNegative(d));
                w.WriteBool(decimal.IsInteger(d));
                w.WriteI32(Math.Sign(d));
                w.WriteI32Array(decimal.GetBits(Math.Abs(d)));
                w.WriteU64(BitConverter.DoubleToUInt64Bits((double)d));
            });
        });
    }

    private static RpcOutcome HandleDecimalConversions(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        string text = reader.ReadString();
        ulong f64Bits = reader.ReadU64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (op == 3)
            {
                double dbl = BitConverter.UInt64BitsToDouble(f64Bits);
                decimal d = (decimal)dbl;
                return RpcOutcome.Ok(w => WriteDecimal(w, d));
            }

            decimal parsed = decimal.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
            return op switch
            {
                0 => RpcOutcome.Ok(w => w.WriteI64((long)parsed)),
                1 => RpcOutcome.Ok(w => w.WriteU64((ulong)parsed)),
                2 => RpcOutcome.Ok(w => w.WriteI128((Int128)parsed)),
                _ => throw new RpcProtocolException($"不正な変換 op です: {op}")
            };
        });
    }

    private static RpcOutcome HandleDecimalCheckedArith(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        string aStr = reader.ReadString();
        string bStr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            decimal a = decimal.Parse(aStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal b = decimal.Parse(bStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal res = op switch
            {
                0 => decimal.Add(a, b),
                1 => decimal.Subtract(a, b),
                2 => decimal.Multiply(a, b),
                3 => decimal.Divide(a, b),
                4 => decimal.Remainder(a, b),
                5 => decimal.Negate(a),
                _ => throw new RpcProtocolException($"不正な演算 op です: {op}")
            };
            return RpcOutcome.Ok(w => WriteDecimal(w, res));
        });
    }

    private static RpcOutcome HandleDecimalSaturatingOrOp(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        string aStr = reader.ReadString();
        string bStr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            decimal a = decimal.Parse(aStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal b = decimal.Parse(bStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal res = op switch
            {
                0 or 5 => a + b,
                1 or 6 => a - b,
                2 or 7 => a * b,
                3 => a / b,
                4 => a % b,
                _ => throw new RpcProtocolException($"不正な演算 op です: {op}")
            };
            return RpcOutcome.Ok(w => WriteDecimal(w, res));
        });
    }

    private static RpcOutcome HandleDecimalRound(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        byte decimals = reader.ReadU8();
        byte? modeRaw = reader.ReadOption(static r => r.ReadU8());
        reader.EnsureExhausted();

        MidpointRounding? mode = modeRaw.HasValue ? ParseRoundingMode(modeRaw.Value) : null;

        return HandlerRegistry.ExecuteDomain(() =>
        {
            decimal d = decimal.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal res = mode.HasValue ? decimal.Round(d, decimals, mode.Value) : decimal.Round(d, decimals);
            return RpcOutcome.Ok(w => WriteDecimal(w, res));
        });
    }

    private static RpcOutcome HandleDecimalIntegralOps(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            decimal d = decimal.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal tr = decimal.Truncate(d);
            decimal fl = decimal.Floor(d);
            decimal ce = decimal.Ceiling(d);
            decimal fr = d - tr;
            return RpcOutcome.Ok(w =>
            {
                WriteDecimal(w, tr);
                WriteDecimal(w, fl);
                WriteDecimal(w, ce);
                WriteDecimal(w, fr);
            });
        });
    }

    private static RpcOutcome HandleDecimalCompare(BinaryPayloadReader reader)
    {
        string aStr = reader.ReadString();
        string bStr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            decimal a = decimal.Parse(aStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            decimal b = decimal.Parse(bStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(a == b);
                w.WriteI32(Math.Sign(decimal.Compare(a, b)));
            });
        });
    }
}
