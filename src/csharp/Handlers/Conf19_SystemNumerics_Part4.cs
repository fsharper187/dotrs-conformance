using System.Globalization;
using System.Numerics;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-19 Part 4（BigInteger）の .NET 11 側ハンドラです。
/// </summary>
public sealed class Conf19_SystemNumerics_Part4 : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Numerics.BigInteger.Primitives", HandlePrimitives);
        registry.Register("System.Numerics.BigInteger.Inspect", HandleInspect);
        registry.Register("System.Numerics.BigInteger.GetByteCount", HandleGetByteCount);
        registry.Register("System.Numerics.BigInteger.Bytes", HandleBytes);
        registry.Register("System.Numerics.BigInteger.Arith", HandleArith);
        registry.Register("System.Numerics.BigInteger.Bitwise", HandleBitwise);
        registry.Register("System.Numerics.BigInteger.Format", HandleFormat);
        registry.Register("System.Numerics.BigInteger.Logs", HandleLogs);
    }

    private static BigInteger ParseDec(string s) => BigInteger.Parse(s, CultureInfo.InvariantCulture);
    private static string FmtDec(BigInteger bi) => bi.ToString("R", CultureInfo.InvariantCulture);

    private static RpcOutcome HandlePrimitives(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        return op switch
        {
            0 => PrimFromI64(r),
            1 => PrimFromU64(r),
            2 => PrimFromI128(r),
            3 => PrimFromU128(r),
            4 => PrimToI64(r),
            5 => PrimToU64(r),
            6 => PrimToI128(r),
            7 => PrimToU128(r),
            8 => PrimToF64(r),
            _ => throw new RpcProtocolException($"不正な BigInteger.Primitives op です: {op}")
        };
    }

    private static RpcOutcome PrimFromI64(BinaryPayloadReader r)
    {
        long v = r.ReadI64();
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => w.WriteString(FmtDec(new BigInteger(v))));
    }

    private static RpcOutcome PrimFromU64(BinaryPayloadReader r)
    {
        ulong v = r.ReadU64();
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => w.WriteString(FmtDec(new BigInteger(v))));
    }

    private static RpcOutcome PrimFromI128(BinaryPayloadReader r)
    {
        Int128 v = r.ReadI128();
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => w.WriteString(FmtDec((BigInteger)v)));
    }

    private static RpcOutcome PrimFromU128(BinaryPayloadReader r)
    {
        UInt128 v = r.ReadU128();
        r.EnsureExhausted();
        return RpcOutcome.Ok(w => w.WriteString(FmtDec((BigInteger)v)));
    }

    private static RpcOutcome PrimToI64(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        r.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            long v = checked((long)ParseDec(s));
            return RpcOutcome.Ok(w => w.WriteI64(v));
        });
    }

    private static RpcOutcome PrimToU64(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        r.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            ulong v = checked((ulong)ParseDec(s));
            return RpcOutcome.Ok(w => w.WriteU64(v));
        });
    }

    private static RpcOutcome PrimToI128(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        r.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            Int128 v = checked((Int128)ParseDec(s));
            return RpcOutcome.Ok(w => w.WriteI128(v));
        });
    }

    private static RpcOutcome PrimToU128(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        r.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            UInt128 v = checked((UInt128)ParseDec(s));
            return RpcOutcome.Ok(w => w.WriteU128(v));
        });
    }

    private static RpcOutcome PrimToF64(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        r.EnsureExhausted();
        double v = (double)ParseDec(s);
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(v)));
    }

    private static RpcOutcome HandleInspect(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        r.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            BigInteger bi = ParseDec(s);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(bi.Sign);
                w.WriteBool(bi.IsZero);
                w.WriteBool(bi.IsOne);
                w.WriteBool(bi.IsEven);
                w.WriteBool(bi.IsPowerOfTwo);
                w.WriteU64((ulong)bi.GetByteCount(isUnsigned: false));
                w.WriteU64((ulong)bi.GetBitLength());
            });
        });
    }

    private static RpcOutcome HandleGetByteCount(BinaryPayloadReader r)
    {
        string s = r.ReadString();
        bool isUnsigned = r.ReadBool();
        r.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            BigInteger bi = ParseDec(s);
            return RpcOutcome.Ok(w => w.WriteU64((ulong)bi.GetByteCount(isUnsigned)));
        });
    }

    private static RpcOutcome HandleBytes(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        bool isUnsigned = r.ReadBool();
        bool isBigEndian = r.ReadBool();
        if (op == 0)
        {
            string s = r.ReadString();
            r.EnsureExhausted();
            return HandlerRegistry.ExecuteDomain(() =>
            {
                BigInteger bi = ParseDec(s);
                byte[] bytes = bi.ToByteArray(isUnsigned, isBigEndian);
                var roundTrip = new BigInteger(bytes, isUnsigned, isBigEndian);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBytes(bytes);
                    w.WriteString(FmtDec(roundTrip));
                });
            });
        }
        if (op == 1)
        {
            byte[] bytes = r.ReadBytes();
            r.EnsureExhausted();
            var bi = new BigInteger(bytes, isUnsigned, isBigEndian);
            return RpcOutcome.Ok(w => w.WriteString(FmtDec(bi)));
        }
        throw new RpcProtocolException($"不正な BigInteger.Bytes op です: {op}");
    }

    private static RpcOutcome HandleArith(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        string aStr = r.ReadString();
        string bStr = r.ReadString();
        string cStr = r.ReadString();
        uint uExp = r.ReadU32();
        r.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            BigInteger a = ParseDec(aStr);
            BigInteger b = ParseDec(bStr);
            return op switch
            {
                0 => RpcOutcome.Ok(w => w.WriteString(FmtDec(a + b))),
                1 => RpcOutcome.Ok(w => w.WriteString(FmtDec(a - b))),
                2 => RpcOutcome.Ok(w => w.WriteString(FmtDec(a * b))),
                3 => RpcOutcome.Ok(w => w.WriteString(FmtDec(-a))),
                4 => RpcOutcome.Ok(w => w.WriteString(FmtDec(BigInteger.Abs(a)))),
                5 => RpcOutcome.Ok(w =>
                {
                    BigInteger q = BigInteger.DivRem(a, b, out BigInteger rem);
                    w.WriteString(FmtDec(q));
                    w.WriteString(FmtDec(rem));
                }),
                6 => RpcOutcome.Ok(w => w.WriteString(FmtDec(a / b))),
                7 => RpcOutcome.Ok(w => w.WriteString(FmtDec(a % b))),
                8 => RpcOutcome.Ok(w => w.WriteString(FmtDec(BigInteger.Pow(a, checked((int)uExp))))),
                9 => RpcOutcome.Ok(w => w.WriteString(FmtDec(BigInteger.ModPow(a, b, ParseDec(cStr))))),
                10 => RpcOutcome.Ok(w => w.WriteString(FmtDec(BigInteger.GreatestCommonDivisor(a, b)))),
                _ => throw new RpcProtocolException($"不正な BigInteger.Arith op です: {op}")
            };
        });
    }

    private static RpcOutcome HandleBitwise(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        string aStr = r.ReadString();
        string bStr = r.ReadString();
        int shift = r.ReadI32();
        r.EnsureExhausted();

        BigInteger a = ParseDec(aStr);
        BigInteger b = ParseDec(bStr);
        BigInteger res = op switch
        {
            0 => a & b,
            1 => a | b,
            2 => a ^ b,
            3 => ~a,
            4 => a << shift,
            5 => a >> shift,
            _ => throw new RpcProtocolException($"不正な BigInteger.Bitwise op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteString(FmtDec(res)));
    }

    private static RpcOutcome HandleFormat(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        string text = r.ReadString();
        r.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() => op switch
        {
            0 => RpcOutcome.Ok(w => w.WriteString(FmtDec(BigInteger.Parse(text, CultureInfo.InvariantCulture)))),
            1 => RpcOutcome.Ok(w =>
            {
                BigInteger bi = BigInteger.Parse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                w.WriteString(FmtDec(bi));
                w.WriteString(bi.ToString("X", CultureInfo.InvariantCulture));
            }),
            2 => RpcOutcome.Ok(w => w.WriteString(ParseDec(text).ToString("X", CultureInfo.InvariantCulture))),
            _ => throw new RpcProtocolException($"不正な BigInteger.Format op です: {op}")
        });
    }

    private static RpcOutcome HandleLogs(BinaryPayloadReader r)
    {
        byte op = r.ReadU8();
        string aStr = r.ReadString();
        double baseVal = BitConverter.UInt64BitsToDouble(r.ReadU64());
        r.EnsureExhausted();

        BigInteger a = ParseDec(aStr);
        double res = op switch
        {
            0 => BigInteger.Log(a),
            1 => BigInteger.Log(a, baseVal),
            2 => BigInteger.Log10(a),
            3 => BigInteger.Log(a, 2.0),
            _ => throw new RpcProtocolException($"不正な BigInteger.Logs op です: {op}")
        };
        return RpcOutcome.Ok(w => w.WriteU64(BitConverter.DoubleToUInt64Bits(res)));
    }
}
