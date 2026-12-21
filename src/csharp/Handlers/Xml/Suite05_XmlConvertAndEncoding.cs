using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// Suite 05 (XmlConvertAndEncoding): XmlConvert 型変換・名前変換・マルチ文字コード双方向突合ハンドラです。
/// </summary>
public sealed class Suite05_XmlConvertAndEncoding : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Xml.Convert.NameOps", HandleNameOps);
        registry.Register("Xml.Convert.XsdScalar", HandleXsdScalar);
        registry.Register("Xml.Encoding.Produce", HandleEncodingProduce);
        registry.Register("Xml.Encoding.Consume", HandleEncodingConsume);
    }

    private static RpcOutcome HandleNameOps(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        string input = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string res = op switch
            {
                0 => XmlConvert.EncodeName(input),
                1 => XmlConvert.EncodeLocalName(input),
                2 => XmlConvert.DecodeName(input),
                3 => XmlConvert.VerifyName(input),
                4 => XmlConvert.VerifyNCName(input),
                5 => XmlConvert.VerifyXmlChars(input),
                _ => throw new RpcProtocolException($"未知の NameOps op: {op}")
            };
            return RpcOutcome.Ok(w => w.WriteString(res));
        });
    }

    private static RpcOutcome HandleXsdScalar(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        string input = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() => kind switch
        {
            0 => HandleBool(input),
            1 => HandleI32(input),
            2 => HandleI64(input),
            3 => HandleU64(input),
            4 => HandleF32(input),
            5 => HandleF64(input),
            6 => HandleUtcDateTime(input),
            7 => HandleOffsetDateTime(input),
            8 => HandleDateOnly(input),
            9 => HandleTimeOnly(input),
            10 => HandleTimeSpan(input),
            _ => throw new RpcProtocolException($"未知の XsdScalar kind: {kind}")
        });
    }

    private static RpcOutcome HandleBool(string s)
    {
        bool v = XmlConvert.ToBoolean(s);
        string fmt = XmlConvert.ToString(v);
        return RpcOutcome.Ok(w =>
        {
            w.WriteBool(v);
            w.WriteString(fmt);
        });
    }

    private static RpcOutcome HandleI32(string s)
    {
        int v = XmlConvert.ToInt32(s);
        string fmt = XmlConvert.ToString(v);
        return RpcOutcome.Ok(w =>
        {
            w.WriteI32(v);
            w.WriteString(fmt);
        });
    }

    private static RpcOutcome HandleI64(string s)
    {
        long v = XmlConvert.ToInt64(s);
        string fmt = XmlConvert.ToString(v);
        return RpcOutcome.Ok(w =>
        {
            w.WriteI64(v);
            w.WriteString(fmt);
        });
    }

    private static RpcOutcome HandleU64(string s)
    {
        ulong v = XmlConvert.ToUInt64(s);
        string fmt = XmlConvert.ToString(v);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU64(v);
            w.WriteString(fmt);
        });
    }

    private static RpcOutcome HandleF32(string s)
    {
        float v = XmlConvert.ToSingle(s);
        uint bits = float.IsNaN(v) ? 0x7FC0_0000u : BitConverter.SingleToUInt32Bits(v);
        string fmt = XmlConvert.ToString(v);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU32(bits);
            w.WriteString(fmt);
        });
    }

    private static RpcOutcome HandleF64(string s)
    {
        double v = XmlConvert.ToDouble(s);
        ulong bits = double.IsNaN(v) ? 0x7FF8_0000_0000_0000UL : BitConverter.DoubleToUInt64Bits(v);
        string fmt = XmlConvert.ToString(v);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU64(bits);
            w.WriteString(fmt);
        });
    }

    private static RpcOutcome HandleUtcDateTime(string s)
    {
        DateTime dt = XmlConvert.ToDateTime(s, XmlDateTimeSerializationMode.Utc);
        long ms = new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
        return RpcOutcome.Ok(w => w.WriteI64(ms));
    }

    private static RpcOutcome HandleOffsetDateTime(string s)
    {
        DateTimeOffset dto = XmlConvert.ToDateTimeOffset(s);
        long ms = dto.ToUnixTimeMilliseconds();
        short offMin = checked((short)dto.Offset.TotalMinutes);
        return RpcOutcome.Ok(w =>
        {
            w.WriteI64(ms);
            w.WriteU16(unchecked((ushort)offMin));
        });
    }

    private static RpcOutcome HandleDateOnly(string s)
    {
        DateOnly d = DateOnly.ParseExact(s.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture);
        return RpcOutcome.Ok(w =>
        {
            w.WriteI32(d.Year);
            w.WriteU8(checked((byte)d.Month));
            w.WriteU8(checked((byte)d.Day));
        });
    }

    private static RpcOutcome HandleTimeOnly(string s)
    {
        TimeOnly t = TimeOnly.ParseExact(
            s.Trim(),
            ["HH:mm:ss", "HH:mm:ss.fff", "HH:mm:ss.ffffff", "HH:mm:ss.fffffff"],
            CultureInfo.InvariantCulture);
        return RpcOutcome.Ok(w =>
        {
            w.WriteU8(checked((byte)t.Hour));
            w.WriteU8(checked((byte)t.Minute));
            w.WriteU8(checked((byte)t.Second));
            w.WriteU16(checked((ushort)t.Millisecond));
        });
    }

    private static RpcOutcome HandleTimeSpan(string s)
    {
        TimeSpan ts = XmlConvert.ToTimeSpan(s);
        long ms = checked((long)Math.Round(ts.TotalMilliseconds));
        return RpcOutcome.Ok(w => w.WriteI64(ms));
    }

    private static RpcOutcome HandleEncodingProduce(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        string elemName = reader.ReadString();
        string attrName = reader.ReadString();
        string attrVal = reader.ReadString();
        string bodyText = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveXmlEncoding(encId);
            var settings = new XmlWriterSettings
            {
                Encoding = enc,
                Indent = false,
                OmitXmlDeclaration = false,
                CheckCharacters = true,
                NewLineHandling = NewLineHandling.Entitize,
            };

            using var ms = new MemoryStream();
            using (XmlWriter xw = XmlWriter.Create(ms, settings))
            {
                xw.WriteStartDocument();
                xw.WriteStartElement(elemName);
                xw.WriteAttributeString(attrName, attrVal);
                xw.WriteString(bodyText);
                xw.WriteEndElement();
                xw.WriteEndDocument();
                xw.Flush();
            }

            byte[] raw = ms.ToArray();
            return RpcOutcome.Ok(w => w.WriteBytes(raw));
        });
    }

    private static RpcOutcome HandleEncodingConsume(BinaryPayloadReader reader)
    {
        byte[] xmlBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var opts = new RpcReaderOptions(
                ConformanceLevel: 0,
                DtdPolicy: 0,
                CheckCharacters: true,
                IgnoreWhitespace: false,
                IgnoreComments: false,
                IgnoreProcessingInstructions: false,
                MaxCharsFromEntities: 1_048_576,
                MaxCharsInDocument: 67_108_864);

            return RpcOutcome.Ok(w =>
            {
                using (XmlReader xr = XmlCanonical.CreateReaderFromBytes(xmlBytes, opts))
                {
                    // エンコーディング宣言文字列の大小差/別名差を避けるため宣言を除く要素・属性・本文を検証
                    while (xr.Read())
                    {
                        if (xr.NodeType == XmlNodeType.XmlDeclaration)
                        {
                            continue;
                        }
                        XmlCanonical.WriteCurrentNode(w, xr);
                    }
                }
                XDocument doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, opts);
                XmlCanonical.WriteXNodeList(w, doc.Nodes().ToList());
            });
        });
    }

    private static Encoding ResolveXmlEncoding(byte encId) => encId switch
    {
        0 => new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true),
        1 => new UTF8Encoding(encoderShouldEmitUTF8Identifier: true, throwOnInvalidBytes: true),
        2 => new UnicodeEncoding(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true),
        3 => new UnicodeEncoding(bigEndian: false, byteOrderMark: true, throwOnInvalidBytes: true),
        4 => new UnicodeEncoding(bigEndian: true, byteOrderMark: false, throwOnInvalidBytes: true),
        5 => new UnicodeEncoding(bigEndian: true, byteOrderMark: true, throwOnInvalidBytes: true),
        6 => Encoding.GetEncoding(932, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback),
        7 => Encoding.GetEncoding(51932, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback),
        8 => Encoding.GetEncoding(50220, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback),
        9 => Encoding.GetEncoding(28591, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback),
        _ => throw new RpcProtocolException($"未知の Encoding ID: {encId}")
    };
}
