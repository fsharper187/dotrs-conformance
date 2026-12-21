using System.Text;
using System.Xml;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// Suite 03 (XmlWriterInterop): 双方向クロス生成・読込検証ハンドラです。
/// </summary>
public sealed class Suite03_XmlWriterInterop : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Xml.Writer.Produce", HandleProduce);
        registry.Register("Xml.Writer.ConsumeVerify", HandleConsumeVerify);
    }

    private static RpcOutcome HandleProduce(BinaryPayloadReader reader)
    {
        bool indent = reader.ReadBool();
        string indentChars = reader.ReadString();
        string newLineChars = reader.ReadString();
        bool omitDecl = reader.ReadBool();
        byte conformanceRaw = reader.ReadU8();
        uint opCount = reader.ReadU32();
        var ops = new List<WriterCommand>((int)opCount);
        for (uint i = 0; i < opCount; i++)
        {
            byte kind = reader.ReadU8();
            string s1 = reader.ReadString();
            string s2 = reader.ReadString();
            string s3 = reader.ReadString();
            string s4 = reader.ReadString();
            bool b1 = reader.ReadBool();
            ops.Add(new WriterCommand(kind, s1, s2, s3, s4, b1));
        }
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var settings = new XmlWriterSettings
            {
                Indent = indent,
                IndentChars = indentChars,
                NewLineChars = newLineChars,
                OmitXmlDeclaration = omitDecl,
                Encoding = XmlCanonical.StrictUtf8NoBom,
                NewLineHandling = NewLineHandling.Entitize,
                CheckCharacters = true,
                ConformanceLevel = conformanceRaw switch
                {
                    0 => ConformanceLevel.Document,
                    1 => ConformanceLevel.Fragment,
                    _ => throw new RpcProtocolException($"未知の ConformanceLevel: {conformanceRaw}")
                },
            };

            using var ms = new MemoryStream();
            using (XmlWriter xw = XmlWriter.Create(ms, settings))
            {
                foreach (WriterCommand cmd in ops)
                {
                    ExecuteCommand(xw, cmd);
                }
                xw.Flush();
            }

            byte[] produced = ms.ToArray();
            return RpcOutcome.Ok(w => w.WriteBytes(produced));
        });
    }

    private static void ExecuteCommand(XmlWriter xw, WriterCommand cmd)
    {
        switch (cmd.Kind)
        {
            case 0:
                xw.WriteStartDocument();
                break;
            case 1:
                xw.WriteStartDocument(cmd.B1);
                break;
            case 2:
                xw.WriteEndDocument();
                break;
            case 3:
                xw.WriteStartElement(cmd.S1);
                break;
            case 4:
                if (string.IsNullOrEmpty(cmd.S1))
                {
                    xw.WriteStartElement(cmd.S2, cmd.S3);
                }
                else
                {
                    xw.WriteStartElement(cmd.S1, cmd.S2, cmd.S3);
                }
                break;
            case 5:
                xw.WriteEndElement();
                break;
            case 6:
                xw.WriteFullEndElement();
                break;
            case 7:
                WriteAttrByQName(xw, cmd.S1, cmd.S2);
                break;
            case 8:
                xw.WriteAttributeString(string.IsNullOrEmpty(cmd.S1) ? null : cmd.S1, cmd.S2, string.IsNullOrEmpty(cmd.S3) ? null : cmd.S3, cmd.S4);
                break;
            case 9:
                xw.WriteElementString(cmd.S1, cmd.S2);
                break;
            case 10:
                xw.WriteString(cmd.S1);
                break;
            case 11:
                xw.WriteCData(cmd.S1);
                break;
            case 12:
                xw.WriteComment(cmd.S1);
                break;
            case 13:
                xw.WriteProcessingInstruction(cmd.S1, cmd.S2);
                break;
            default:
                throw new RpcProtocolException($"未知の WriterCommand kind: {cmd.Kind}");
        }
    }

    private static void WriteAttrByQName(XmlWriter xw, string qname, string value)
    {
        if (qname == "xmlns")
        {
            xw.WriteAttributeString(null, "xmlns", "http://www.w3.org/2000/xmlns/", value);
            return;
        }
        int colon = qname.IndexOf(':');
        if (colon > 0)
        {
            string pfx = qname[..colon];
            string loc = qname[(colon + 1)..];
            if (pfx == "xmlns")
            {
                xw.WriteAttributeString("xmlns", loc, "http://www.w3.org/2000/xmlns/", value);
                return;
            }
            if (pfx == "xml")
            {
                xw.WriteAttributeString("xml", loc, "http://www.w3.org/XML/1998/namespace", value);
                return;
            }
            xw.WriteAttributeString(pfx, loc, null, value);
            return;
        }
        xw.WriteAttributeString(qname, value);
    }

    private static RpcOutcome HandleConsumeVerify(BinaryPayloadReader reader)
    {
        bool ignoreWhitespace = reader.ReadBool();
        bool verifyXDoc = reader.ReadBool();
        byte conformanceRaw = reader.ReadU8();
        byte[] xmlBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var opts = new RpcReaderOptions(
                ConformanceLevel: conformanceRaw,
                DtdPolicy: 0,
                CheckCharacters: true,
                IgnoreWhitespace: ignoreWhitespace,
                IgnoreComments: false,
                IgnoreProcessingInstructions: false,
                MaxCharsFromEntities: 1_048_576,
                MaxCharsInDocument: 67_108_864);

            return RpcOutcome.Ok(w =>
            {
                using (XmlReader xr = XmlCanonical.CreateReaderFromBytes(xmlBytes, opts))
                {
                    XmlCanonical.WriteAllNodes(w, xr);
                }

                if (verifyXDoc && conformanceRaw == 0)
                {
                    w.WriteBool(true);
                    var docOpts = opts with { IgnoreWhitespace = true };
                    var doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, docOpts);
                    XmlCanonical.WriteXDocumentTree(w, doc);
                }
                else
                {
                    w.WriteBool(false);
                }
            });
        });
    }

    private readonly record struct WriterCommand(byte Kind, string S1, string S2, string S3, string S4, bool B1);
}
