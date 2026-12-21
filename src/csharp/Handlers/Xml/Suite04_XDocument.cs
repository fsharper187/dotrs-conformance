using System.Xml;
using System.Xml.Linq;
using System.Xml.XPath;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// Suite 04 (XDocument): ツリーモデル・クエリ・編集・SaveOptions 双方向整形・XPath 突合ハンドラです。
/// </summary>
public sealed class Suite04_XDocument : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Xml.XDoc.ClarkName", HandleClarkName);
        registry.Register("Xml.XDoc.Query", HandleQuery);
        registry.Register("Xml.XDoc.Mutate", HandleMutate);
        registry.Register("Xml.XDoc.FormatProduce", HandleFormatProduce);
        registry.Register("Xml.XDoc.ReparseVerify", HandleReparseVerify);
        registry.Register("Xml.XDoc.XPath", HandleXPath);
    }

    private static RpcOutcome HandleClarkName(BinaryPayloadReader reader)
    {
        string raw = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (raw.Contains(':') && !raw.StartsWith('{'))
            {
                throw new XmlException($"NCName にコロンを含めることはできません: {raw}");
            }
            XName xn = XName.Get(raw);
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(xn.NamespaceName);
                w.WriteString(xn.LocalName);
                w.WriteString(xn.ToString());
            });
        });
    }

    private static RpcOutcome HandleQuery(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        byte[] xmlBytes = reader.ReadBytes();
        string arg1 = reader.ReadString();
        string arg2 = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var opts = DefaultDocOpts();
            XDocument doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, opts);
            XElement root = doc.Root ?? throw new InvalidOperationException("ルート要素が存在しません");
            XElement target = string.IsNullOrEmpty(arg2)
                ? root
                : (root.Descendants(XName.Get(arg2)).FirstOrDefault()
                    ?? throw new InvalidOperationException($"対象要素が見つかりません: {arg2}"));

            return op switch
            {
                0 => RpcOutcome.Ok(w => w.WriteString(root.Value)),
                1 => RpcOutcome.Ok(w => w.WriteStringArray(root.Elements().Select(e => e.Name.ToString()).ToList())),
                2 => RpcOutcome.Ok(w => w.WriteStringArray(root.Elements(XName.Get(arg1)).Select(e => e.Value).ToList())),
                3 => RpcOutcome.Ok(w => w.WriteStringArray(root.Descendants().Select(e => e.Name.ToString()).ToList())),
                4 => RpcOutcome.Ok(w => w.WriteStringArray(root.Descendants(XName.Get(arg1)).Select(e => e.Value).ToList())),
                5 => RpcOutcome.Ok(w => w.WriteOptionClass(root.Attribute(XName.Get(arg1))?.Value, static (pw, s) => pw.WriteString(s))),
                6 => RpcOutcome.Ok(w => w.WriteString(target.GetDefaultNamespace().NamespaceName)),
                7 => RpcOutcome.Ok(w => w.WriteOptionClass(target.GetNamespaceOfPrefix(arg1)?.NamespaceName, static (pw, s) => pw.WriteString(s))),
                8 => RpcOutcome.Ok(w => w.WriteOptionClass(target.GetPrefixOfNamespace(XNamespace.Get(arg1)), static (pw, s) => pw.WriteString(s))),
                _ => throw new RpcProtocolException($"未知の Query op: {op}")
            };
        });
    }

    private static RpcOutcome HandleMutate(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        byte[] xmlBytes = reader.ReadBytes();
        string arg1 = reader.ReadString();
        string arg2 = reader.ReadString();
        bool hasArg2 = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            XDocument doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, DefaultDocOpts());
            XElement root = doc.Root ?? throw new InvalidOperationException("ルート要素が存在しません");

            switch (op)
            {
                case 0:
                    root.SetValue(arg1);
                    break;
                case 1:
                    root.SetValue(string.Empty);
                    break;
                case 2:
                case 3:
                    root.SetAttributeValue(XName.Get(arg1), hasArg2 ? arg2 : null);
                    break;
                case 4:
                    root.SetAttributeValue(XName.Get(arg1), null);
                    break;
                case 5:
                    root.Add(new XElement(XName.Get(arg1), arg2));
                    break;
                case 6:
                    root.RemoveNodes();
                    break;
                default:
                    throw new RpcProtocolException($"未知の Mutate op: {op}");
            }

            return RpcOutcome.Ok(w => XmlCanonical.WriteXDocumentTree(w, doc));
        });
    }

    private static RpcOutcome HandleFormatProduce(BinaryPayloadReader reader)
    {
        byte saveOptRaw = reader.ReadU8();
        byte[] xmlBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            XDocument doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, DefaultDocOpts());
            bool indent = saveOptRaw != 1;
            var settings = new XmlWriterSettings
            {
                Indent = indent,
                IndentChars = "  ",
                NewLineChars = "\n",
                OmitXmlDeclaration = doc.Declaration is null,
                Encoding = XmlCanonical.StrictUtf8NoBom,
                NewLineHandling = NewLineHandling.Entitize,
                CheckCharacters = true,
            };
            using var ms = new MemoryStream();
            using (XmlWriter xw = XmlWriter.Create(ms, settings))
            {
                doc.Save(xw);
                xw.Flush();
            }
            byte[] produced = ms.ToArray();
            return RpcOutcome.Ok(w => w.WriteBytes(produced));
        });
    }

    private static RpcOutcome HandleReparseVerify(BinaryPayloadReader reader)
    {
        byte[] xmlBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            XDocument doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, DefaultDocOpts());
            return RpcOutcome.Ok(w => XmlCanonical.WriteXDocumentTree(w, doc));
        });
    }

    private static RpcOutcome HandleXPath(BinaryPayloadReader reader)
    {
        byte[] xmlBytes = reader.ReadBytes();
        string expr = reader.ReadString();
        uint nsCount = reader.ReadU32();
        var nsMgr = new XmlNamespaceManager(new NameTable());
        for (uint i = 0; i < nsCount; i++)
        {
            string pfx = reader.ReadString();
            string uri = reader.ReadString();
            nsMgr.AddNamespace(pfx, uri);
        }
        bool isValueMode = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (string.IsNullOrWhiteSpace(expr))
            {
                throw new XPathException("XPath 式が空文字列です");
            }
            XDocument doc = XmlCanonical.LoadXDocumentFromBytes(xmlBytes, DefaultDocOpts());
            if (isValueMode)
            {
                object eval = doc.XPathEvaluate(expr, nsMgr);
                var vals = new List<string>();
                if (eval is IEnumerable<object> seq)
                {
                    foreach (object item in seq)
                    {
                        switch (item)
                        {
                            case XAttribute attr:
                                vals.Add(attr.Value);
                                break;
                            case XElement elem:
                                vals.Add(elem.Value);
                                break;
                            case XText txt:
                                vals.Add(txt.Value);
                                break;
                        }
                    }
                }
                return RpcOutcome.Ok(w => w.WriteStringArray(vals));
            }

            var elems = doc.XPathSelectElements(expr, nsMgr).ToList();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)elems.Count));
                foreach (XElement e in elems)
                {
                    w.WriteString(e.Name.NamespaceName);
                    w.WriteString(e.Name.LocalName);
                    w.WriteString(e.Value);
                }
            });
        });
    }

    private static RpcReaderOptions DefaultDocOpts() => new(
        ConformanceLevel: 0,
        DtdPolicy: 0,
        CheckCharacters: true,
        IgnoreWhitespace: true,
        IgnoreComments: false,
        IgnoreProcessingInstructions: false,
        MaxCharsFromEntities: 1_048_576,
        MaxCharsInDocument: 67_108_864);
}
