using System.Text;
using System.Xml;
using System.Xml.Linq;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// RPC 経由の共通 XML 読み込み設定です。
/// </summary>
internal readonly record struct RpcReaderOptions(
    byte ConformanceLevel,
    byte DtdPolicy,
    bool CheckCharacters,
    bool IgnoreWhitespace,
    bool IgnoreComments,
    bool IgnoreProcessingInstructions,
    ulong MaxCharsFromEntities,
    ulong MaxCharsInDocument);

/// <summary>
/// .NET 11 XmlReader / XDocument の決定論的バイナリ直列化ユーティリティです。
/// </summary>
internal static class XmlCanonical
{
    public static readonly UTF8Encoding StrictUtf8NoBom = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    public static readonly UTF8Encoding StrictUtf8Bom = new(encoderShouldEmitUTF8Identifier: true, throwOnInvalidBytes: true);

    public static RpcReaderOptions ReadReaderOptions(BinaryPayloadReader reader)
    {
        return new RpcReaderOptions(
            ConformanceLevel: reader.ReadU8(),
            DtdPolicy: reader.ReadU8(),
            CheckCharacters: reader.ReadBool(),
            IgnoreWhitespace: reader.ReadBool(),
            IgnoreComments: reader.ReadBool(),
            IgnoreProcessingInstructions: reader.ReadBool(),
            MaxCharsFromEntities: reader.ReadU64(),
            MaxCharsInDocument: reader.ReadU64());
    }

    public static XmlReaderSettings BuildSettings(RpcReaderOptions opts)
    {
        var settings = new XmlReaderSettings
        {
            ConformanceLevel = opts.ConformanceLevel switch
            {
                0 => ConformanceLevel.Document,
                1 => ConformanceLevel.Fragment,
                2 => ConformanceLevel.Auto,
                _ => throw new RpcProtocolException($"未知の ConformanceLevel: {opts.ConformanceLevel}")
            },
            DtdProcessing = opts.DtdPolicy switch
            {
                0 => DtdProcessing.Prohibit,
                1 => DtdProcessing.Ignore,
                2 => DtdProcessing.Parse,
                _ => throw new RpcProtocolException($"未知の DtdPolicy: {opts.DtdPolicy}")
            },
            CheckCharacters = opts.CheckCharacters,
            IgnoreWhitespace = opts.IgnoreWhitespace,
            IgnoreComments = opts.IgnoreComments,
            IgnoreProcessingInstructions = opts.IgnoreProcessingInstructions,
            XmlResolver = null,
            MaxCharactersFromEntities = checked((long)opts.MaxCharsFromEntities),
            MaxCharactersInDocument = checked((long)opts.MaxCharsInDocument),
        };
        return settings;
    }

    public static XmlReader CreateReaderFromBytes(byte[] xmlBytes, RpcReaderOptions opts)
    {
        var ms = new MemoryStream(xmlBytes, writable: false);
        try
        {
            return XmlReader.Create(ms, BuildSettings(opts));
        }
        catch
        {
            ms.Dispose();
            throw;
        }
    }

    public static byte MapNodeType(XmlNodeType nt) => nt switch
    {
        XmlNodeType.None => 0,
        XmlNodeType.Element => 1,
        XmlNodeType.Attribute => 2,
        XmlNodeType.Text => 3,
        XmlNodeType.CDATA => 4,
        XmlNodeType.ProcessingInstruction => 7,
        XmlNodeType.Comment => 8,
        XmlNodeType.DocumentType => 10,
        XmlNodeType.Whitespace => 13,
        XmlNodeType.SignificantWhitespace => 14,
        XmlNodeType.EndElement => 15,
        XmlNodeType.XmlDeclaration => 17,
        _ => (byte)nt,
    };

    public static byte MapXmlSpace(XmlSpace space) => space switch
    {
        XmlSpace.None => 0,
        XmlSpace.Default => 1,
        XmlSpace.Preserve => 2,
        _ => 0,
    };

    public static void WriteCurrentNode(BinaryPayloadWriter writer, XmlReader reader)
    {
        byte nodeType = MapNodeType(reader.NodeType);
        string prefix = reader.Prefix;
        string localName = reader.LocalName;
        string nsUri = reader.NamespaceURI;
        string value = reader.Value;
        uint depth = checked((uint)reader.Depth);
        bool isEmpty = reader.IsEmptyElement;
        uint attrCount = checked((uint)reader.AttributeCount);
        byte xmlSpace = MapXmlSpace(reader.XmlSpace);
        string xmlLang = reader.XmlLang;

        var attrs = new List<(string Prefix, string LocalName, string NamespaceUri, string Value)>((int)attrCount);
        if (reader.HasAttributes)
        {
            if (reader.MoveToFirstAttribute())
            {
                do
                {
                    attrs.Add((reader.Prefix, reader.LocalName, reader.NamespaceURI, reader.Value));
                }
                while (reader.MoveToNextAttribute());
                reader.MoveToElement();
            }
        }

        writer.WriteU8(nodeType);
        writer.WriteString(prefix);
        writer.WriteString(localName);
        writer.WriteString(nsUri);
        writer.WriteString(value);
        writer.WriteU32(depth);
        writer.WriteBool(isEmpty);
        writer.WriteU32(checked((uint)attrs.Count));
        foreach (var attr in attrs)
        {
            writer.WriteString(attr.Prefix);
            writer.WriteString(attr.LocalName);
            writer.WriteString(attr.NamespaceUri);
            writer.WriteString(attr.Value);
        }
        writer.WriteU8(xmlSpace);
        writer.WriteString(xmlLang);
    }

    public static void WriteAllNodes(BinaryPayloadWriter writer, XmlReader reader)
    {
        var count = 0u;
        var temp = new BinaryPayloadWriter();
        while (reader.Read())
        {
            WriteCurrentNode(temp, reader);
            count++;
        }
        byte[] raw = temp.ToArray();
        writer.WriteU32(count);
        writer.WriteBytes(raw);
    }

    public static XDocument LoadXDocumentFromBytes(byte[] xmlBytes, RpcReaderOptions opts)
    {
        using var reader = CreateReaderFromBytes(xmlBytes, opts);
        return XDocument.Load(reader, LoadOptions.None);
    }

    public static void WriteXDocumentTree(BinaryPayloadWriter writer, XDocument doc)
    {
        if (doc.Declaration is { } decl)
        {
            writer.WriteBool(true);
            writer.WriteString(decl.Version ?? "1.0");
            writer.WriteOptionClass(string.IsNullOrEmpty(decl.Encoding) ? null : decl.Encoding, static (w, s) => w.WriteString(s));
            writer.WriteOptionClass(string.IsNullOrEmpty(decl.Standalone) ? null : decl.Standalone, static (w, s) => w.WriteString(s));
        }
        else
        {
            writer.WriteBool(false);
        }

        var nodes = doc.Nodes().ToList();
        WriteXNodeList(writer, nodes);
    }

    public static void WriteXNodeList(BinaryPayloadWriter writer, IReadOnlyList<XNode> nodes)
    {
        writer.WriteU32(checked((uint)nodes.Count));
        foreach (XNode node in nodes)
        {
            WriteXNode(writer, node);
        }
    }

    public static void WriteXNode(BinaryPayloadWriter writer, XNode node)
    {
        switch (node)
        {
            case XElement elem:
                writer.WriteU8(1);
                WriteXElement(writer, elem);
                break;
            case XCData cdata:
                writer.WriteU8(3);
                writer.WriteString(cdata.Value);
                break;
            case XText text:
                writer.WriteU8(2);
                writer.WriteString(text.Value);
                break;
            case XComment comment:
                writer.WriteU8(4);
                writer.WriteString(comment.Value);
                break;
            case XProcessingInstruction pi:
                writer.WriteU8(5);
                writer.WriteString(pi.Target);
                writer.WriteString(pi.Data);
                break;
            case XDocumentType dt:
                writer.WriteU8(6);
                writer.WriteString(dt.Name);
                writer.WriteOptionClass(dt.PublicId, static (w, s) => w.WriteString(s));
                writer.WriteOptionClass(dt.SystemId, static (w, s) => w.WriteString(s));
                writer.WriteOptionClass(dt.InternalSubset, static (w, s) => w.WriteString(s));
                break;
            default:
                throw new InvalidOperationException($"未対応の XNode 型です: {node.NodeType}");
        }
    }

    public static void WriteXElement(BinaryPayloadWriter writer, XElement elem)
    {
        writer.WriteString(elem.Name.NamespaceName);
        writer.WriteString(elem.Name.LocalName);

        var dataAttrs = elem.Attributes().Where(a => !a.IsNamespaceDeclaration).ToList();
        writer.WriteU32(checked((uint)dataAttrs.Count));
        foreach (XAttribute attr in dataAttrs)
        {
            writer.WriteString(attr.Name.NamespaceName);
            writer.WriteString(attr.Name.LocalName);
            writer.WriteString(attr.Value);
        }

        var children = elem.Nodes().ToList();
        WriteXNodeList(writer, children);
    }

    public static void WriteReaderStateSummary(BinaryPayloadWriter writer, XmlReader reader)
    {
        writer.WriteU8(MapNodeType(reader.NodeType));
        writer.WriteString(reader.Name);
        writer.WriteString(reader.Value);
        writer.WriteU32(checked((uint)reader.Depth));
        writer.WriteBool(reader.IsEmptyElement);
    }
}
