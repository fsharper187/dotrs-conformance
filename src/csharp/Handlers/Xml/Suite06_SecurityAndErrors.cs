using System.Xml;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// Suite 06 (SecurityAndErrors): DTD / XXE / Billion Laughs / 不正 XML 遮断検証ハンドラです。
/// </summary>
public sealed class Suite06_SecurityAndErrors : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Xml.Security.ParseAndDrain", HandleParseAndDrain);
    }

    private static RpcOutcome HandleParseAndDrain(BinaryPayloadReader reader)
    {
        RpcReaderOptions opts = XmlCanonical.ReadReaderOptions(reader);
        byte[] xmlBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using XmlReader xr = XmlCanonical.CreateReaderFromBytes(xmlBytes, opts);
            return RpcOutcome.Ok(w => XmlCanonical.WriteAllNodes(w, xr));
        });
    }
}
