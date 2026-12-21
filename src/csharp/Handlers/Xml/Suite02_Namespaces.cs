using System.Xml;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// Suite 02 (Namespaces): Namespaces in XML 1.0 検証ハンドラです。
/// </summary>
public sealed class Suite02_Namespaces : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Xml.Namespaces.ReadAllNodes", HandleReadAllNodes);
    }

    private static RpcOutcome HandleReadAllNodes(BinaryPayloadReader reader)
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
