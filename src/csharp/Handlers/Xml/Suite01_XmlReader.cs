using System.Xml;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Xml;

/// <summary>
/// Suite 01 (XmlReader): Pull 型ストリーミング解析およびナビゲーション API ハンドラです。
/// </summary>
public sealed class Suite01_XmlReader : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Xml.Reader.ReadAllNodes", HandleReadAllNodes);
        registry.Register("Xml.Reader.NavigateOps", HandleNavigateOps);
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

    private static RpcOutcome HandleNavigateOps(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        RpcReaderOptions opts = XmlCanonical.ReadReaderOptions(reader);
        byte[] xmlBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using XmlReader xr = XmlCanonical.CreateReaderFromBytes(xmlBytes, opts);
            return op switch
            {
                0 => RunMoveToContent(xr),
                1 or 2 or 3 or 4 => RunReadElementContent(xr),
                5 => RunSkipNestedAndEmpty(xr),
                _ => throw new RpcProtocolException($"未知の NavigateOps op: {op}")
            };
        });
    }

    private static RpcOutcome RunMoveToContent(XmlReader xr)
    {
        XmlNodeType nt = xr.MoveToContent();
        return RpcOutcome.Ok(w =>
        {
            w.WriteU8(XmlCanonical.MapNodeType(nt));
            XmlCanonical.WriteReaderStateSummary(w, xr);
        });
    }

    private static RpcOutcome RunReadElementContent(XmlReader xr)
    {
        _ = xr.MoveToContent();
        string content = xr.ReadElementContentAsString();
        return RpcOutcome.Ok(w =>
        {
            w.WriteString(content);
            XmlCanonical.WriteReaderStateSummary(w, xr);
        });
    }

    private static RpcOutcome RunSkipNestedAndEmpty(XmlReader xr)
    {
        _ = xr.MoveToContent(); // <root>
        bool entered = xr.Read();
        if (!entered)
        {
            throw new InvalidOperationException("ルート子要素へ到達できませんでした");
        }
        _ = xr.MoveToContent(); // <skip1>
        xr.Skip();
        _ = xr.MoveToContent(); // <empty/>
        xr.Skip();
        _ = xr.MoveToContent(); // <target>
        string targetName = xr.Name;
        string targetContent = xr.ReadElementContentAsString();
        return RpcOutcome.Ok(w =>
        {
            w.WriteString(targetName);
            w.WriteString(targetContent);
            XmlCanonical.WriteReaderStateSummary(w, xr);
        });
    }
}
