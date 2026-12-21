using System.IO.Compression;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 02 (GZip): RFC 1952 単一・連結マルチメンバー圧縮・解凍ハンドラです。
/// </summary>
public sealed class Suite02_GZip : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Compression.GZip.Compress", HandleGZipCompress);
        registry.Register("Compression.GZip.Decompress", HandleGZipDecompress);
    }

    private static CompressionLevel DecodeLevel(byte tag) => tag switch
    {
        0 => CompressionLevel.NoCompression,
        1 => CompressionLevel.Fastest,
        2 => CompressionLevel.Optimal,
        3 => CompressionLevel.SmallestSize,
        _ => throw new RpcProtocolException($"未知の圧縮レベルタグです: {tag}"),
    };

    private static RpcOutcome HandleGZipCompress(BinaryPayloadReader reader)
    {
        byte levelTag = reader.ReadU8();
        byte[][] members = reader.ReadBytesArray();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            CompressionLevel level = DecodeLevel(levelTag);
            using var output = new MemoryStream();
            for (int i = 0; i < members.Length; i++)
            {
                using var stream = new GZipStream(output, level, leaveOpen: true);
                byte[] chunk = members[i];
                if (chunk.Length > 0)
                {
                    stream.Write(chunk, 0, chunk.Length);
                }
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output.ToArray()));
        });
    }

    private static RpcOutcome HandleGZipDecompress(BinaryPayloadReader reader)
    {
        uint readChunkSize = reader.ReadU32();
        byte[] compressed = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(compressed, writable: false);
            using var stream = new GZipStream(input, CompressionMode.Decompress, leaveOpen: true);
            byte[] decoded = Suite01_DeflateZLib.ReadAllChunked(stream, readChunkSize);
            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }
}
