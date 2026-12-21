using System.IO.Compression;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 01 (Deflate &amp; ZLib): RFC 1951 / RFC 1950 圧縮・解凍ハンドラです。
/// </summary>
public sealed class Suite01_DeflateZLib : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Compression.Deflate.Compress", HandleDeflateCompress);
        registry.Register("Compression.Deflate.Decompress", HandleDeflateDecompress);
        registry.Register("Compression.ZLib.Compress", HandleZLibCompress);
        registry.Register("Compression.ZLib.Decompress", HandleZLibDecompress);
    }

    private static CompressionLevel DecodeLevel(byte tag) => tag switch
    {
        0 => CompressionLevel.NoCompression,
        1 => CompressionLevel.Fastest,
        2 => CompressionLevel.Optimal,
        3 => CompressionLevel.SmallestSize,
        _ => throw new RpcProtocolException($"未知の圧縮レベルタグです: {tag}"),
    };

    private static RpcOutcome HandleDeflateCompress(BinaryPayloadReader reader)
    {
        byte levelTag = reader.ReadU8();
        uint syncChunkSize = reader.ReadU32();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            CompressionLevel level = DecodeLevel(levelTag);
            using var output = new MemoryStream();
            using (var stream = new DeflateStream(output, level, leaveOpen: true))
            {
                WriteWithOptionalSyncFlush(stream, raw, syncChunkSize);
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output.ToArray()));
        });
    }

    private static RpcOutcome HandleDeflateDecompress(BinaryPayloadReader reader)
    {
        uint readChunkSize = reader.ReadU32();
        byte[] compressed = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(compressed, writable: false);
            using var stream = new DeflateStream(input, CompressionMode.Decompress, leaveOpen: true);
            byte[] decoded = ReadAllChunked(stream, readChunkSize);
            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }

    private static RpcOutcome HandleZLibCompress(BinaryPayloadReader reader)
    {
        byte levelTag = reader.ReadU8();
        uint syncChunkSize = reader.ReadU32();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            CompressionLevel level = DecodeLevel(levelTag);
            using var output = new MemoryStream();
            using (var stream = new ZLibStream(output, level, leaveOpen: true))
            {
                WriteWithOptionalSyncFlush(stream, raw, syncChunkSize);
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output.ToArray()));
        });
    }

    private static RpcOutcome HandleZLibDecompress(BinaryPayloadReader reader)
    {
        uint readChunkSize = reader.ReadU32();
        byte[] compressed = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(compressed, writable: false);
            using var stream = new ZLibStream(input, CompressionMode.Decompress, leaveOpen: true);
            byte[] decoded = ReadAllChunked(stream, readChunkSize);
            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }

    internal static void WriteWithOptionalSyncFlush(Stream stream, byte[] raw, uint syncChunkSize)
    {
        if (syncChunkSize == 0 || raw.Length == 0)
        {
            if (raw.Length > 0)
            {
                stream.Write(raw, 0, raw.Length);
            }
            return;
        }

        int step = checked((int)syncChunkSize);
        int offset = 0;
        while (offset < raw.Length)
        {
            int count = Math.Min(step, raw.Length - offset);
            stream.Write(raw, offset, count);
            stream.Flush();
            offset += count;
        }
    }

    internal static byte[] ReadAllChunked(Stream stream, uint readChunkSize)
    {
        using var output = new MemoryStream();
        if (readChunkSize == 0)
        {
            stream.CopyTo(output);
            return output.ToArray();
        }

        int bufSize = checked((int)Math.Clamp(readChunkSize, 1u, 1024u * 1024u));
        var buffer = new byte[bufSize];
        while (true)
        {
            int n = stream.Read(buffer, 0, buffer.Length);
            if (n == 0)
            {
                break;
            }
            output.Write(buffer, 0, n);
        }
        return output.ToArray();
    }
}
