using System.IO.Compression;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 03 (Zstandard): .NET 11 ZstandardStream / ZstandardDictionary / Decoder ハンドラです。
/// </summary>
public sealed class Suite03_Zstandard : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Compression.Zstd.Compress", HandleZstdCompress);
        registry.Register("Compression.Zstd.Decompress", HandleZstdDecompress);
        registry.Register("Compression.Zstd.CompressWithDict", HandleZstdCompressWithDict);
        registry.Register("Compression.Zstd.DecompressWithDict", HandleZstdDecompressWithDict);
        registry.Register("Compression.Zstd.DecompressWithWindowLimit", HandleZstdDecompressWithWindowLimit);
    }

    private static RpcOutcome HandleZstdCompress(BinaryPayloadReader reader)
    {
        int quality = reader.ReadI32();
        bool appendChecksum = reader.ReadBool();
        byte[][] frames = reader.ReadBytesArray();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var output = new MemoryStream();
            for (int i = 0; i < frames.Length; i++)
            {
                var options = new ZstandardCompressionOptions
                {
                    Quality = quality,
                    AppendChecksum = appendChecksum,
                };
                using var stream = new ZstandardStream(output, options, leaveOpen: true);
                byte[] frameData = frames[i];
                if (frameData.Length > 0)
                {
                    stream.Write(frameData, 0, frameData.Length);
                }
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output.ToArray()));
        });
    }

    private static RpcOutcome HandleZstdDecompress(BinaryPayloadReader reader)
    {
        uint readChunkSize = reader.ReadU32();
        byte[] compressed = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(compressed, writable: false);
            using var stream = new ZstandardStream(input, CompressionMode.Decompress, leaveOpen: true);
            byte[] decoded = Suite01_DeflateZLib.ReadAllChunked(stream, readChunkSize);
            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }

    private static RpcOutcome HandleZstdCompressWithDict(BinaryPayloadReader reader)
    {
        byte[] dictBytes = reader.ReadBytes();
        bool isRawDict = reader.ReadBool();
        int quality = reader.ReadI32();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var options = new ZstandardCompressionOptions
            {
                Quality = quality,
                AppendChecksum = true,
            };

            byte[] compressed;
            if (isRawDict)
            {
                using var encoder = new ZstandardEncoder(options);
                encoder.SetPrefix(dictBytes);
                using var output = new MemoryStream();
                using (var stream = new ZstandardStream(output, encoder, leaveOpen: true))
                {
                    if (raw.Length > 0)
                    {
                        stream.Write(raw, 0, raw.Length);
                    }
                }
                compressed = output.ToArray();
            }
            else
            {
                using ZstandardDictionary dict = ZstandardDictionary.Create(dictBytes, quality);
                options.Dictionary = dict;
                using var output = new MemoryStream();
                using (var stream = new ZstandardStream(output, options, leaveOpen: true))
                {
                    if (raw.Length > 0)
                    {
                        stream.Write(raw, 0, raw.Length);
                    }
                }
                compressed = output.ToArray();
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(dictBytes);
                w.WriteBool(isRawDict);
                w.WriteBytes(compressed);
            });
        });
    }

    private static RpcOutcome HandleZstdDecompressWithDict(BinaryPayloadReader reader)
    {
        byte[] dictBytes = reader.ReadBytes();
        bool isRawDict = reader.ReadBool();
        byte[] compressed = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] decoded;
            if (isRawDict)
            {
                using var decoder = new ZstandardDecoder();
                decoder.SetPrefix(dictBytes);
                using var input = new MemoryStream(compressed, writable: false);
                using var stream = new ZstandardStream(input, decoder, leaveOpen: true);
                decoded = Suite01_DeflateZLib.ReadAllChunked(stream, 0);
            }
            else
            {
                using ZstandardDictionary dict = ZstandardDictionary.Create(dictBytes);
                using var input = new MemoryStream(compressed, writable: false);
                using var stream = new ZstandardStream(input, CompressionMode.Decompress, dict, leaveOpen: true);
                decoded = Suite01_DeflateZLib.ReadAllChunked(stream, 0);
            }

            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }

    private static RpcOutcome HandleZstdDecompressWithWindowLimit(BinaryPayloadReader reader)
    {
        ulong maxWindowBytes = reader.ReadU64();
        byte[] compressed = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int maxLog = ZstandardCompressionOptions.MinWindowLog2;
            while (maxLog < ZstandardCompressionOptions.MaxWindowLog2 && (1UL << (maxLog + 1)) <= maxWindowBytes)
            {
                maxLog++;
            }

            var options = new ZstandardDecompressionOptions
            {
                MaxWindowLog2 = maxLog,
            };
            using var input = new MemoryStream(compressed, writable: false);
            using var stream = new ZstandardStream(input, options, leaveOpen: true);
            byte[] decoded = Suite01_DeflateZLib.ReadAllChunked(stream, 0);
            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }
}
