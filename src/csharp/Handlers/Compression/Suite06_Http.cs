using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 06 (Http): .NET 11 圧縮レスポンスペイロード生成・基準復元ハンドラです。
/// </summary>
public sealed class Suite06_Http : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Net.Http.CompressPayload", HandleCompressPayload);
        registry.Register("Net.Http.DecompressReference", HandleDecompressReference);
        registry.Register("Net.Http.DecompressHttpBody", HandleDecompressHttpBody);
    }

    private static RpcOutcome HandleCompressPayload(BinaryPayloadReader reader)
    {
        byte encodingMode = reader.ReadU8();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            (string contentEncoding, byte[] encoded) = encodingMode switch
            {
                0 => ("gzip", CompressGZip(raw)),
                1 => ("deflate", CompressZLib(raw)),
                2 => ("deflate", CompressRawDeflate(raw)),
                3 => ("zstd", CompressZstd(raw)),
                4 => ("gzip, zstd", CompressZstd(CompressGZip(raw))),
                _ => throw new InvalidOperationException($"未知の HTTP encodingMode です: {encodingMode}"),
            };

            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(encodingMode);
                w.WriteString(contentEncoding);
                w.WriteBytes(encoded);
            });
        });
    }

    private static RpcOutcome HandleDecompressReference(BinaryPayloadReader reader)
    {
        uint chunkSize = reader.ReadU32();
        byte deliveryMode = reader.ReadU8();
        byte encodingMode = reader.ReadU8();
        string contentEncoding = reader.ReadString();
        byte[] encoded = reader.ReadBytes();
        reader.EnsureExhausted();
        _ = chunkSize;
        _ = deliveryMode;
        _ = contentEncoding;

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] decoded = encodingMode switch
            {
                0 => DecompressGZip(encoded),
                1 => DecompressZLib(encoded),
                2 => DecompressRawDeflate(encoded),
                3 => DecompressZstd(encoded),
                4 => DecompressGZip(DecompressZstd(encoded)),
                _ => throw new InvalidOperationException($"未知の HTTP encodingMode です: {encodingMode}"),
            };

            return RpcOutcome.Ok(w => w.WriteBytes(decoded));
        });
    }

    private static RpcOutcome HandleDecompressHttpBody(BinaryPayloadReader reader)
    {
        string contentEncoding = reader.ReadString();
        bool chunked = reader.ReadBool();
        byte deliveryMode = reader.ReadU8();
        byte[] rawBody = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            Task serverTask = Task.Run(() =>
            {
                using TcpClient conn = listener.AcceptTcpClient();
                using NetworkStream ns = conn.GetStream();
                byte[] reqBuf = new byte[4096];
                int reqRead = 0;
                while (reqRead < reqBuf.Length)
                {
                    int n = ns.Read(reqBuf, reqRead, reqBuf.Length - reqRead);
                    if (n <= 0)
                    {
                        break;
                    }
                    reqRead += n;
                    if (reqBuf.AsSpan(0, reqRead).IndexOf("\r\n\r\n"u8) >= 0)
                    {
                        break;
                    }
                }

                if (chunked)
                {
                    string head =
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: {contentEncoding}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    byte[] headBytes = Encoding.ASCII.GetBytes(head);
                    ns.Write(headBytes, 0, headBytes.Length);
                    if (rawBody.Length > 0)
                    {
                        byte[] sizeBytes = Encoding.ASCII.GetBytes($"{rawBody.Length:x}\r\n");
                        ns.Write(sizeBytes, 0, sizeBytes.Length);
                        ns.Write(rawBody, 0, rawBody.Length);
                        ns.Write("\r\n"u8);
                    }
                    ns.Write("0\r\n\r\n"u8);
                    ns.Flush();
                }
                else
                {
                    string head =
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: {contentEncoding}\r\nContent-Length: {rawBody.Length}\r\nConnection: close\r\n\r\n";
                    byte[] headBytes = Encoding.ASCII.GetBytes(head);
                    ns.Write(headBytes, 0, headBytes.Length);
                    if (rawBody.Length > 0)
                    {
                        ns.Write(rawBody, 0, rawBody.Length);
                    }
                    ns.Flush();
                }
            });

            try
            {
                using var handler = new SocketsHttpHandler
                {
                    AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Zstandard,
                    UseProxy = false,
                };
                using var client = new HttpClient(handler);
                string url = $"http://127.0.0.1:{port}/payload";

                byte[] decoded;
                if (deliveryMode == 1)
                {
                    using HttpResponseMessage resp = client
                        .GetAsync(url, HttpCompletionOption.ResponseHeadersRead)
                        .GetAwaiter()
                        .GetResult();
                    resp.EnsureSuccessStatusCode();
                    using Stream stream = resp.Content.ReadAsStream();
                    decoded = Suite01_DeflateZLib.ReadAllChunked(stream, 16);
                }
                else
                {
                    decoded = client.GetByteArrayAsync(url).GetAwaiter().GetResult();
                }

                return RpcOutcome.Ok(w => w.WriteBytes(decoded));
            }
            finally
            {
                listener.Stop();
                try
                {
                    serverTask.GetAwaiter().GetResult();
                }
                catch
                {
                    // サーバー側の切断例外はクライアント側結果の報告を妨げない
                }
            }
        });
    }

    private static byte[] CompressGZip(byte[] raw)
    {
        using var output = new MemoryStream();
        using (var s = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            if (raw.Length > 0)
            {
                s.Write(raw, 0, raw.Length);
            }
        }
        return output.ToArray();
    }

    private static byte[] CompressZLib(byte[] raw)
    {
        using var output = new MemoryStream();
        using (var s = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            if (raw.Length > 0)
            {
                s.Write(raw, 0, raw.Length);
            }
        }
        return output.ToArray();
    }

    private static byte[] CompressRawDeflate(byte[] raw)
    {
        using var output = new MemoryStream();
        using (var s = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            if (raw.Length > 0)
            {
                s.Write(raw, 0, raw.Length);
            }
        }
        return output.ToArray();
    }

    private static byte[] CompressZstd(byte[] raw)
    {
        using var output = new MemoryStream();
        var options = new ZstandardCompressionOptions
        {
            Quality = 3,
            AppendChecksum = true,
        };
        using (var s = new ZstandardStream(output, options, leaveOpen: true))
        {
            if (raw.Length > 0)
            {
                s.Write(raw, 0, raw.Length);
            }
        }
        return output.ToArray();
    }

    private static byte[] DecompressGZip(byte[] data)
    {
        using var input = new MemoryStream(data, writable: false);
        using var s = new GZipStream(input, CompressionMode.Decompress, leaveOpen: true);
        return Suite01_DeflateZLib.ReadAllChunked(s, 0);
    }

    private static byte[] DecompressZLib(byte[] data)
    {
        using var input = new MemoryStream(data, writable: false);
        using var s = new ZLibStream(input, CompressionMode.Decompress, leaveOpen: true);
        return Suite01_DeflateZLib.ReadAllChunked(s, 0);
    }

    private static byte[] DecompressRawDeflate(byte[] data)
    {
        using var input = new MemoryStream(data, writable: false);
        using var s = new DeflateStream(input, CompressionMode.Decompress, leaveOpen: true);
        return Suite01_DeflateZLib.ReadAllChunked(s, 0);
    }

    private static byte[] DecompressZstd(byte[] data)
    {
        using var input = new MemoryStream(data, writable: false);
        using var s = new ZstandardStream(input, CompressionMode.Decompress, leaveOpen: true);
        return Suite01_DeflateZLib.ReadAllChunked(s, 0);
    }
}
