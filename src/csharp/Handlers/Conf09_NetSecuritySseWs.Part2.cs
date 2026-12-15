using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.ServerSentEvents;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf09_NetSecuritySseWs
{
    private sealed class ChunkedReadStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _chunkSize;
        private int _pos;

        public ChunkedReadStream(byte[] data, int chunkSize)
        {
            _data = data;
            _chunkSize = chunkSize;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position
        {
            get => _pos;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            if (_pos >= _data.Length || buffer.IsEmpty)
            {
                return 0;
            }
            int remaining = _data.Length - _pos;
            int maxTake = _chunkSize > 0 ? Math.Min(_chunkSize, buffer.Length) : buffer.Length;
            int toCopy = Math.Min(remaining, maxTake);
            _data.AsSpan(_pos, toCopy).CopyTo(buffer);
            _pos += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new ValueTask<int>(Read(buffer.Span));
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static RpcOutcome HandleSseParserParseEvents(BinaryPayloadReader reader)
    {
        byte[] input = reader.ReadBytes();
        uint chunkSize = reader.ReadU32();
        bool includeMeta = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var stream = new ChunkedReadStream(input, (int)chunkSize);
            SseParser<string> parser = SseParser.Create(stream);
            var events = new List<(string EventType, string Data, string? EventId, long? RetryMs)>();
            foreach (SseItem<string> item in parser.Enumerate())
            {
                string? eid = item.EventId;
                TimeSpan? retry = item.ReconnectionInterval;
                long? retryMs = retry.HasValue ? (long)retry.Value.TotalMilliseconds : null;
                events.Add((item.EventType, item.Data, eid, retryMs));
            }

            string? lastId = string.IsNullOrEmpty(parser.LastEventId) ? null : parser.LastEventId;
            TimeSpan parserRetry = parser.ReconnectionInterval;
            long? parserRetryMs = parserRetry >= TimeSpan.Zero ? (long)parserRetry.TotalMilliseconds : null;

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)events.Count));
                foreach ((string evType, string data, string? eid, long? retryMs) in events)
                {
                    w.WriteString(evType);
                    w.WriteString(data);
                    if (includeMeta)
                    {
                        w.WriteOptionClass(eid, static (pw, s) => pw.WriteString(s));
                        w.WriteOption(retryMs, static (pw, v) => pw.WriteI64(v));
                    }
                }
                if (includeMeta)
                {
                    w.WriteOptionClass(lastId, static (pw, s) => pw.WriteString(s));
                    w.WriteOption(parserRetryMs, static (pw, v) => pw.WriteI64(v));
                }
            });
        });
    }

    private static RpcOutcome HandleSseReaderReadEvents(BinaryPayloadReader reader)
    {
        byte[] input = reader.ReadBytes();
        bool isAsync = reader.ReadBool();
        bool oneByteRead = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int chunk = oneByteRead ? 1 : 0;
            using var stream = new ChunkedReadStream(input, chunk);
            SseParser<string> parser = SseParser.Create(stream);
            var events = new List<(string EventType, string Data)>();

            if (isAsync)
            {
                async Task RunAsync()
                {
                    await foreach (SseItem<string> item in parser.EnumerateAsync(CancellationToken.None).ConfigureAwait(false))
                    {
                        events.Add((item.EventType, item.Data));
                    }
                }
                RunAsync().GetAwaiter().GetResult();
            }
            else
            {
                foreach (SseItem<string> item in parser.Enumerate())
                {
                    events.Add((item.EventType, item.Data));
                }
            }

            // EOF 到達後にストリーム末尾から再読込しても 0 バイトであることを確認
            int afterEof = stream.Read(new byte[8]);
            bool eofIdempotent = afterEof == 0;

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)events.Count));
                foreach ((string evType, string data) in events)
                {
                    w.WriteString(evType);
                    w.WriteString(data);
                }
                w.WriteBool(eofIdempotent);
            });
        });
    }

    private static string ComputeWsAccept(string key)
    {
        const string MagicGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        byte[] input = Encoding.ASCII.GetBytes(key.Trim() + MagicGuid);
        byte[] hash = SHA1.HashData(input);
        return Convert.ToBase64String(hash);
    }

    private static RpcOutcome HandleWsComputeAccept(BinaryPayloadReader reader)
    {
        string key = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string accept = ComputeWsAccept(key);
            return RpcOutcome.Ok(w => w.WriteString(accept));
        });
    }

    private static RpcOutcome HandleWsApplyMask(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        byte[] maskKey = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (maskKey.Length != 4)
            {
                throw new ArgumentException("mask_key は 4 バイトである必要があります");
            }
            byte[] masked = (byte[])data.Clone();
            for (int i = 0; i < masked.Length; i++)
            {
                masked[i] ^= maskKey[i % 4];
            }
            byte[] unmasked = (byte[])masked.Clone();
            for (int i = 0; i < unmasked.Length; i++)
            {
                unmasked[i] ^= maskKey[i % 4];
            }
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(masked);
                w.WriteBytes(unmasked);
            });
        });
    }

    private static string ReadHttpHeaderBlock(Stream stream)
    {
        var buf = new List<byte>(512);
        byte[] one = new byte[1];
        while (buf.Count < 16_384)
        {
            int n = stream.Read(one, 0, 1);
            if (n == 0)
            {
                break;
            }
            buf.Add(one[0]);
            int c = buf.Count;
            if (c >= 4 && buf[c - 4] == '\r' && buf[c - 3] == '\n' && buf[c - 2] == '\r' && buf[c - 1] == '\n')
            {
                break;
            }
        }
        return Encoding.UTF8.GetString(buf.ToArray());
    }

    private static Dictionary<string, string> ParseHttpHeaders(string headerBlock)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string[] lines = headerBlock.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon > 0)
            {
                string name = lines[i].Substring(0, colon).Trim();
                string val = lines[i].Substring(colon + 1).Trim();
                dict[name] = val;
            }
        }
        return dict;
    }

    private static void SendServerWsFrame(Stream stream, bool fin, byte opcode, ReadOnlySpan<byte> payload)
    {
        byte b0 = (byte)((fin ? 0x80 : 0x00) | (opcode & 0x0F));
        Span<byte> header = stackalloc byte[10];
        header[0] = b0;
        int headerLen;
        if (payload.Length <= 125)
        {
            header[1] = (byte)payload.Length;
            headerLen = 2;
        }
        else if (payload.Length <= ushort.MaxValue)
        {
            header[1] = 126;
            BinaryPrimitives.WriteUInt16BigEndian(header.Slice(2, 2), (ushort)payload.Length);
            headerLen = 4;
        }
        else
        {
            header[1] = 127;
            BinaryPrimitives.WriteUInt64BigEndian(header.Slice(2, 8), (ulong)payload.Length);
            headerLen = 10;
        }
        stream.Write(header.Slice(0, headerLen));
        if (!payload.IsEmpty)
        {
            stream.Write(payload);
        }
        stream.Flush();
    }

    private static (bool Fin, byte Opcode, byte[] Payload) ReadClientWsFrame(Stream stream)
    {
        byte[] two = new byte[2];
        ReadExactBytes(stream, two);
        bool fin = (two[0] & 0x80) != 0;
        byte opcode = (byte)(two[0] & 0x0F);
        bool masked = (two[1] & 0x80) != 0;
        ulong len = (ulong)(two[1] & 0x7F);
        if (len == 126)
        {
            byte[] ext = new byte[2];
            ReadExactBytes(stream, ext);
            len = BinaryPrimitives.ReadUInt16BigEndian(ext);
        }
        else if (len == 127)
        {
            byte[] ext = new byte[8];
            ReadExactBytes(stream, ext);
            len = BinaryPrimitives.ReadUInt64BigEndian(ext);
        }

        byte[] maskKey = new byte[4];
        if (masked)
        {
            ReadExactBytes(stream, maskKey);
        }
        byte[] payload = new byte[checked((int)len)];
        if (payload.Length > 0)
        {
            ReadExactBytes(stream, payload);
            if (masked)
            {
                for (int i = 0; i < payload.Length; i++)
                {
                    payload[i] ^= maskKey[i % 4];
                }
            }
        }
        return (fin, opcode, payload);
    }

    private static (byte Opcode, byte[] Payload) ReadClientWsMessage(Stream stream)
    {
        using var acc = new MemoryStream();
        byte messageOpcode = 0;
        while (true)
        {
            (bool fin, byte opcode, byte[] payload) = ReadClientWsFrame(stream);
            if (opcode == 0x8 || opcode == 0x9 || opcode == 0xA)
            {
                return (opcode, payload);
            }
            if (opcode != 0x0)
            {
                messageOpcode = opcode;
            }
            acc.Write(payload);
            if (fin)
            {
                return (messageOpcode, acc.ToArray());
            }
        }
    }

    private static (WebSocketMessageType Type, byte[] Data, System.Net.WebSockets.WebSocketCloseStatus? CloseStatus, string? CloseDesc)
        ReceiveFullClientWs(System.Net.WebSockets.ClientWebSocket ws)
    {
        byte[] chunk = new byte[4096];
        using var ms = new MemoryStream();
        while (true)
        {
            WebSocketReceiveResult res = ws.ReceiveAsync(chunk, CancellationToken.None).GetAwaiter().GetResult();
            if (res.MessageType == WebSocketMessageType.Close)
            {
                return (WebSocketMessageType.Close, Array.Empty<byte>(), res.CloseStatus, res.CloseStatusDescription);
            }
            ms.Write(chunk, 0, res.Count);
            if (res.EndOfMessage)
            {
                return (res.MessageType, ms.ToArray(), null, null);
            }
        }
    }

    private static void SendCloseServerFrame(Stream stream, ushort code, string reason)
    {
        byte[] reasonBytes = Encoding.UTF8.GetBytes(reason);
        byte[] closePayload = new byte[2 + reasonBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(closePayload.AsSpan(0, 2), code);
        reasonBytes.CopyTo(closePayload, 2);
        SendServerWsFrame(stream, true, 0x8, closePayload);
    }

    private static (ushort Code, string Reason) ParseClosePayload(byte[] payload)
    {
        if (payload.Length < 2)
        {
            return (1005, string.Empty);
        }
        ushort code = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0, 2));
        string reason = Encoding.UTF8.GetString(payload, 2, payload.Length - 2);
        return (code, reason);
    }

    private static RpcOutcome HandleWsClientRoundTrip(BinaryPayloadReader reader)
    {
        bool isAsync = reader.ReadBool();
        string? subprotocol = reader.ReadOptionClass(static r => r.ReadString());
        string? customHeaderName = reader.ReadOptionClass(static r => r.ReadString());
        string? customHeaderVal = reader.ReadOptionClass(static r => r.ReadString());
        string? sendText = reader.ReadOptionClass(static r => r.ReadString());
        byte[]? sendBinary = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[]? serverSendPing = reader.ReadOptionClass(static r => r.ReadBytes());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            string? serverReceivedHeader = null;
            bool serverReceivedAutoPong = serverSendPing is null;
            Exception? serverError = null;

            Task serverTask = Task.Run(() =>
            {
                try
                {
                    using TcpClient client = listener.AcceptTcpClient();
                    client.ReceiveTimeout = 10_000;
                    client.SendTimeout = 10_000;
                    using NetworkStream stream = client.GetStream();

                    string rawHeaders = ReadHttpHeaderBlock(stream);
                    Dictionary<string, string> headers = ParseHttpHeaders(rawHeaders);
                    string wsKey = headers.GetValueOrDefault("Sec-WebSocket-Key", string.Empty);
                    if (customHeaderName is not null && headers.TryGetValue(customHeaderName, out string? hv))
                    {
                        serverReceivedHeader = hv;
                    }

                    var sb = new StringBuilder();
                    sb.Append("HTTP/1.1 101 Switching Protocols\r\n");
                    sb.Append("Upgrade: websocket\r\n");
                    sb.Append("Connection: Upgrade\r\n");
                    sb.Append("Sec-WebSocket-Accept: ").Append(ComputeWsAccept(wsKey)).Append("\r\n");
                    if (subprotocol is not null)
                    {
                        sb.Append("Sec-WebSocket-Protocol: ").Append(subprotocol).Append("\r\n");
                    }
                    sb.Append("\r\n");
                    stream.Write(Encoding.ASCII.GetBytes(sb.ToString()));
                    stream.Flush();

                    if (serverSendPing is not null)
                    {
                        SendServerWsFrame(stream, true, 0x9, serverSendPing);
                        SendServerWsFrame(stream, true, 0x1, Encoding.UTF8.GetBytes("ping-after"));
                        (byte op, byte[] pongPayload) = ReadClientWsMessage(stream);
                        if (op == 0xA && pongPayload.AsSpan().SequenceEqual(serverSendPing))
                        {
                            serverReceivedAutoPong = true;
                        }
                    }

                    if (sendText is not null)
                    {
                        (byte op, byte[] txtBytes) = ReadClientWsMessage(stream);
                        if (op == 0x1)
                        {
                            string echoed = "echo:" + Encoding.UTF8.GetString(txtBytes);
                            SendServerWsFrame(stream, true, 0x1, Encoding.UTF8.GetBytes(echoed));
                        }
                    }

                    if (sendBinary is not null)
                    {
                        (byte op, byte[] binBytes) = ReadClientWsMessage(stream);
                        if (op == 0x2)
                        {
                            SendServerWsFrame(stream, true, 0x2, binBytes);
                        }
                    }

                    (byte closeOp, byte[] closePayload) = ReadClientWsMessage(stream);
                    if (closeOp == 0x8)
                    {
                        (ushort code, string reason) = ParseClosePayload(closePayload);
                        SendCloseServerFrame(stream, code, reason);
                    }
                }
                catch (Exception ex)
                {
                    serverError = ex;
                }
            });

            try
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                if (subprotocol is not null)
                {
                    ws.Options.AddSubProtocol(subprotocol);
                }
                if (customHeaderName is not null && customHeaderVal is not null)
                {
                    ws.Options.SetRequestHeader(customHeaderName, customHeaderVal);
                }

                var uri = new Uri($"ws://127.0.0.1:{port}/ws");
                if (isAsync)
                {
                    ws.ConnectAsync(uri, CancellationToken.None).GetAwaiter().GetResult();
                }
                else
                {
                    ws.ConnectAsync(uri, CancellationToken.None).GetAwaiter().GetResult();
                }

                if (serverSendPing is not null)
                {
                    (WebSocketMessageType t, byte[] data, _, _) = ReceiveFullClientWs(ws);
                    if (t != WebSocketMessageType.Text || Encoding.UTF8.GetString(data) != "ping-after")
                    {
                        throw new InvalidOperationException("Ping 後の確認メッセージ受信に失敗しました");
                    }
                }

                string? receivedText = null;
                if (sendText is not null)
                {
                    byte[] bytes = Encoding.UTF8.GetBytes(sendText);
                    ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, CancellationToken.None)
                        .GetAwaiter().GetResult();
                    (WebSocketMessageType t, byte[] data, _, _) = ReceiveFullClientWs(ws);
                    if (t != WebSocketMessageType.Text)
                    {
                        throw new InvalidOperationException("Text 応答受信に失敗しました");
                    }
                    receivedText = Encoding.UTF8.GetString(data);
                }

                byte[]? receivedBinary = null;
                if (sendBinary is not null)
                {
                    ws.SendAsync(sendBinary, WebSocketMessageType.Binary, endOfMessage: true, CancellationToken.None)
                        .GetAwaiter().GetResult();
                    (WebSocketMessageType t, byte[] data, _, _) = ReceiveFullClientWs(ws);
                    if (t != WebSocketMessageType.Binary)
                    {
                        throw new InvalidOperationException("Binary 応答受信に失敗しました");
                    }
                    receivedBinary = data;
                }

                ws.CloseAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "done", CancellationToken.None)
                    .GetAwaiter().GetResult();
                bool closedCleanly = ws.State == System.Net.WebSockets.WebSocketState.Closed;
                string? negotiatedProto = ws.SubProtocol;

                if (!serverTask.Wait(TimeSpan.FromSeconds(10)))
                {
                    throw new TimeoutException("WebSocket サーバータスクがタイムアウトしました");
                }
                if (serverError is not null)
                {
                    throw serverError;
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteOptionClass(negotiatedProto, static (pw, s) => pw.WriteString(s));
                    w.WriteOptionClass(serverReceivedHeader, static (pw, s) => pw.WriteString(s));
                    w.WriteBool(serverReceivedAutoPong);
                    w.WriteOptionClass(receivedText, static (pw, s) => pw.WriteString(s));
                    w.WriteOptionClass(receivedBinary, static (pw, b) => pw.WriteBytes(b));
                    w.WriteBool(closedCleanly);
                });
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }

    private static RpcOutcome HandleWsClientCloseHandshake(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        bool isAsync = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            ushort serverRecvCode = 0;
            string serverRecvReason = string.Empty;
            Exception? serverError = null;

            Task serverTask = Task.Run(() =>
            {
                try
                {
                    using TcpClient client = listener.AcceptTcpClient();
                    client.ReceiveTimeout = 10_000;
                    client.SendTimeout = 10_000;
                    using NetworkStream stream = client.GetStream();

                    string rawHeaders = ReadHttpHeaderBlock(stream);
                    Dictionary<string, string> headers = ParseHttpHeaders(rawHeaders);
                    string wsKey = headers.GetValueOrDefault("Sec-WebSocket-Key", string.Empty);

                    string resp =
                        "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        $"Sec-WebSocket-Accept: {ComputeWsAccept(wsKey)}\r\n\r\n";
                    stream.Write(Encoding.ASCII.GetBytes(resp));
                    stream.Flush();

                    if (mode == 0)
                    {
                        (byte op, byte[] pl) = ReadClientWsMessage(stream);
                        if (op == 0x8)
                        {
                            (serverRecvCode, serverRecvReason) = ParseClosePayload(pl);
                            SendCloseServerFrame(stream, 1000, "srv-ack");
                        }
                    }
                    else if (mode == 1)
                    {
                        SendCloseServerFrame(stream, 1001, "srv-bye");
                        (byte op, byte[] pl) = ReadClientWsMessage(stream);
                        if (op == 0x8)
                        {
                            (serverRecvCode, serverRecvReason) = ParseClosePayload(pl);
                        }
                    }
                    else
                    {
                        (byte op, byte[] pl) = ReadClientWsMessage(stream);
                        if (op == 0x8)
                        {
                            (serverRecvCode, serverRecvReason) = ParseClosePayload(pl);
                            SendServerWsFrame(stream, true, 0x1, Encoding.UTF8.GetBytes("tail-msg"));
                            SendCloseServerFrame(stream, 1000, "srv-tail");
                        }
                    }
                }
                catch (Exception ex)
                {
                    serverError = ex;
                }
            });

            try
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                var uri = new Uri($"ws://127.0.0.1:{port}/ws");
                ws.ConnectAsync(uri, CancellationToken.None).GetAwaiter().GetResult();

                string? tailText = null;
                if (mode == 0)
                {
                    _ = isAsync;
                    ws.CloseAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "cli-bye", CancellationToken.None)
                        .GetAwaiter().GetResult();
                }
                else if (mode == 1)
                {
                    (WebSocketMessageType t, _, _, _) = ReceiveFullClientWs(ws);
                    if (t != WebSocketMessageType.Close)
                    {
                        throw new InvalidOperationException("Close フレームを期待しました");
                    }
                    ws.CloseAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "ack", CancellationToken.None)
                        .GetAwaiter().GetResult();
                }
                else
                {
                    ws.CloseOutputAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "half-bye", CancellationToken.None)
                        .GetAwaiter().GetResult();
                    while (true)
                    {
                        (WebSocketMessageType t, byte[] data, _, _) = ReceiveFullClientWs(ws);
                        if (t == WebSocketMessageType.Text)
                        {
                            tailText = Encoding.UTF8.GetString(data);
                        }
                        else if (t == WebSocketMessageType.Close)
                        {
                            break;
                        }
                    }
                }

                bool closedOk = ws.State == System.Net.WebSockets.WebSocketState.Closed;
                ushort? clientCloseStatus = ws.CloseStatus.HasValue ? (ushort)ws.CloseStatus.Value : null;
                string? clientCloseDesc = ws.CloseStatusDescription;

                if (!serverTask.Wait(TimeSpan.FromSeconds(10)))
                {
                    throw new TimeoutException("CloseHandshake サーバータスクがタイムアウトしました");
                }
                if (serverError is not null)
                {
                    throw serverError;
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(closedOk);
                    w.WriteOption(clientCloseStatus, static (pw, v) => pw.WriteU16(v));
                    w.WriteOptionClass(clientCloseDesc, static (pw, s) => pw.WriteString(s));
                    w.WriteOptionClass(tailText, static (pw, s) => pw.WriteString(s));
                    w.WriteU16(serverRecvCode);
                    w.WriteString(serverRecvReason);
                });
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }

    private static RpcOutcome HandleWsClientWssRoundTrip(BinaryPayloadReader reader)
    {
        byte trustMode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 serverCert = CreateSelfSignedCert("CN=localhost");
            using X509Certificate2 caCert = X509CertificateLoader.LoadCertificate(serverCert.GetRawCertData());

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            Exception? serverError = null;
            Task serverTask = Task.Run(() =>
            {
                try
                {
                    using TcpClient client = listener.AcceptTcpClient();
                    client.ReceiveTimeout = 10_000;
                    client.SendTimeout = 10_000;
                    using NetworkStream net = client.GetStream();
                    using var ssl = new SslStream(net, leaveInnerStreamOpen: false);
                    var opts = new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ClientCertificateRequired = false,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    };
                    ssl.AuthenticateAsServer(opts);

                    string rawHeaders = ReadHttpHeaderBlock(ssl);
                    Dictionary<string, string> headers = ParseHttpHeaders(rawHeaders);
                    string wsKey = headers.GetValueOrDefault("Sec-WebSocket-Key", string.Empty);

                    string resp =
                        "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        $"Sec-WebSocket-Accept: {ComputeWsAccept(wsKey)}\r\n\r\n";
                    ssl.Write(Encoding.ASCII.GetBytes(resp));
                    ssl.Flush();

                    (byte op, byte[] pl) = ReadClientWsMessage(ssl);
                    if (op == 0x1)
                    {
                        string echoed = "wss:" + Encoding.UTF8.GetString(pl);
                        SendServerWsFrame(ssl, true, 0x1, Encoding.UTF8.GetBytes(echoed));
                    }
                    (byte closeOp, byte[] closePl) = ReadClientWsMessage(ssl);
                    if (closeOp == 0x8)
                    {
                        (ushort code, string reason) = ParseClosePayload(closePl);
                        SendCloseServerFrame(ssl, code, reason);
                    }
                    ssl.ShutdownAsync().GetAwaiter().GetResult();
                }
                catch (Exception ex)
                {
                    serverError = ex;
                }
            });

            try
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                if (trustMode == 0)
                {
                    ws.Options.RemoteCertificateValidationCallback = BuildCustomCaValidator(caCert);
                }
                else if (trustMode == 2)
                {
                    ws.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
                }

                var uri = new Uri($"wss://localhost:{port}/ws");
                ws.ConnectAsync(uri, CancellationToken.None).GetAwaiter().GetResult();

                ws.SendAsync(Encoding.UTF8.GetBytes("wss-ok"), WebSocketMessageType.Text, true, CancellationToken.None)
                    .GetAwaiter().GetResult();
                (WebSocketMessageType t, byte[] data, _, _) = ReceiveFullClientWs(ws);
                if (t != WebSocketMessageType.Text)
                {
                    throw new InvalidOperationException("WSS Text 応答の受信に失敗しました");
                }
                string echoedText = Encoding.UTF8.GetString(data);
                ws.CloseAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None)
                    .GetAwaiter().GetResult();
                bool closedCleanly = ws.State == System.Net.WebSockets.WebSocketState.Closed;

                if (!serverTask.Wait(TimeSpan.FromSeconds(10)))
                {
                    throw new TimeoutException("WSS サーバータスクがタイムアウトしました");
                }
                if (serverError is not null)
                {
                    throw serverError;
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteString(echoedText);
                    w.WriteBool(closedCleanly);
                });
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }

    private static RpcOutcome HandleWsClientErrors(BinaryPayloadReader reader)
    {
        byte subcase = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (subcase == 0)
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                ws.ConnectAsync(new Uri("http://127.0.0.1:1/ws"), CancellationToken.None).GetAwaiter().GetResult();
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }
            if (subcase == 3)
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                ws.Options.AddSubProtocol("bad proto");
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }
            if (subcase == 4)
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                ws.Options.SetRequestHeader("X-Test", "val\r\nInjected: 1");
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            Task serverTask = Task.Run(() =>
            {
                try
                {
                    using TcpClient client = listener.AcceptTcpClient();
                    using NetworkStream stream = client.GetStream();
                    string rawHeaders = ReadHttpHeaderBlock(stream);
                    Dictionary<string, string> headers = ParseHttpHeaders(rawHeaders);
                    string wsKey = headers.GetValueOrDefault("Sec-WebSocket-Key", string.Empty);

                    if (subcase == 1)
                    {
                        byte[] notFound = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                        stream.Write(notFound);
                        stream.Flush();
                    }
                    else if (subcase == 2)
                    {
                        string badAccept =
                            "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";
                        stream.Write(Encoding.ASCII.GetBytes(badAccept));
                        stream.Flush();
                    }
                    else
                    {
                        string ok101 =
                            "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            $"Sec-WebSocket-Accept: {ComputeWsAccept(wsKey)}\r\n\r\n";
                        stream.Write(Encoding.ASCII.GetBytes(ok101));
                        stream.Flush();
                    }
                }
                catch
                {
                    // 異常系サーバー終了は無視
                }
            });

            try
            {
                using var ws = new System.Net.WebSockets.ClientWebSocket();
                var uri = new Uri($"ws://127.0.0.1:{port}/ws");
                ws.ConnectAsync(uri, CancellationToken.None).GetAwaiter().GetResult();
                if (subcase == 5)
                {
                    _ = ReceiveFullClientWs(ws);
                }
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }
}
