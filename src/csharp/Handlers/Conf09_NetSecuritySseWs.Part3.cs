using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf09_NetSecuritySseWs
{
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
