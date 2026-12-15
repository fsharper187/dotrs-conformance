using System.Net;
using System.Net.Sockets;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf08_NetDnsSockets : IHandlerModule
{
    private static RpcOutcome HandleTcpStreamEchoAndHalfClose(BinaryPayloadReader reader)
    {
        bool useAsync = reader.ReadBool();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var listenEp = (IPEndPoint)listener.LocalEndpoint;
                Task<bool> serverTask = Task.Run(() =>
                {
                    using TcpClient accepted = listener.AcceptTcpClient();
                    accepted.ReceiveTimeout = 3000;
                    accepted.SendTimeout = 3000;
                    NetworkStream srvStream = accepted.GetStream();
                    byte[] req = ReadAllFromStream(srvStream);
                    if (req.Length > 0)
                    {
                        srvStream.Write(req, 0, req.Length);
                    }
                    accepted.Client.Shutdown(SocketShutdown.Send);
                    return true;
                });

                using var client = new TcpClient(AddressFamily.InterNetwork);
                client.ReceiveTimeout = 3000;
                client.SendTimeout = 3000;
                if (useAsync)
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    Task.Run(async () =>
                    {
                        await client.ConnectAsync(listenEp.Address, listenEp.Port, cts.Token);
                    }).GetAwaiter().GetResult();
                }
                else
                {
                    client.Connect(listenEp);
                }

                var localEp = (IPEndPoint)client.Client.LocalEndPoint!;
                var peerEp = (IPEndPoint)client.Client.RemoteEndPoint!;
                bool addrsOk = localEp.Port > 0 && peerEp.Equals(listenEp);

                NetworkStream ns = client.GetStream();
                if (data.Length > 0)
                {
                    if (useAsync)
                    {
                        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                        Task.Run(async () =>
                        {
                            await ns.WriteAsync(data.AsMemory(), cts.Token);
                            await ns.FlushAsync(cts.Token);
                        }).GetAwaiter().GetResult();
                    }
                    else
                    {
                        ns.Write(data, 0, data.Length);
                        ns.Flush();
                    }
                }
                client.Client.Shutdown(SocketShutdown.Send);

                byte[] echoed = ReadAllFromStream(ns);
                client.Client.Shutdown(SocketShutdown.Both);
                _ = serverTask.GetAwaiter().GetResult();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(addrsOk);
                    w.WriteBytes(echoed);
                });
            }
            finally
            {
                listener.Stop();
            }
        });
    }

    private static RpcOutcome HandleTcpStreamConnectRefused(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var tempListener = new TcpListener(IPAddress.Loopback, 0);
            tempListener.Start();
            var ep = (IPEndPoint)tempListener.LocalEndpoint;
            tempListener.Stop();

            using var client = new TcpClient(AddressFamily.InterNetwork);
            client.Connect(ep);
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleTcpStreamReadTimeoutAndZero(BinaryPayloadReader reader)
    {
        uint timeoutMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var listenEp = (IPEndPoint)listener.LocalEndpoint;
                Task serverTask = Task.Run(() =>
                {
                    using TcpClient accepted = listener.AcceptTcpClient();
                    accepted.ReceiveTimeout = 3000;
                    NetworkStream srvNs = accepted.GetStream();
                    byte[] tmp = new byte[1];
                    try
                    {
                        _ = srvNs.Read(tmp, 0, tmp.Length);
                    }
                    catch
                    {
                        // クライアント切断またはタイムアウト時に終了
                    }
                });

                try
                {
                    using var client = new TcpClient(AddressFamily.InterNetwork);
                    client.Connect(listenEp);
                    client.ReceiveTimeout = checked((int)timeoutMs);
                    client.SendTimeout = checked((int)timeoutMs);

                    if (timeoutMs == 0)
                    {
                        return RpcOutcome.Ok(w => w.WriteBool(true));
                    }

                    NetworkStream ns = client.GetStream();
                    byte[] buf = new byte[16];
                    _ = ns.Read(buf, 0, buf.Length);
                    return RpcOutcome.Ok(w => w.WriteBool(false));
                }
                finally
                {
                    serverTask.GetAwaiter().GetResult();
                }
            }
            finally
            {
                listener.Stop();
            }
        });
    }

    private static RpcOutcome HandleTcpStreamReadWriteWithToken(BinaryPayloadReader reader)
    {
        bool cancelRead = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var listenEp = (IPEndPoint)listener.LocalEndpoint;
                Task serverTask = Task.Run(() =>
                {
                    using TcpClient accepted = listener.AcceptTcpClient();
                    accepted.ReceiveTimeout = 3000;
                    accepted.SendTimeout = 3000;
                    NetworkStream srvNs = accepted.GetStream();
                    if (cancelRead)
                    {
                        byte[] tmp = new byte[1];
                        try
                        {
                            _ = srvNs.Read(tmp, 0, tmp.Length);
                        }
                        catch
                        {
                            // クライアント切断時に終了
                        }
                    }
                    else
                    {
                        byte[] req = ReadAllFromStream(srvNs);
                        if (req.Length > 0)
                        {
                            srvNs.Write(req, 0, req.Length);
                        }
                        accepted.Client.Shutdown(SocketShutdown.Send);
                    }
                });

                try
                {
                    using var client = new TcpClient(AddressFamily.InterNetwork);
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 3000;
                    client.Connect(listenEp);
                    NetworkStream ns = client.GetStream();

                    if (cancelRead)
                    {
                        using var cts = new CancellationTokenSource(50);
                        bool wasCanceled = false;
                        try
                        {
                            _ = Task.Run(async () =>
                            {
                                byte[] buf = new byte[32];
                                return await ns.ReadAsync(buf.AsMemory(), cts.Token);
                            }).GetAwaiter().GetResult();
                        }
                        catch (OperationCanceledException)
                        {
                            wasCanceled = true;
                        }

                        if (!wasCanceled)
                        {
                            throw new InvalidOperationException("ReadAsync がキャンセルされませんでした");
                        }

                        return RpcOutcome.Ok(w =>
                        {
                            w.WriteBool(true);
                            w.WriteBytes(Array.Empty<byte>());
                        });
                    }
                    else
                    {
                        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                        byte[] echoed = Task.Run(async () =>
                        {
                            byte[] msg = "TOKEN"u8.ToArray();
                            await ns.WriteAsync(msg.AsMemory(), cts.Token);
                            client.Client.Shutdown(SocketShutdown.Send);

                            using var ms = new MemoryStream();
                            byte[] buf = new byte[32];
                            while (true)
                            {
                                int n = await ns.ReadAsync(buf.AsMemory(), cts.Token);
                                if (n == 0)
                                {
                                    break;
                                }
                                ms.Write(buf, 0, n);
                            }
                            return ms.ToArray();
                        }).GetAwaiter().GetResult();

                        return RpcOutcome.Ok(w =>
                        {
                            w.WriteBool(false);
                            w.WriteBytes(echoed);
                        });
                    }
                }
                finally
                {
                    serverTask.GetAwaiter().GetResult();
                }
            }
            finally
            {
                listener.Stop();
            }
        });
    }

    private static RpcOutcome HandleUdpSendToRecvFrom(BinaryPayloadReader reader)
    {
        bool useAsync = reader.ReadBool();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var sockA = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            using var sockB = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sockA.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            sockB.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            sockA.ReceiveTimeout = 3000;
            sockA.SendTimeout = 3000;
            sockB.ReceiveTimeout = 3000;
            sockB.SendTimeout = 3000;

            var epA = (IPEndPoint)sockA.LocalEndPoint!;
            var epB = (IPEndPoint)sockB.LocalEndPoint!;

            if (useAsync)
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                (bool senderOk, bool peekOk, byte[] reply) = Task.Run(async () =>
                {
                    _ = await sockA.SendToAsync(data.AsMemory(), SocketFlags.None, epB, cts.Token);

                    bool localPeekOk = true;
                    if (data.Length > 0)
                    {
                        byte[] peekBuf = new byte[data.Length + 16];
                        SocketReceiveFromResult peekRes = await sockB.ReceiveFromAsync(
                            peekBuf.AsMemory(),
                            SocketFlags.Peek,
                            new IPEndPoint(IPAddress.Any, 0),
                            cts.Token);
                        localPeekOk = peekRes.ReceivedBytes == data.Length;
                    }

                    byte[] recvBuf = new byte[Math.Max(1, data.Length + 16)];
                    SocketReceiveFromResult recvRes = await sockB.ReceiveFromAsync(
                        recvBuf.AsMemory(),
                        SocketFlags.None,
                        new IPEndPoint(IPAddress.Any, 0),
                        cts.Token);
                    var recvSender = (IPEndPoint)recvRes.RemoteEndPoint;
                    bool localSenderOk = recvSender.Equals(epA);
                    byte[] received = recvBuf.AsSpan(0, recvRes.ReceivedBytes).ToArray();

                    _ = await sockB.SendToAsync(received.AsMemory(), SocketFlags.None, recvSender, cts.Token);

                    byte[] replyBuf = new byte[Math.Max(1, data.Length + 16)];
                    SocketReceiveFromResult replyRes = await sockA.ReceiveFromAsync(
                        replyBuf.AsMemory(),
                        SocketFlags.None,
                        new IPEndPoint(IPAddress.Any, 0),
                        cts.Token);
                    localSenderOk = localSenderOk && ((IPEndPoint)replyRes.RemoteEndPoint).Equals(epB);
                    byte[] localReply = replyBuf.AsSpan(0, replyRes.ReceivedBytes).ToArray();
                    return (localSenderOk, localPeekOk, localReply);
                }).GetAwaiter().GetResult();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(senderOk);
                    w.WriteBool(peekOk);
                    w.WriteBytes(reply);
                });
            }
            else
            {
                _ = sockA.SendTo(data, SocketFlags.None, epB);

                bool peekOk = true;
                if (data.Length > 0)
                {
                    byte[] peekBuf = new byte[data.Length + 16];
                    int peekLen = sockB.Receive(peekBuf, SocketFlags.Peek);
                    peekOk = peekLen == data.Length;
                }

                EndPoint recvEp = new IPEndPoint(IPAddress.Any, 0);
                byte[] recvBuf = new byte[Math.Max(1, data.Length + 16)];
                int recvLen = sockB.ReceiveFrom(recvBuf, SocketFlags.None, ref recvEp);
                var recvSender = (IPEndPoint)recvEp;
                bool senderOk = recvSender.Equals(epA);
                byte[] received = recvBuf.AsSpan(0, recvLen).ToArray();

                _ = sockB.SendTo(received, SocketFlags.None, recvSender);

                EndPoint replyEp = new IPEndPoint(IPAddress.Any, 0);
                byte[] replyBuf = new byte[Math.Max(1, data.Length + 16)];
                int replyLen = sockA.ReceiveFrom(replyBuf, SocketFlags.None, ref replyEp);
                senderOk = senderOk && ((IPEndPoint)replyEp).Equals(epB);
                byte[] reply = replyBuf.AsSpan(0, replyLen).ToArray();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(senderOk);
                    w.WriteBool(peekOk);
                    w.WriteBytes(reply);
                });
            }
        });
    }

    private static RpcOutcome HandleUdpConnectedSendRecv(BinaryPayloadReader reader)
    {
        bool useAsync = reader.ReadBool();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var sockA = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            using var sockB = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sockA.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            sockB.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            sockA.ReceiveTimeout = 3000;
            sockA.SendTimeout = 3000;
            sockB.ReceiveTimeout = 3000;
            sockB.SendTimeout = 3000;

            var epA = (IPEndPoint)sockA.LocalEndPoint!;
            var epB = (IPEndPoint)sockB.LocalEndPoint!;

            sockA.Connect(epB);
            sockB.Connect(epA);

            bool peerOk = ((IPEndPoint)sockA.RemoteEndPoint!).Equals(epB)
                && ((IPEndPoint)sockB.RemoteEndPoint!).Equals(epA);

            if (useAsync)
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                (bool peekOk, byte[] finalReply) = Task.Run(async () =>
                {
                    _ = await sockA.SendAsync(data.AsMemory(), SocketFlags.None, cts.Token);

                    bool localPeekOk = true;
                    if (data.Length > 0)
                    {
                        byte[] peekBuf = new byte[data.Length + 16];
                        int peekLen = await sockB.ReceiveAsync(peekBuf.AsMemory(), SocketFlags.Peek, cts.Token);
                        localPeekOk = peekLen == data.Length;
                    }

                    byte[] recvBuf = new byte[Math.Max(1, data.Length + 16)];
                    int recvLen = await sockB.ReceiveAsync(recvBuf.AsMemory(), SocketFlags.None, cts.Token);
                    byte[] echoSlice = recvBuf.AsSpan(0, recvLen).ToArray();

                    _ = await sockB.SendAsync(echoSlice.AsMemory(), SocketFlags.None, cts.Token);

                    byte[] replyBuf = new byte[Math.Max(1, data.Length + 16)];
                    int replyLen = await sockA.ReceiveAsync(replyBuf.AsMemory(), SocketFlags.None, cts.Token);
                    byte[] localReply = replyBuf.AsSpan(0, replyLen).ToArray();
                    return (localPeekOk, localReply);
                }).GetAwaiter().GetResult();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(peerOk);
                    w.WriteBool(peekOk);
                    w.WriteBytes(finalReply);
                });
            }
            else
            {
                _ = sockA.Send(data, SocketFlags.None);

                bool peekOk = true;
                if (data.Length > 0)
                {
                    byte[] peekBuf = new byte[data.Length + 16];
                    int peekLen = sockB.Receive(peekBuf, SocketFlags.Peek);
                    peekOk = peekLen == data.Length;
                }

                byte[] recvBuf = new byte[Math.Max(1, data.Length + 16)];
                int recvLen = sockB.Receive(recvBuf, SocketFlags.None);
                byte[] echoSlice = recvBuf.AsSpan(0, recvLen).ToArray();

                _ = sockB.Send(echoSlice, SocketFlags.None);

                byte[] replyBuf = new byte[Math.Max(1, data.Length + 16)];
                int replyLen = sockA.Receive(replyBuf, SocketFlags.None);
                byte[] finalReply = replyBuf.AsSpan(0, replyLen).ToArray();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(peerOk);
                    w.WriteBool(peekOk);
                    w.WriteBytes(finalReply);
                });
            }
        });
    }

    private static RpcOutcome HandleUdpTimeoutAndZero(BinaryPayloadReader reader)
    {
        uint timeoutMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sock.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            sock.ReceiveTimeout = checked((int)timeoutMs);
            sock.SendTimeout = checked((int)timeoutMs);

            if (timeoutMs == 0)
            {
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }

            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            byte[] buf = new byte[16];
            _ = sock.ReceiveFrom(buf, SocketFlags.None, ref remote);
            return RpcOutcome.Ok(w => w.WriteBool(false));
        });
    }
}
