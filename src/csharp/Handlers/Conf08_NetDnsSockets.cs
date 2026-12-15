using System.Net;
using System.Net.Sockets;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-08（System.Net ＆ System.Net.Sockets）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf08_NetDnsSockets : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        // System.Net
        registry.Register("System.Net.Dns.GetHostAddresses", HandleDnsGetHostAddresses);
        registry.Register("System.Net.IPNetwork.ParseAndInspect", HandleIpNetworkParseAndInspect);
        registry.Register("System.Net.IPNetwork.Create", HandleIpNetworkCreate);
        registry.Register("System.Net.IPNetwork.Contains", HandleIpNetworkContains);
        registry.Register("System.Net.IpAddresses.ParseIpAndInspect", HandleParseIpAndInspect);
        registry.Register("System.Net.IpAddresses.ParseSocketAddr", HandleParseSocketAddr);

        // System.Net.Sockets
        registry.Register("System.Net.Sockets.TcpListener.BindAndLocalAddr", HandleTcpListenerBindAndLocalAddr);
        registry.Register("System.Net.Sockets.TcpListener.ConflictBind", HandleTcpListenerConflictBind);
        registry.Register("System.Net.Sockets.TcpListener.AcceptModes", HandleTcpListenerAcceptModes);
        registry.Register("System.Net.Sockets.TcpListener.NonblockingWouldBlock", HandleTcpListenerNonblockingWouldBlock);
        registry.Register("System.Net.Sockets.TcpListener.AcceptCancelAndSurvive", HandleTcpListenerAcceptCancelAndSurvive);
        registry.Register("System.Net.Sockets.TcpStream.EchoAndHalfClose", HandleTcpStreamEchoAndHalfClose);
        registry.Register("System.Net.Sockets.TcpStream.ConnectRefused", HandleTcpStreamConnectRefused);
        registry.Register("System.Net.Sockets.TcpStream.ReadTimeoutAndZero", HandleTcpStreamReadTimeoutAndZero);
        registry.Register("System.Net.Sockets.TcpStream.ReadWriteWithToken", HandleTcpStreamReadWriteWithToken);
        registry.Register("System.Net.Sockets.UdpSocket.SendToRecvFrom", HandleUdpSendToRecvFrom);
        registry.Register("System.Net.Sockets.UdpSocket.ConnectedSendRecv", HandleUdpConnectedSendRecv);
        registry.Register("System.Net.Sockets.UdpSocket.TimeoutAndZero", HandleUdpTimeoutAndZero);
    }

    private static RpcOutcome HandleDnsGetHostAddresses(BinaryPayloadReader reader)
    {
        string host = reader.ReadString();
        bool isAsync = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            IPAddress[] addrs = isAsync
                ? Dns.GetHostAddressesAsync(host).GetAwaiter().GetResult()
                : Dns.GetHostAddresses(host);

            string[] formatted = new string[addrs.Length];
            for (int i = 0; i < addrs.Length; i++)
            {
                formatted[i] = addrs[i].ToString();
            }

            return RpcOutcome.Ok(w => w.WriteStringArray(formatted));
        });
    }

    private static RpcOutcome HandleIpNetworkParseAndInspect(BinaryPayloadReader reader)
    {
        string cidr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            System.Net.IPNetwork net = System.Net.IPNetwork.Parse(cidr);
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(net.BaseAddress.ToString());
                w.WriteU8(checked((byte)net.PrefixLength));
                w.WriteString(net.ToString());
            });
        });
    }

    private static RpcOutcome HandleIpNetworkCreate(BinaryPayloadReader reader)
    {
        string addrStr = reader.ReadString();
        byte prefixLen = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            IPAddress ip = IPAddress.Parse(addrStr);
            var net = new System.Net.IPNetwork(ip, prefixLen);
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(net.BaseAddress.ToString());
                w.WriteU8(checked((byte)net.PrefixLength));
                w.WriteString(net.ToString());
            });
        });
    }

    private static RpcOutcome HandleIpNetworkContains(BinaryPayloadReader reader)
    {
        string cidr = reader.ReadString();
        string ipStr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            System.Net.IPNetwork net = System.Net.IPNetwork.Parse(cidr);
            IPAddress ip = IPAddress.Parse(ipStr);
            bool contained = net.Contains(ip);
            return RpcOutcome.Ok(w => w.WriteBool(contained));
        });
    }

    private static RpcOutcome HandleParseIpAndInspect(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            IPAddress ip = IPAddress.Parse(text);
            bool isV4 = ip.AddressFamily == AddressFamily.InterNetwork;
            bool isLoopback = IPAddress.IsLoopback(ip);
            bool isUnspecified = ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
            byte[] rawBytes = ip.GetAddressBytes();
            bool isMulticast = isV4
                ? (rawBytes.Length == 4 && (rawBytes[0] & 0xF0) == 0xE0)
                : ip.IsIPv6Multicast;
            IPAddress canonical = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(isV4);
                w.WriteBool(isLoopback);
                w.WriteBool(isUnspecified);
                w.WriteBool(isMulticast);
                w.WriteString(canonical.ToString());
                w.WriteBytes(rawBytes);
            });
        });
    }

    private static RpcOutcome HandleParseSocketAddr(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            IPEndPoint ep = IPEndPoint.Parse(text);
            bool isV4 = ep.AddressFamily == AddressFamily.InterNetwork;
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(ep.Address.ToString());
                w.WriteU16(checked((ushort)ep.Port));
                w.WriteBool(isV4);
                w.WriteString(ep.ToString());
            });
        });
    }

    private static RpcOutcome HandleTcpListenerBindAndLocalAddr(BinaryPayloadReader reader)
    {
        bool useAsync = reader.ReadBool();
        int reuseMode = reader.ReadI32();
        uint ttl = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            _ = useAsync;
            var listener = new TcpListener(IPAddress.Loopback, 0);
            if (reuseMode == 0)
            {
                listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
            }
            else if (reuseMode == 1)
            {
                listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            }

            listener.Start();
            try
            {
                listener.Server.Ttl = checked((short)ttl);
                short gotTtl = listener.Server.Ttl;
                var ep = (IPEndPoint)listener.LocalEndpoint;
                bool isLoopback = ep.Address.Equals(IPAddress.Loopback);
                bool portNonZero = ep.Port > 0;
                bool ttlMatch = gotTtl == checked((short)ttl);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(isLoopback);
                    w.WriteBool(portNonZero);
                    w.WriteBool(ttlMatch);
                    w.WriteBool(true);
                });
            }
            finally
            {
                listener.Stop();
            }
        });
    }

    private static RpcOutcome HandleTcpListenerConflictBind(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var l1 = new TcpListener(IPAddress.Loopback, 0);
            l1.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
            l1.Start();
            TcpListener? l2 = null;
            try
            {
                var ep = (IPEndPoint)l1.LocalEndpoint;
                l2 = new TcpListener(ep);
                l2.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
                l2.Start();
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }
            finally
            {
                l2?.Stop();
                l1.Stop();
            }
        });
    }

    private static byte[] ReadAllFromStream(NetworkStream ns)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        while (true)
        {
            int n = ns.Read(buf, 0, buf.Length);
            if (n == 0)
            {
                break;
            }
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    private static RpcOutcome HandleTcpListenerAcceptModes(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        byte[] payload = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var listenEp = (IPEndPoint)listener.LocalEndpoint;
                Task<(IPEndPoint LocalEp, byte[] Echoed)> clientTask = Task.Run(() =>
                {
                    using var client = new TcpClient(AddressFamily.InterNetwork);
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 3000;
                    client.Connect(listenEp);
                    var localEp = (IPEndPoint)client.Client.LocalEndPoint!;
                    NetworkStream ns = client.GetStream();
                    if (payload.Length > 0)
                    {
                        ns.Write(payload, 0, payload.Length);
                    }
                    client.Client.Shutdown(SocketShutdown.Send);
                    byte[] echoed = ReadAllFromStream(ns);
                    return (localEp, echoed);
                });

                using TcpClient accepted = mode == 1
                    ? listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult()
                    : listener.AcceptTcpClient();
                accepted.ReceiveTimeout = 3000;
                accepted.SendTimeout = 3000;
                var peerEp = (IPEndPoint)accepted.Client.RemoteEndPoint!;
                NetworkStream srvStream = accepted.GetStream();
                byte[] received = ReadAllFromStream(srvStream);
                if (received.Length > 0)
                {
                    srvStream.Write(received, 0, received.Length);
                }
                accepted.Client.Shutdown(SocketShutdown.Send);

                (IPEndPoint clientLocal, byte[] clientEchoed) = clientTask.GetAwaiter().GetResult();
                bool peerMatched = mode == 2 || peerEp.Equals(clientLocal);

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(peerMatched);
                    w.WriteBytes(clientEchoed);
                });
            }
            finally
            {
                listener.Stop();
            }
        });
    }

    private static RpcOutcome HandleTcpListenerNonblockingWouldBlock(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                listener.Server.Blocking = false;
                using TcpClient _ = listener.AcceptTcpClient();
                return RpcOutcome.Ok(w => w.WriteBool(false));
            }
            finally
            {
                listener.Stop();
            }
        });
    }

    private static RpcOutcome HandleTcpListenerAcceptCancelAndSurvive(BinaryPayloadReader reader)
    {
        bool preCancelled = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                using var cts = new CancellationTokenSource();
                if (preCancelled)
                {
                    cts.Cancel();
                }
                else
                {
                    cts.CancelAfter(50);
                }

                bool wasCanceled = false;
                try
                {
                    using TcpClient _ = Task.Run(async () => await listener.AcceptTcpClientAsync(cts.Token)).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException)
                {
                    wasCanceled = true;
                }

                if (!wasCanceled)
                {
                    throw new InvalidOperationException("AcceptTcpClientAsync がキャンセルされませんでした");
                }

                var listenEp = (IPEndPoint)listener.LocalEndpoint;
                Task<byte[]> clientTask = Task.Run(() =>
                {
                    using var client = new TcpClient(AddressFamily.InterNetwork);
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 3000;
                    client.Connect(listenEp);
                    NetworkStream ns = client.GetStream();
                    byte[] msg = "ALIVE"u8.ToArray();
                    ns.Write(msg, 0, msg.Length);
                    client.Client.Shutdown(SocketShutdown.Send);
                    return ReadAllFromStream(ns);
                });

                using TcpClient accepted = listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
                accepted.ReceiveTimeout = 3000;
                accepted.SendTimeout = 3000;
                NetworkStream srvStream = accepted.GetStream();
                byte[] req = ReadAllFromStream(srvStream);
                srvStream.Write(req, 0, req.Length);
                accepted.Client.Shutdown(SocketShutdown.Send);

                byte[] echoed = clientTask.GetAwaiter().GetResult();
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(wasCanceled);
                    w.WriteBytes(echoed);
                });
            }
            finally
            {
                listener.Stop();
            }
        });
    }
}
