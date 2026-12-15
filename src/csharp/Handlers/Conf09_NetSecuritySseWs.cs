using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// conf-09 (System.Net.Security / System.Net.ServerSentEvents / System.Net.WebSockets) の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf09_NetSecuritySseWs : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        // System.Net.Security
        registry.Register("System.Net.Security.TlsCertificate.CreateAndExportRoundTrip", HandleCertCreateAndExportRoundTrip);
        registry.Register("System.Net.Security.TlsCertificate.FromPfxWrongPassword", HandleCertFromPfxWrongPassword);
        registry.Register("System.Net.Security.TlsCertificate.FromPfxRaw", HandleCertFromPfxRaw);
        registry.Register("System.Net.Security.TlsCertificate.FromPemRaw", HandleCertFromPemRaw);
        registry.Register("System.Net.Security.TlsCertificate.FromPemMismatchAndEncrypted", HandleCertFromPemMismatchAndEncrypted);
        registry.Register("System.Net.Security.TlsCertificate.CreateSelfSigned", HandleCertCreateSelfSigned);
        registry.Register("System.Net.Security.TlsStream.LoopbackRoundTrip", HandleTlsLoopbackRoundTrip);
        registry.Register("System.Net.Security.TlsStream.AlpnNegotiation", HandleTlsAlpnNegotiation);
        registry.Register("System.Net.Security.TlsStream.MutualTls", HandleTlsMutualTls);

        // System.Net.ServerSentEvents
        registry.Register("System.Net.ServerSentEvents.SseParser.ParseEvents", HandleSseParserParseEvents);
        registry.Register("System.Net.ServerSentEvents.SseReader.ReadEvents", HandleSseReaderReadEvents);

        // System.Net.WebSockets
        registry.Register("System.Net.WebSockets.WebSocketCodec.ComputeAccept", HandleWsComputeAccept);
        registry.Register("System.Net.WebSockets.WebSocketCodec.ApplyMask", HandleWsApplyMask);
        registry.Register("System.Net.WebSockets.ClientWebSocket.RoundTrip", HandleWsClientRoundTrip);
        registry.Register("System.Net.WebSockets.ClientWebSocket.CloseHandshake", HandleWsClientCloseHandshake);
        registry.Register("System.Net.WebSockets.ClientWebSocket.WssRoundTrip", HandleWsClientWssRoundTrip);
        registry.Register("System.Net.WebSockets.ClientWebSocket.Errors", HandleWsClientErrors);
    }

    private static X509Certificate2 CreateSelfSignedCert(string subjectX500)
    {
        var dn = new X500DistinguishedName(subjectX500);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(dn, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.1"),
                new Oid("1.3.6.1.5.5.7.3.2"),
            },
            critical: false));

        if (TryExtractCommonName(subjectX500, out string cn) && !string.IsNullOrEmpty(cn))
        {
            var san = new SubjectAlternativeNameBuilder();
            if (IPAddress.TryParse(cn, out IPAddress? ip))
            {
                san.AddIpAddress(ip);
            }
            else
            {
                san.AddDnsName(cn);
            }
            req.CertificateExtensions.Add(san.Build());
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 raw = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(365));
        // Windows SChannel 対応のため PFX 経由で再ロードする
        byte[] pfx = raw.Export(X509ContentType.Pfx, "conf09tmp");
        return X509CertificateLoader.LoadPkcs12(pfx, "conf09tmp", X509KeyStorageFlags.Exportable);
    }

    private static bool TryExtractCommonName(string subjectX500, out string cn)
    {
        cn = string.Empty;
        string[] parts = subjectX500.Split(',');
        foreach (string part in parts)
        {
            string trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                cn = trimmed.Substring(3).Trim();
                return true;
            }
        }
        return false;
    }

    private static string ExportPrivateKeyPem(X509Certificate2 cert)
    {
        using ECDsa? ecdsa = cert.GetECDsaPrivateKey();
        if (ecdsa is not null)
        {
            return ecdsa.ExportPkcs8PrivateKeyPem();
        }
        using RSA? rsa = cert.GetRSAPrivateKey();
        if (rsa is not null)
        {
            return rsa.ExportPkcs8PrivateKeyPem();
        }
        throw new CryptographicException("秘密鍵のエクスポートに対応していない鍵形式です");
    }

    private static X509Certificate2 LoadPemWithExportableKey(string certPem, string keyPem)
    {
        using X509Certificate2 loaded = X509Certificate2.CreateFromPem(certPem, keyPem);
        byte[] pfx = loaded.Export(X509ContentType.Pfx, "conf09tmp");
        return X509CertificateLoader.LoadPkcs12(pfx, "conf09tmp", X509KeyStorageFlags.Exportable);
    }

    private static RpcOutcome HandleCertCreateAndExportRoundTrip(BinaryPayloadReader reader)
    {
        string subject = reader.ReadString();
        string pfxPassword = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 cert = CreateSelfSignedCert(subject);
            string certPem = cert.ExportCertificatePem();
            string keyPem = ExportPrivateKeyPem(cert);
            bool hasPemMarkers =
                certPem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) &&
                certPem.Contains("-----END CERTIFICATE-----", StringComparison.Ordinal) &&
                keyPem.Contains("PRIVATE KEY-----", StringComparison.Ordinal);

            using X509Certificate2 fromPem = LoadPemWithExportableKey(certPem, keyPem);
            bool pemRoundtripMatch = string.Equals(fromPem.ExportCertificatePem(), certPem, StringComparison.Ordinal);

            byte[] pfxBytes = cert.Export(X509ContentType.Pfx, pfxPassword);
            bool hasPfxBytes = pfxBytes.Length > 0;

            using X509Certificate2 fromPfx = X509CertificateLoader.LoadPkcs12(
                pfxBytes,
                pfxPassword,
                X509KeyStorageFlags.Exportable);
            bool pfxRoundtripMatch = string.Equals(fromPfx.ExportCertificatePem(), certPem, StringComparison.Ordinal);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(hasPemMarkers);
                w.WriteBool(pemRoundtripMatch);
                w.WriteBool(hasPfxBytes);
                w.WriteBool(pfxRoundtripMatch);
            });
        });
    }

    private static RpcOutcome HandleCertFromPfxWrongPassword(BinaryPayloadReader reader)
    {
        string subject = reader.ReadString();
        string correctPw = reader.ReadString();
        string wrongPw = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 cert = CreateSelfSignedCert(subject);
            byte[] pfx = cert.Export(X509ContentType.Pfx, correctPw);
            using X509Certificate2 loaded = X509CertificateLoader.LoadPkcs12(pfx, wrongPw);
            return RpcOutcome.Ok(w => w.WriteBool(loaded.HasPrivateKey));
        });
    }

    private static RpcOutcome HandleCertFromPfxRaw(BinaryPayloadReader reader)
    {
        byte[] pfxBytes = reader.ReadBytes();
        string password = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 loaded = X509CertificateLoader.LoadPkcs12(pfxBytes, password);
            if (!loaded.HasPrivateKey)
            {
                throw new CryptographicException("秘密鍵が含まれていません");
            }
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleCertFromPemRaw(BinaryPayloadReader reader)
    {
        string certPem = reader.ReadString();
        string keyPem = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 loaded = X509Certificate2.CreateFromPem(certPem, keyPem);
            return RpcOutcome.Ok(w => w.WriteBool(loaded.HasPrivateKey));
        });
    }

    private static RpcOutcome HandleCertFromPemMismatchAndEncrypted(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 certA = CreateSelfSignedCert("CN=cert-a");
            string certAPem = certA.ExportCertificatePem();
            if (mode == 0)
            {
                using X509Certificate2 certB = CreateSelfSignedCert("CN=cert-b");
                string keyBPem = ExportPrivateKeyPem(certB);
                using X509Certificate2 mismatch = X509Certificate2.CreateFromPem(certAPem, keyBPem);
                return RpcOutcome.Ok(w => w.WriteBool(mismatch.HasPrivateKey));
            }

            using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string encryptedPem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem(
                "secret",
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));
            using X509Certificate2 enc = X509Certificate2.CreateFromPem(certAPem, encryptedPem);
            return RpcOutcome.Ok(w => w.WriteBool(enc.HasPrivateKey));
        });
    }

    private static RpcOutcome HandleCertCreateSelfSigned(BinaryPayloadReader reader)
    {
        string subject = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 cert = CreateSelfSignedCert(subject);
            return RpcOutcome.Ok(w => w.WriteBool(cert.HasPrivateKey));
        });
    }

    private static System.Security.Authentication.SslProtocols MapProtocolMode(byte mode)
    {
        return mode switch
        {
            1 => System.Security.Authentication.SslProtocols.Tls12,
            2 => System.Security.Authentication.SslProtocols.Tls13,
            3 => System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
            _ => System.Security.Authentication.SslProtocols.None,
        };
    }

    private static RemoteCertificateValidationCallback BuildCustomCaValidator(X509Certificate2 caCert)
    {
        return (_, certificate, chain, sslPolicyErrors) =>
        {
            if ((sslPolicyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            {
                return false;
            }
            if ((sslPolicyErrors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
            {
                return false;
            }
            if (sslPolicyErrors == SslPolicyErrors.None)
            {
                return true;
            }
            if (certificate is null)
            {
                return false;
            }
            using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
            using var customChain = new X509Chain();
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.Add(caCert);
            if (chain is not null)
            {
                foreach (X509ChainElement elem in chain.ChainElements)
                {
                    customChain.ChainPolicy.ExtraStore.Add(elem.Certificate);
                }
            }
            return customChain.Build(leaf);
        };
    }

    private static void ReadExactBytes(Stream stream, byte[] buffer)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = stream.Read(buffer, offset, buffer.Length - offset);
            if (n == 0)
            {
                throw new EndOfStreamException("ストリーム終端に到達しました");
            }
            offset += n;
        }
    }

    private static async Task ReadExactBytesAsync(Stream stream, byte[] buffer)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset)).ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException("非同期ストリーム終端に到達しました");
            }
            offset += n;
        }
    }

    private static RpcOutcome HandleTlsLoopbackRoundTrip(BinaryPayloadReader reader)
    {
        bool isAsync = reader.ReadBool();
        byte protocolMode = reader.ReadU8();
        byte trustMode = reader.ReadU8();
        string serverName = reader.ReadString();
        byte[] payload = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 serverCert = CreateSelfSignedCert("CN=localhost");
            using X509Certificate2 caCert = X509CertificateLoader.LoadCertificate(serverCert.GetRawCertData());
            System.Security.Authentication.SslProtocols enabledProtocols = MapProtocolMode(protocolMode);

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            Exception? serverError = null;
            Task serverTask = Task.Run(async () =>
            {
                try
                {
                    using TcpClient accepted = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    accepted.ReceiveTimeout = 10_000;
                    accepted.SendTimeout = 10_000;
                    using NetworkStream netStream = accepted.GetStream();
                    using var ssl = new SslStream(netStream, leaveInnerStreamOpen: false);
                    var serverOpts = new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = enabledProtocols,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    };
                    if (isAsync)
                    {
                        await ssl.AuthenticateAsServerAsync(serverOpts, CancellationToken.None).ConfigureAwait(false);
                    }
                    else
                    {
                        ssl.AuthenticateAsServer(serverOpts);
                    }

                    byte[] recvBuf = new byte[payload.Length];
                    if (isAsync)
                    {
                        await ReadExactBytesAsync(ssl, recvBuf).ConfigureAwait(false);
                    }
                    else
                    {
                        ReadExactBytes(ssl, recvBuf);
                    }

                    for (int i = 0; i < recvBuf.Length; i++)
                    {
                        recvBuf[i] ^= 0x5A;
                    }

                    if (isAsync)
                    {
                        await ssl.WriteAsync(recvBuf).ConfigureAwait(false);
                        await ssl.FlushAsync().ConfigureAwait(false);
                        await ssl.ShutdownAsync().ConfigureAwait(false);
                        byte[] drain = new byte[64];
                        while (await ssl.ReadAsync(drain).ConfigureAwait(false) > 0) { }
                    }
                    else
                    {
                        ssl.Write(recvBuf);
                        ssl.Flush();
                        ssl.ShutdownAsync().GetAwaiter().GetResult();
                        byte[] drain = new byte[64];
                        while (ssl.Read(drain) > 0) { }
                    }
                }
                catch (Exception ex)
                {
                    serverError = ex;
                }
            });

            try
            {
                using var client = new TcpClient();
                client.ReceiveTimeout = 10_000;
                client.SendTimeout = 10_000;
                if (isAsync)
                {
                    client.ConnectAsync(IPAddress.Loopback, port).GetAwaiter().GetResult();
                }
                else
                {
                    client.Connect(IPAddress.Loopback, port);
                }

                RemoteCertificateValidationCallback? cb = trustMode switch
                {
                    0 => BuildCustomCaValidator(caCert),
                    2 => static (_, _, _, _) => true,
                    _ => null,
                };

                using NetworkStream clientNet = client.GetStream();
                using var clientSsl = new SslStream(clientNet, leaveInnerStreamOpen: false, cb);
                var clientOpts = new SslClientAuthenticationOptions
                {
                    TargetHost = serverName,
                    EnabledSslProtocols = enabledProtocols,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                };

                if (isAsync)
                {
                    clientSsl.AuthenticateAsClientAsync(clientOpts, CancellationToken.None).GetAwaiter().GetResult();
                    clientSsl.WriteAsync(ReadOnlyMemory<byte>.Empty).AsTask().GetAwaiter().GetResult();
                    clientSsl.WriteAsync(payload).GetAwaiter().GetResult();
                    clientSsl.FlushAsync().GetAwaiter().GetResult();
                }
                else
                {
                    clientSsl.AuthenticateAsClient(clientOpts);
                    clientSsl.Write(ReadOnlySpan<byte>.Empty);
                    clientSsl.Write(payload);
                    clientSsl.Flush();
                }

                byte[] echoed = new byte[payload.Length];
                if (isAsync)
                {
                    ReadExactBytesAsync(clientSsl, echoed).GetAwaiter().GetResult();
                    clientSsl.ShutdownAsync().GetAwaiter().GetResult();
                }
                else
                {
                    ReadExactBytes(clientSsl, echoed);
                    clientSsl.ShutdownAsync().GetAwaiter().GetResult();
                }

                bool protoValid =
                    clientSsl.SslProtocol == System.Security.Authentication.SslProtocols.Tls12 ||
                    clientSsl.SslProtocol == System.Security.Authentication.SslProtocols.Tls13;
                bool peerPresent = clientSsl.RemoteCertificate is not null;

                if (!serverTask.Wait(TimeSpan.FromSeconds(10)))
                {
                    throw new TimeoutException("TLS サーバータスクがタイムアウトしました");
                }
                if (serverError is not null)
                {
                    throw serverError;
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBytes(echoed);
                    w.WriteBool(protoValid);
                    w.WriteBool(peerPresent);
                });
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }

    private static RpcOutcome HandleTlsAlpnNegotiation(BinaryPayloadReader reader)
    {
        string[] serverAlpn = reader.ReadStringArray();
        string[] clientAlpn = reader.ReadStringArray();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 serverCert = CreateSelfSignedCert("CN=localhost");
            using X509Certificate2 caCert = X509CertificateLoader.LoadCertificate(serverCert.GetRawCertData());

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            string? serverNegotiated = null;
            Exception? serverError = null;
            Task serverTask = Task.Run(() =>
            {
                try
                {
                    using TcpClient accepted = listener.AcceptTcpClient();
                    accepted.ReceiveTimeout = 10_000;
                    accepted.SendTimeout = 10_000;
                    using NetworkStream netStream = accepted.GetStream();
                    using var ssl = new SslStream(netStream, leaveInnerStreamOpen: false);
                    var opts = new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ClientCertificateRequired = false,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        ApplicationProtocols = serverAlpn.Select(static p => new SslApplicationProtocol(p)).ToList(),
                    };
                    ssl.AuthenticateAsServer(opts);
                    ReadOnlyMemory<byte> proto = ssl.NegotiatedApplicationProtocol.Protocol;
                    serverNegotiated = proto.IsEmpty ? null : Encoding.UTF8.GetString(proto.Span);
                    ssl.ShutdownAsync().GetAwaiter().GetResult();
                    byte[] drain = new byte[64];
                    while (ssl.Read(drain) > 0) { }
                }
                catch (Exception ex)
                {
                    serverError = ex;
                }
            });

            try
            {
                using var client = new TcpClient();
                client.ReceiveTimeout = 10_000;
                client.SendTimeout = 10_000;
                client.Connect(IPAddress.Loopback, port);
                using NetworkStream net = client.GetStream();
                using var ssl = new SslStream(net, leaveInnerStreamOpen: false, BuildCustomCaValidator(caCert));
                var clientOpts = new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    ApplicationProtocols = clientAlpn.Select(static p => new SslApplicationProtocol(p)).ToList(),
                };
                ssl.AuthenticateAsClient(clientOpts);
                ReadOnlyMemory<byte> cProto = ssl.NegotiatedApplicationProtocol.Protocol;
                string? clientNegotiated = cProto.IsEmpty ? null : Encoding.UTF8.GetString(cProto.Span);
                ssl.ShutdownAsync().GetAwaiter().GetResult();

                if (!serverTask.Wait(TimeSpan.FromSeconds(10)))
                {
                    throw new TimeoutException("ALPN サーバータスクがタイムアウトしました");
                }
                if (serverError is not null)
                {
                    throw serverError;
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteOptionClass(clientNegotiated, static (pw, s) => pw.WriteString(s));
                    w.WriteOptionClass(serverNegotiated, static (pw, s) => pw.WriteString(s));
                });
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }

    private static RpcOutcome HandleTlsMutualTls(BinaryPayloadReader reader)
    {
        byte policy = reader.ReadU8();
        byte clientCertMode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using X509Certificate2 serverCert = CreateSelfSignedCert("CN=localhost");
            using X509Certificate2 serverCa = X509CertificateLoader.LoadCertificate(serverCert.GetRawCertData());
            using X509Certificate2 trustedClientCert = CreateSelfSignedCert("CN=trusted-client");
            using X509Certificate2 clientCa = X509CertificateLoader.LoadCertificate(trustedClientCert.GetRawCertData());
            using X509Certificate2 untrustedClientCert = CreateSelfSignedCert("CN=untrusted-client");

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            bool serverSawCert = false;
            Exception? serverError = null;
            Task serverTask = Task.Run(() =>
            {
                try
                {
                    using TcpClient accepted = listener.AcceptTcpClient();
                    accepted.ReceiveTimeout = 10_000;
                    accepted.SendTimeout = 10_000;
                    using NetworkStream netStream = accepted.GetStream();

                    RemoteCertificateValidationCallback serverValidator = (_, certificate, chain, sslErrors) =>
                    {
                        if (policy == 0)
                        {
                            return true;
                        }
                        if (certificate is null || (sslErrors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
                        {
                            return policy == 1;
                        }
                        using X509Certificate2 peer = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                        using var customChain = new X509Chain();
                        customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                        customChain.ChainPolicy.CustomTrustStore.Add(clientCa);
                        if (chain is not null)
                        {
                            foreach (X509ChainElement elem in chain.ChainElements)
                            {
                                customChain.ChainPolicy.ExtraStore.Add(elem.Certificate);
                            }
                        }
                        return customChain.Build(peer);
                    };

                    using var ssl = new SslStream(netStream, leaveInnerStreamOpen: false, serverValidator);
                    var opts = new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ClientCertificateRequired = policy != 0,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    };
                    ssl.AuthenticateAsServer(opts);
                    serverSawCert = ssl.RemoteCertificate is not null;

                    byte[] pingBuf = new byte[9];
                    ReadExactBytes(ssl, pingBuf);
                    byte[] pong = Encoding.UTF8.GetBytes("mtls-pong");
                    ssl.Write(pong);
                    ssl.Flush();
                    ssl.ShutdownAsync().GetAwaiter().GetResult();
                    byte[] drain = new byte[64];
                    while (ssl.Read(drain) > 0) { }
                }
                catch (Exception ex)
                {
                    serverError = ex;
                }
            });

            try
            {
                using var client = new TcpClient();
                client.ReceiveTimeout = 10_000;
                client.SendTimeout = 10_000;
                client.Connect(IPAddress.Loopback, port);
                using NetworkStream net = client.GetStream();
                using var ssl = new SslStream(net, leaveInnerStreamOpen: false, BuildCustomCaValidator(serverCa));

                var certs = new X509Certificate2Collection();
                if (clientCertMode == 1)
                {
                    certs.Add(trustedClientCert);
                }
                else if (clientCertMode == 2)
                {
                    certs.Add(untrustedClientCert);
                }

                var clientOpts = new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    ClientCertificates = certs,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                };
                ssl.AuthenticateAsClient(clientOpts);

                byte[] ping = Encoding.UTF8.GetBytes("mtls-ping");
                ssl.Write(ping);
                ssl.Flush();

                byte[] pongBuf = new byte[9];
                ReadExactBytes(ssl, pongBuf);
                string pongStr = Encoding.UTF8.GetString(pongBuf);
                ssl.ShutdownAsync().GetAwaiter().GetResult();

                if (!serverTask.Wait(TimeSpan.FromSeconds(10)))
                {
                    throw new TimeoutException("mTLS サーバータスクがタイムアウトしました");
                }
                if (serverError is not null)
                {
                    throw serverError;
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(serverSawCert);
                    w.WriteString(pongStr);
                });
            }
            finally
            {
                listener.Stop();
                serverTask.Wait(TimeSpan.FromSeconds(5));
            }
        });
    }
}
