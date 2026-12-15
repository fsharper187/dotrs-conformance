using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-10（System.Net.Http）の .NET 11 (Original) 側 HttpClient ハンドラ群です。
/// </summary>
public sealed partial class Conf10_NetHttp
{
    private static void RegisterClientHandlers(HandlerRegistry registry)
    {
        registry.Register("System.Net.Http.HttpClient.BasicMethods", HandleClientBasicMethods);
        registry.Register("System.Net.Http.HttpClient.StatusAndErrors", HandleClientStatusAndErrors);
        registry.Register("System.Net.Http.HttpClient.ChunkedAndKeepAlive", HandleClientChunkedAndKeepAlive);
        registry.Register("System.Net.Http.HttpClient.Redirects", HandleClientRedirects);
        registry.Register("System.Net.Http.HttpClient.RedirectLimit", HandleClientRedirectLimit);
        registry.Register("System.Net.Http.HttpClient.Timeout", HandleClientTimeout);
        registry.Register("System.Net.Http.HttpClient.AsyncAndCancel", HandleClientAsyncAndCancel);
        registry.Register("System.Net.Http.HttpClient.PlainHttpProxy", HandleClientPlainHttpProxy);
        registry.Register("System.Net.Http.HttpClient.Streaming", HandleClientStreaming);
    }

    private sealed class ParsedHttpRequest
    {
        public string Method { get; init; } = "";
        public string Target { get; init; } = "";
        public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public byte[] Body { get; init; } = [];
    }

    private sealed class MockHttpServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly ManualResetEventSlim _stopEvent = new(false);
        private readonly Thread _thread;
        private int _acceptCount;
        private int _requestCount;

        public int Port { get; }
        public int AcceptCount => Volatile.Read(ref _acceptCount);
        public int RequestCount => Volatile.Read(ref _requestCount);

        public MockHttpServer(Func<ParsedHttpRequest, int, int, MockHttpResponse> handler, int maxConnections = 16)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;

            _thread = new Thread(() =>
            {
                try
                {
                    for (int c = 0; c < maxConnections && !_stopEvent.IsSet; c++)
                    {
                        TcpClient client;
                        try
                        {
                            client = _listener.AcceptTcpClient();
                        }
                        catch (SocketException)
                        {
                            break;
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }

                        Interlocked.Increment(ref _acceptCount);
                        using (client)
                        {
                            client.ReceiveTimeout = 4000;
                            client.SendTimeout = 4000;
                            using NetworkStream stream = client.GetStream();
                            var readBuf = new List<byte>();

                            while (!_stopEvent.IsSet)
                            {
                                ParsedHttpRequest? req = ReadOneRequest(stream, readBuf);
                                if (req is null)
                                {
                                    break;
                                }

                                int reqIdx = Interlocked.Increment(ref _requestCount);
                                MockHttpResponse resp = handler(req, reqIdx, _stopEvent.IsSet ? 1 : 0);
                                if (resp.DelayMs > 0)
                                {
                                    _stopEvent.Wait(resp.DelayMs);
                                }
                                if (_stopEvent.IsSet)
                                {
                                    break;
                                }

                                byte[] wire = resp.ToWireBytes();
                                stream.Write(wire, 0, wire.Length);
                                stream.Flush();

                                bool closeConn = resp.CloseConnection ||
                                    (req.Headers.TryGetValue("Connection", out string? connVal) &&
                                     connVal.Contains("close", StringComparison.OrdinalIgnoreCase));
                                if (closeConn)
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                catch
                {
                    // モック終了時のソケット切断は無視します
                }
            })
            {
                IsBackground = true
            };
            _thread.Start();
        }

        public ManualResetEventSlim StopEvent => _stopEvent;

        public void Dispose()
        {
            _stopEvent.Set();
            try
            {
                _listener.Stop();
            }
            catch
            {
                // 無視
            }
            _thread.Join(3000);
            _stopEvent.Dispose();
        }
    }

    private sealed class MockHttpResponse
    {
        public int StatusCode { get; init; } = 200;
        public string Reason { get; init; } = "OK";
        public List<(string Name, string Value)> Headers { get; init; } = [];
        public byte[] Body { get; init; } = [];
        public bool Chunked { get; init; }
        public int ChunkSplit { get; init; }
        public bool CloseConnection { get; init; }
        public int DelayMs { get; init; }

        public byte[] ToWireBytes()
        {
            var sb = new StringBuilder();
            sb.Append($"HTTP/1.1 {StatusCode} {Reason}\r\n");
            bool hasCl = false;
            bool hasTe = false;
            foreach ((string name, string val) in Headers)
            {
                if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) hasCl = true;
                if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) hasTe = true;
                sb.Append($"{name}: {val}\r\n");
            }
            if (Chunked)
            {
                if (!hasTe) sb.Append("Transfer-Encoding: chunked\r\n");
            }
            else if (!hasCl)
            {
                sb.Append($"Content-Length: {Body.Length}\r\n");
            }
            if (CloseConnection)
            {
                sb.Append("Connection: close\r\n");
            }
            sb.Append("\r\n");

            byte[] headBytes = Encoding.ASCII.GetBytes(sb.ToString());
            if (!Chunked)
            {
                byte[] full = new byte[headBytes.Length + Body.Length];
                Buffer.BlockCopy(headBytes, 0, full, 0, headBytes.Length);
                Buffer.BlockCopy(Body, 0, full, headBytes.Length, Body.Length);
                return full;
            }

            using var ms = new MemoryStream();
            ms.Write(headBytes);
            int split = ChunkSplit > 0 ? ChunkSplit : Body.Length;
            int offset = 0;
            while (offset < Body.Length)
            {
                int len = Math.Min(split, Body.Length - offset);
                byte[] sizeLine = Encoding.ASCII.GetBytes($"{len:X}\r\n");
                ms.Write(sizeLine);
                ms.Write(Body, offset, len);
                ms.Write("\r\n"u8);
                offset += len;
            }
            ms.Write("0\r\n\r\n"u8);
            return ms.ToArray();
        }
    }

    private static ParsedHttpRequest? ReadOneRequest(NetworkStream stream, List<byte> buf)
    {
        int headerEnd = FindHeaderEnd(buf);
        byte[] tmp = new byte[4096];
        while (headerEnd < 0)
        {
            int n;
            try
            {
                n = stream.Read(tmp, 0, tmp.Length);
            }
            catch
            {
                return null;
            }
            if (n <= 0)
            {
                return null;
            }
            for (int i = 0; i < n; i++)
            {
                buf.Add(tmp[i]);
            }
            headerEnd = FindHeaderEnd(buf);
        }

        string headText = Encoding.ASCII.GetString(buf.GetRange(0, headerEnd).ToArray());
        buf.RemoveRange(0, headerEnd + 4);

        string[] lines = headText.Split("\r\n", StringSplitOptions.None);
        if (lines.Length == 0)
        {
            return null;
        }
        string[] reqLine = lines[0].Split(' ', 3);
        if (reqLine.Length < 2)
        {
            return null;
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon > 0)
            {
                string name = lines[i][..colon].Trim();
                string val = lines[i][(colon + 1)..].Trim();
                headers[name] = val;
            }
        }

        int contentLen = 0;
        if (headers.TryGetValue("Content-Length", out string? clStr) &&
            int.TryParse(clStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedLen) &&
            parsedLen > 0)
        {
            contentLen = parsedLen;
        }

        while (buf.Count < contentLen)
        {
            int n;
            try
            {
                n = stream.Read(tmp, 0, tmp.Length);
            }
            catch
            {
                return null;
            }
            if (n <= 0)
            {
                return null;
            }
            for (int i = 0; i < n; i++)
            {
                buf.Add(tmp[i]);
            }
        }

        byte[] body = contentLen > 0 ? buf.GetRange(0, contentLen).ToArray() : [];
        if (contentLen > 0)
        {
            buf.RemoveRange(0, contentLen);
        }

        return new ParsedHttpRequest
        {
            Method = reqLine[0],
            Target = reqLine[1],
            Headers = headers,
            Body = body,
        };
    }

    private static int FindHeaderEnd(List<byte> buf)
    {
        for (int i = 0; i + 3 < buf.Count; i++)
        {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
            {
                return i;
            }
        }
        return -1;
    }

    private static HttpClient CreateLoopbackClient(
        string? baseAddress = null,
        TimeSpan? timeout = null,
        bool allowRedirect = true,
        int maxRedirects = 10,
        bool keepAlive = true,
        IWebProxy? proxy = null)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = allowRedirect,
            MaxAutomaticRedirections = maxRedirects,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseProxy = proxy is not null,
            Proxy = proxy,
            PooledConnectionLifetime = TimeSpan.FromSeconds(120),
        };
        var client = new HttpClient(handler);
        if (baseAddress is not null)
        {
            client.BaseAddress = new Uri(baseAddress);
        }
        if (timeout.HasValue)
        {
            client.Timeout = timeout.Value;
        }
        if (!keepAlive)
        {
            client.DefaultRequestHeaders.ConnectionClose = true;
        }
        return client;
    }

    private static RpcOutcome HandleClientBasicMethods(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var server = new MockHttpServer((req, _, _) =>
            {
                if (req.Method == "HEAD")
                {
                    return new MockHttpResponse
                    {
                        StatusCode = 200,
                        Headers = [("Content-Length", "42"), ("X-Head", "yes")],
                        Body = []
                    };
                }
                string xDef = req.Headers.GetValueOrDefault("X-Default", "");
                string ua = req.Headers.GetValueOrDefault("User-Agent", "");
                string xOver = req.Headers.GetValueOrDefault("X-Over", "");
                string bodyText = Encoding.UTF8.GetString(req.Body);
                string payload = $"{req.Method}|{req.Target}|{xDef}|{ua}|{xOver}|{bodyText}";
                return new MockHttpResponse
                {
                    StatusCode = 200,
                    Headers = [("Content-Type", "text/plain; charset=utf-8")],
                    Body = Encoding.UTF8.GetBytes(payload)
                };
            });

            using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
            client.DefaultRequestHeaders.Add("X-Default", "def-1");
            client.DefaultRequestHeaders.Add("X-Over", "from-client");
            client.DefaultRequestHeaders.Add("User-Agent", "dotrs-conf/1.0");

            string rGet = client.GetStringAsync("/items?p=1").GetAwaiter().GetResult();

            using HttpResponseMessage rPostMsg = client.PostAsync(
                "/items",
                new StringContent("post-日本語", Encoding.UTF8, "text/plain")).GetAwaiter().GetResult();
            string rPost = rPostMsg.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            using var putReq = new HttpRequestMessage(HttpMethod.Put, "/items/2");
            putReq.Headers.Add("X-Over", "from-req");
            putReq.Content = CreateBytesContent([0x41, 0x42, 0x43]);
            using HttpResponseMessage rPutMsg = client.Send(putReq);
            string rPut = rPutMsg.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            using HttpResponseMessage rPatchMsg = client.PatchAsync(
                "/items/2",
                new StringContent("{\"k\":1}", Encoding.UTF8, "application/json")).GetAwaiter().GetResult();
            string rPatch = rPatchMsg.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            using HttpResponseMessage rDelMsg = client.DeleteAsync("/items/2").GetAwaiter().GetResult();
            string rDel = rDelMsg.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            using var headReq = new HttpRequestMessage(HttpMethod.Head, "/head");
            using HttpResponseMessage rHeadMsg = client.Send(headReq);
            ushort headStatus = (ushort)rHeadMsg.StatusCode;
            long? headCl = rHeadMsg.Content.Headers.ContentLength;

            byte[] rawBytes = client.GetByteArrayAsync("/bin").GetAwaiter().GetResult();

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(rGet);
                w.WriteString(rPost);
                w.WriteString(rPut);
                w.WriteString(rPatch);
                w.WriteString(rDel);
                w.WriteU16(headStatus);
                w.WriteI64(headCl ?? -1);
                w.WriteBytes(rawBytes);
            });
        });
    }

    private static RpcOutcome HandleClientStatusAndErrors(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode == 2)
            {
                using HttpClient c = CreateLoopbackClient(timeout: TimeSpan.FromSeconds(3));
                _ = c.GetAsync("ftp://127.0.0.1/file").GetAwaiter().GetResult();
                throw new InvalidOperationException("ftp スキームが成功しました");
            }

            using var server = new MockHttpServer((_, _, _) => new MockHttpResponse
            {
                StatusCode = 404,
                Reason = "Not Found",
                Headers = [("Content-Type", "text/plain; charset=utf-8")],
                Body = Encoding.UTF8.GetBytes("not found")
            });

            using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
            if (mode == 0)
            {
                using HttpResponseMessage res = client.GetAsync("/missing").GetAwaiter().GetResult();
                ushort code = (ushort)res.StatusCode;
                bool ok = res.IsSuccessStatusCode;
                string body = res.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU16(code);
                    w.WriteBool(ok);
                    w.WriteString(body);
                });
            }
            if (mode == 1)
            {
                _ = client.GetStringAsync("/missing").GetAwaiter().GetResult();
                throw new InvalidOperationException("404 でエラーになりませんでした");
            }
            throw new ArgumentOutOfRangeException(nameof(mode));
        });
    }

    private static RpcOutcome HandleClientChunkedAndKeepAlive(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var server = new MockHttpServer((req, reqIdx, _) => new MockHttpResponse
            {
                StatusCode = 200,
                Chunked = true,
                ChunkSplit = 4,
                Body = Encoding.UTF8.GetBytes($"chunked-{reqIdx}:{req.Target}")
            });

            using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
            string r1 = client.GetStringAsync("/first").GetAwaiter().GetResult();
            string r2 = client.GetStringAsync("/second").GetAwaiter().GetResult();

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(r1);
                w.WriteString(r2);
                w.WriteU32((uint)server.AcceptCount);
                w.WriteU32((uint)server.RequestCount);
            });
        });
    }

    private static RpcOutcome HandleClientRedirects(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode == 3)
            {
                using var targetServer = new MockHttpServer((req, _, _) =>
                {
                    bool hasAuth = req.Headers.ContainsKey("Authorization");
                    return new MockHttpResponse
                    {
                        StatusCode = 200,
                        Body = Encoding.UTF8.GetBytes($"target:{req.Method}:{req.Target}:auth={hasAuth}")
                    };
                });
                using var originServer = new MockHttpServer((_, _, _) => new MockHttpResponse
                {
                    StatusCode = 302,
                    Reason = "Found",
                    Headers = [("Location", $"http://127.0.0.1:{targetServer.Port}/final")]
                });

                using HttpClient client = CreateLoopbackClient(timeout: TimeSpan.FromSeconds(5));
                using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{originServer.Port}/start");
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "secret-123");
                using HttpResponseMessage res = client.Send(req);
                string body = res.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU16((ushort)res.StatusCode);
                    w.WriteString(body);
                });
            }

            int redirectStatus = mode switch
            {
                0 => 302,
                1 => 307,
                2 => 308,
                _ => throw new ArgumentOutOfRangeException(nameof(mode))
            };

            using var server = new MockHttpServer((req, _, _) =>
            {
                if (req.Target == "/start")
                {
                    return new MockHttpResponse
                    {
                        StatusCode = redirectStatus,
                        Headers = [("Location", "/dest")]
                    };
                }
                string bodyText = Encoding.UTF8.GetString(req.Body);
                return new MockHttpResponse
                {
                    StatusCode = 200,
                    Body = Encoding.UTF8.GetBytes($"{req.Method}:{req.Target}:{bodyText}")
                };
            });

            using HttpClient c = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
            using HttpResponseMessage resp = c.PostAsync("/start", new StringContent("payload-data", Encoding.UTF8, "text/plain"))
                .GetAwaiter().GetResult();
            string outBody = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU16((ushort)resp.StatusCode);
                w.WriteString(outBody);
            });
        });
    }

    private static RpcOutcome HandleClientRedirectLimit(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var server = new MockHttpServer((req, idx, _) => new MockHttpResponse
            {
                StatusCode = 302,
                Headers = [("Location", $"/hop/{idx}")]
            });

            using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5), true, 2);
            using HttpResponseMessage res = client.GetAsync("/hop/0").GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteU16((ushort)res.StatusCode));
        });
    }

    private static RpcOutcome HandleClientTimeout(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var server = new MockHttpServer((_, _, _) => new MockHttpResponse
            {
                StatusCode = 200,
                DelayMs = 800,
                Body = "too-late"u8.ToArray(),
                CloseConnection = true
            });

            using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromMilliseconds(120));
            _ = client.GetStringAsync("/slow").GetAwaiter().GetResult();
            throw new InvalidOperationException("タイムアウトしませんでした");
        });
    }

    private static RpcOutcome HandleClientAsyncAndCancel(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode == 0)
            {
                using var server = new MockHttpServer((req, _, _) => new MockHttpResponse
                {
                    StatusCode = 200,
                    Body = Encoding.UTF8.GetBytes($"async:{req.Method}:{req.Target}:{Encoding.UTF8.GetString(req.Body)}")
                });
                using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
                using HttpResponseMessage r1 = client.GetAsync("/a1").GetAwaiter().GetResult();
                string s1 = r1.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                using HttpResponseMessage r2 = client.PostAsync("/a2", new StringContent("body2", Encoding.UTF8, "text/plain")).GetAwaiter().GetResult();
                string s2 = r2.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                byte[] b3 = client.GetByteArrayAsync("/a3").GetAwaiter().GetResult();
                string s4 = client.GetStringAsync("/a4").GetAwaiter().GetResult();
                return RpcOutcome.Ok(w =>
                {
                    w.WriteString(s1);
                    w.WriteString(s2);
                    w.WriteBytes(b3);
                    w.WriteString(s4);
                });
            }

            if (mode == 1)
            {
                using var server = new MockHttpServer((_, _, _) => new MockHttpResponse { StatusCode = 200 });
                using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
                using var cts = new CancellationTokenSource();
                cts.Cancel();
                using var req = new HttpRequestMessage(HttpMethod.Get, "/cancel-pre");
                _ = client.SendAsync(req, cts.Token).GetAwaiter().GetResult();
                throw new InvalidOperationException("事前キャンセルが効きませんでした");
            }

            if (mode == 2)
            {
                using var server = new MockHttpServer((_, _, _) => new MockHttpResponse
                {
                    StatusCode = 200,
                    DelayMs = 800,
                    Body = "late"u8.ToArray(),
                    CloseConnection = true
                });
                using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
                using var cts = new CancellationTokenSource(50);
                using var req = new HttpRequestMessage(HttpMethod.Get, "/cancel-mid");
                _ = client.SendAsync(req, cts.Token).GetAwaiter().GetResult();
                throw new InvalidOperationException("途中キャンセルが効きませんでした");
            }

            throw new ArgumentOutOfRangeException(nameof(mode));
        });
    }

    private static RpcOutcome HandleClientPlainHttpProxy(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var proxyServer = new MockHttpServer((req, _, _) =>
            {
                string host = req.Headers.GetValueOrDefault("Host", "");
                return new MockHttpResponse
                {
                    StatusCode = 200,
                    Body = Encoding.UTF8.GetBytes($"proxied|{req.Method}|{req.Target}|{host}")
                };
            });

            var proxy = new WebProxy($"http://127.0.0.1:{proxyServer.Port}");
            using HttpClient client = CreateLoopbackClient(timeout: TimeSpan.FromSeconds(5), proxy: proxy);
            string body = client.GetStringAsync("http://target.example:8080/proxied?a=1").GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteString(body));
        });
    }

    private static RpcOutcome HandleClientStreaming(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] expectedBody = Encoding.UTF8.GetBytes("streaming-chunked-payload-0123456789-日本語");
            using var server = new MockHttpServer((_, _, _) => new MockHttpResponse
            {
                StatusCode = 200,
                Chunked = true,
                ChunkSplit = 7,
                Headers = [("X-Stream", "yes")],
                Body = expectedBody
            });

            using HttpClient client = CreateLoopbackClient($"http://127.0.0.1:{server.Port}", TimeSpan.FromSeconds(5));
            using HttpResponseMessage res = client.GetAsync("/stream", HttpCompletionOption.ResponseHeadersRead)
                .GetAwaiter().GetResult();
            res.EnsureSuccessStatusCode();

            using Stream s = res.Content.ReadAsStreamAsync().GetAwaiter().GetResult();
            int chunkSize = mode == 0 ? 5 : 7;
            byte[] buf = new byte[chunkSize];
            using var outMs = new MemoryStream();
            while (true)
            {
                int n = mode == 0
                    ? s.Read(buf, 0, buf.Length)
                    : s.ReadAsync(buf, 0, buf.Length).GetAwaiter().GetResult();
                if (n <= 0) break;
                outMs.Write(buf, 0, n);
            }

            string? xStream = res.Headers.TryGetValues("X-Stream", out IEnumerable<string>? vals)
                ? vals.FirstOrDefault()
                : null;

            return RpcOutcome.Ok(w =>
            {
                w.WriteU16((ushort)res.StatusCode);
                w.WriteOptionClass(xStream, static (pw, v) => pw.WriteString(v));
                w.WriteBytes(outMs.ToArray());
            });
        });
    }
}
