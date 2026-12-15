using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-10（System.Net.Http）の .NET 11 (Original) 側ハンドラ前半です。
/// </summary>
public sealed partial class Conf10_NetHttp : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Net.Http.HttpHeaders.OpsAndQuery", HandleHeadersOpsAndQuery);
        registry.Register("System.Net.Http.HttpHeaders.BasicAndBearerAuth", HandleHeadersBasicAndBearerAuth);

        registry.Register("System.Net.Http.HttpContent.FactoryAndRead", HandleContentFactoryAndRead);
        registry.Register("System.Net.Http.HttpContent.FormUrlEncoded", HandleContentFormUrlEncoded);
        registry.Register("System.Net.Http.HttpContent.WithContentType", HandleContentWithContentType);
        registry.Register("System.Net.Http.HttpContent.JsonRoundTrip", HandleContentJsonRoundTrip);

        registry.Register("System.Net.Http.MultipartFormDataContent.Serialize", HandleMultipartSerialize);

        registry.Register("System.Net.Http.HttpRequestMessage.MethodParse", HandleRequestMethodParse);
        registry.Register("System.Net.Http.HttpRequestMessage.VersionFormat", HandleRequestVersionFormat);
        registry.Register("System.Net.Http.HttpRequestMessage.BuildAndMutate", HandleRequestBuildAndMutate);

        registry.Register("System.Net.Http.HttpResponseMessage.InspectAndEnsure", HandleResponseInspectAndEnsure);

        RegisterClientHandlers(registry);
    }

    private static RpcOutcome HandleHeadersOpsAndQuery(BinaryPayloadReader reader)
    {
        (byte op, string name, string value)[] ops = reader.ReadArray(static r =>
        {
            byte op = r.ReadU8();
            string name = r.ReadString();
            string val = r.ReadString();
            return (op, name, val);
        });
        string queryName = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "http://localhost/");
            HttpRequestHeaders headers = req.Headers;

            foreach ((byte op, string name, string value) in ops)
            {
                switch (op)
                {
                    case 0:
                        headers.Add(name, value);
                        break;
                    case 1:
                        headers.Remove(name);
                        headers.Add(name, value);
                        break;
                    case 2:
                        headers.Remove(name);
                        break;
                    case 3:
                        headers.Clear();
                        break;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(op));
                }
            }

            bool contains = headers.Contains(queryName);
            string? firstVal = null;
            List<string> allVals = [];
            if (headers.TryGetValues(queryName, out IEnumerable<string>? values))
            {
                foreach (string v in values)
                {
                    firstVal ??= v;
                    allVals.Add(v);
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(contains);
                w.WriteOptionClass(firstVal, static (pw, s) => pw.WriteString(s));
                w.WriteStringArray(allVals);
            });
        });
    }

    private static RpcOutcome HandleHeadersBasicAndBearerAuth(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        string a = reader.ReadString();
        string b = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "http://localhost/");
            if (mode == 0)
            {
                string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{a}:{b}"));
                req.Headers.Authorization = new AuthenticationHeaderValue("Basic", encoded);
            }
            else if (mode == 1)
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", a);
            }
            else
            {
                throw new ArgumentOutOfRangeException(nameof(mode));
            }

            string? authHeader = req.Headers.TryGetValues("Authorization", out IEnumerable<string>? vals)
                ? vals.FirstOrDefault()
                : null;

            return RpcOutcome.Ok(w =>
            {
                w.WriteOptionClass(authHeader, static (pw, s) => pw.WriteString(s));
            });
        });
    }

    private static RpcOutcome HandleContentFactoryAndRead(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using HttpContent content = kind switch
            {
                0 => new ByteArrayContent([]),
                1 => CreateBytesContent(data),
                2 => new StringContent(StrictUtf8.GetString(data), Encoding.UTF8, "text/plain"),
                3 => new StringContent(StrictUtf8.GetString(data), Encoding.UTF8, "application/json"),
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };

            byte[] raw = content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            string? ct = content.Headers.ContentType?.ToString();
            ulong len = (ulong)raw.LongLength;
            bool isEmpty = raw.Length == 0;

            return RpcOutcome.Ok(w =>
            {
                w.WriteOptionClass(ct, static (pw, s) => pw.WriteString(s));
                w.WriteU64(len);
                w.WriteBool(isEmpty);
                w.WriteBytes(raw);
            });
        });
    }

    private static ByteArrayContent CreateBytesContent(byte[] data)
    {
        var c = new ByteArrayContent(data);
        c.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return c;
    }

    private static RpcOutcome HandleContentFormUrlEncoded(BinaryPayloadReader reader)
    {
        (string key, string val)[] pairs = reader.ReadArray(static r => (r.ReadString(), r.ReadString()));
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var list = new List<KeyValuePair<string, string>>(pairs.Length);
            foreach ((string k, string v) in pairs)
            {
                list.Add(new KeyValuePair<string, string>(k, v));
            }

            using var content = new FormUrlEncodedContent(list);
            byte[] raw = content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            string? ct = content.Headers.ContentType?.ToString();

            return RpcOutcome.Ok(w =>
            {
                w.WriteOptionClass(ct, static (pw, s) => pw.WriteString(s));
                w.WriteBytes(raw);
            });
        });
    }

    private static RpcOutcome HandleContentWithContentType(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        string contentType = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var content = new ByteArrayContent(data);
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            string? ct = content.Headers.ContentType?.ToString();
            byte[] raw = content.ReadAsByteArrayAsync().GetAwaiter().GetResult();

            return RpcOutcome.Ok(w =>
            {
                w.WriteOptionClass(ct, static (pw, s) => pw.WriteString(s));
                w.WriteBytes(raw);
            });
        });
    }

    private sealed class JsonDto
    {
        public string name { get; set; } = "";
        public int count { get; set; }
        public bool active { get; set; }
    }

    private static RpcOutcome HandleContentJsonRoundTrip(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        string textOrName = reader.ReadString();
        int count = reader.ReadI32();
        bool active = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode == 0)
            {
                JsonNode? node = JsonNode.Parse(textOrName);
                string serialized = node?.ToJsonString() ?? "null";
                using var content = new StringContent(serialized, Encoding.UTF8, "application/json");
                string rawText = content.ReadAsStringAsync().GetAwaiter().GetResult();
                JsonNode? parsed = JsonNode.Parse(rawText) ?? throw new JsonException("null");
                string outName = parsed["name"]?.GetValue<string>() ?? "";
                int outCount = parsed["count"]?.GetValue<int>() ?? 0;
                bool outActive = parsed["active"]?.GetValue<bool>() ?? false;
                string? ct = content.Headers.ContentType?.ToString();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteOptionClass(ct, static (pw, s) => pw.WriteString(s));
                    w.WriteString(outName);
                    w.WriteI32(outCount);
                    w.WriteBool(outActive);
                });
            }
            if (mode == 1)
            {
                var dto = new JsonDto { name = textOrName, count = count, active = active };
                string json = JsonSerializer.Serialize(dto);
                using var content = new StringContent(json, Encoding.UTF8, "application/json");
                string rawText = content.ReadAsStringAsync().GetAwaiter().GetResult();
                JsonDto decoded = JsonSerializer.Deserialize<JsonDto>(rawText) ?? throw new JsonException("null");
                string? ct = content.Headers.ContentType?.ToString();

                return RpcOutcome.Ok(w =>
                {
                    w.WriteOptionClass(ct, static (pw, s) => pw.WriteString(s));
                    w.WriteString(decoded.name);
                    w.WriteI32(decoded.count);
                    w.WriteBool(decoded.active);
                });
            }
            if (mode == 2)
            {
                _ = JsonNode.Parse(textOrName);
                throw new JsonException("有効な JSON として解釈されました");
            }
            if (mode == 3)
            {
                var bad = new { val = double.NaN };
                _ = JsonSerializer.Serialize(bad);
                throw new InvalidOperationException("NaN がシリアライズされました");
            }

            throw new ArgumentOutOfRangeException(nameof(mode));
        });
    }

    private static RpcOutcome HandleMultipartSerialize(BinaryPayloadReader reader)
    {
        string boundary = reader.ReadString();
        (string name, string value)[] textParts = reader.ReadArray(static r => (r.ReadString(), r.ReadString()));
        (string name, string? fileName, string? contentType, byte[] data)[] byteParts = reader.ReadArray(static r =>
        {
            string name = r.ReadString();
            string? fileName = r.ReadOptionClass(static x => x.ReadString());
            string? ct = r.ReadOptionClass(static x => x.ReadString());
            byte[] data = r.ReadBytes();
            return (name, fileName, ct, data);
        });
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var mp = new MultipartFormDataContent(boundary);
            int totalParts = 0;

            foreach ((string name, string value) in textParts)
            {
                if (string.IsNullOrEmpty(name))
                {
                    throw new ArgumentException("フィールド名が空です");
                }
                var sc = new StringContent(value, Encoding.UTF8, "text/plain");
                mp.Add(sc, name);
                totalParts++;
            }

            foreach ((string name, string? fileName, string? contentType, byte[] data) in byteParts)
            {
                if (string.IsNullOrEmpty(name))
                {
                    throw new ArgumentException("フィールド名が空です");
                }
                var bc = new ByteArrayContent(data);
                bc.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType ?? "application/octet-stream");
                if (fileName is not null)
                {
                    mp.Add(bc, name, fileName);
                }
                else
                {
                    mp.Add(bc, name);
                }
                totalParts++;
            }

            string ctHeader = mp.Headers.ContentType?.ToString() ?? "";
            byte[] bodyBytes = mp.ReadAsByteArrayAsync().GetAwaiter().GetResult();

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(ctHeader);
                w.WriteU32((uint)totalParts);
                w.WriteBytes(bodyBytes);
            });
        });
    }

    private static RpcOutcome HandleRequestMethodParse(BinaryPayloadReader reader)
    {
        string raw = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var m = HttpMethod.Parse(raw);
            return RpcOutcome.Ok(w => w.WriteString(m.Method.ToUpperInvariant()));
        });
    }

    private static RpcOutcome HandleRequestVersionFormat(BinaryPayloadReader reader)
    {
        byte major = reader.ReadU8();
        byte minor = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Version v = (major, minor) switch
            {
                (1, 0) => HttpVersion.Version10,
                (1, 1) => HttpVersion.Version11,
                _ => new Version(major, minor)
            };
            string formatted = $"HTTP/{v.Major}.{v.Minor}";
            return RpcOutcome.Ok(w => w.WriteString(formatted));
        });
    }

    private static RpcOutcome HandleRequestBuildAndMutate(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        string uri = reader.ReadString();
        byte versionMinor = reader.ReadU8();
        (string name, string value)[] headers = reader.ReadArray(static r => (r.ReadString(), r.ReadString()));
        string? basicUser = reader.ReadOptionClass(static r => r.ReadString());
        string? basicPass = reader.ReadOptionClass(static r => r.ReadString());
        string? bearer = reader.ReadOptionClass(static r => r.ReadString());
        string? overrideMethod = reader.ReadOptionClass(static r => r.ReadString());
        string? overrideUri = reader.ReadOptionClass(static r => r.ReadString());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using HttpRequestMessage req = kind switch
            {
                0 => new HttpRequestMessage(HttpMethod.Get, uri),
                1 => new HttpRequestMessage(HttpMethod.Post, uri)
                {
                    Content = new StringContent("hello-body", Encoding.UTF8, "text/plain")
                },
                2 => new HttpRequestMessage(HttpMethod.Put, uri)
                {
                    Content = CreateBytesContent([0x01, 0x02, 0x03, 0xFF])
                },
                3 => new HttpRequestMessage(HttpMethod.Delete, uri),
                4 => new HttpRequestMessage(HttpMethod.Patch, uri)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new JsonDto { name = "patch", count = 7, active = true }),
                        Encoding.UTF8,
                        "application/json")
                },
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };

            req.Version = versionMinor == 0 ? HttpVersion.Version10 : HttpVersion.Version11;

            foreach ((string name, string value) in headers)
            {
                req.Headers.Remove(name);
                req.Headers.Add(name, value);
            }

            if (basicUser is not null && basicPass is not null)
            {
                string enc = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{basicUser}:{basicPass}"));
                req.Headers.Authorization = new AuthenticationHeaderValue("Basic", enc);
            }
            if (bearer is not null)
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            }
            if (overrideMethod is not null)
            {
                req.Method = HttpMethod.Parse(overrideMethod);
            }
            if (overrideUri is not null)
            {
                req.RequestUri = new Uri(overrideUri);
            }

            string outMethod = req.Method.Method.ToUpperInvariant();
            string outUri = req.RequestUri?.AbsoluteUri ?? "";
            string outVersion = $"HTTP/{req.Version.Major}.{req.Version.Minor}";
            string? outAuth = req.Headers.TryGetValues("Authorization", out IEnumerable<string>? authVals)
                ? authVals.FirstOrDefault()
                : null;
            string? outCt = req.Content?.Headers.ContentType?.ToString();
            byte[] outBytes = req.Content is not null
                ? req.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                : [];

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(outMethod);
                w.WriteString(outUri);
                w.WriteString(outVersion);
                w.WriteOptionClass(outAuth, static (pw, s) => pw.WriteString(s));
                w.WriteOptionClass(outCt, static (pw, s) => pw.WriteString(s));
                w.WriteBytes(outBytes);
            });
        });
    }

    private static RpcOutcome HandleResponseInspectAndEnsure(BinaryPayloadReader reader)
    {
        ushort statusU16 = reader.ReadU16();
        string headerName = reader.ReadString();
        string headerVal = reader.ReadString();
        byte bodyKind = reader.ReadU8();
        string bodyStr = reader.ReadString();
        bool callEnsure = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var res = new HttpResponseMessage((HttpStatusCode)statusU16);
            res.Headers.Remove(headerName);
            res.Headers.Add(headerName, headerVal);

            res.Content = bodyKind switch
            {
                0 => new ByteArrayContent([]),
                1 => new StringContent(bodyStr, Encoding.UTF8, "text/plain"),
                2 => new StringContent(bodyStr, Encoding.UTF8, "application/json"),
                _ => throw new ArgumentOutOfRangeException(nameof(bodyKind))
            };

            if (callEnsure)
            {
                res.EnsureSuccessStatusCode();
            }

            ushort outStatus = (ushort)res.StatusCode;
            string outVersion = $"HTTP/{res.Version.Major}.{res.Version.Minor}";
            bool isSuccess = res.IsSuccessStatusCode;
            string? outHeader = res.Headers.TryGetValues(headerName, out IEnumerable<string>? hVals)
                ? hVals.FirstOrDefault()
                : null;
            byte[] outBytes = res.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            string? outCt = res.Content.Headers.ContentType?.ToString();

            return RpcOutcome.Ok(w =>
            {
                w.WriteU16(outStatus);
                w.WriteString(outVersion);
                w.WriteBool(isSuccess);
                w.WriteOptionClass(outHeader, static (pw, s) => pw.WriteString(s));
                w.WriteBytes(outBytes);
                w.WriteOptionClass(outCt, static (pw, s) => pw.WriteString(s));
            });
        });
    }
}
