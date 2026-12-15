using System.Collections.Specialized;
using System.Web;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-02 の .NET 11 (Original) 側ハンドラ（Uri / UriBuilder / QueryParams 部）です。
/// </summary>
public sealed partial class Conf02_SystemNumericVersionUri
{
    private static string? ExtractTrimmedOptional(string raw, char prefix)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }
        return raw[0] == prefix ? raw.Substring(1) : raw;
    }

    private static void WriteUriCommonFields(BinaryPayloadWriter w, Uri uri)
    {
        w.WriteString(uri.Scheme);
        w.WriteString(uri.DnsSafeHost);
        ushort? portOrDefault = uri.Port >= 0 ? (ushort)uri.Port : null;
        w.WriteOption(portOrDefault, static (wr, p) => wr.WriteU16(p));
        w.WriteString(uri.AbsolutePath);
        string? query = ExtractTrimmedOptional(uri.Query, '?');
        w.WriteOptionClass(query, static (wr, q) => wr.WriteString(q));
        w.WriteString(uri.PathAndQuery);
        string? fragment = ExtractTrimmedOptional(uri.Fragment, '#');
        w.WriteOptionClass(fragment, static (wr, f) => wr.WriteString(f));
        string? userInfo = string.IsNullOrEmpty(uri.UserInfo) ? null : uri.UserInfo;
        w.WriteOptionClass(userInfo, static (wr, ui) => wr.WriteString(ui));
        w.WriteBool(uri.Scheme == "http");
        w.WriteBool(uri.Scheme == "https");
        w.WriteBool(uri.IsFile);
        w.WriteBool(uri.Scheme == "ws");
        w.WriteBool(uri.Scheme == "wss");
    }

    private static RpcOutcome HandleUriParseComponents(BinaryPayloadReader reader)
    {
        string input = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var uri = new Uri(input, UriKind.Absolute);
            return RpcOutcome.Ok(w => WriteUriCommonFields(w, uri));
        });
    }

    private static RpcOutcome HandleUriParseDotrsDetails(BinaryPayloadReader reader)
    {
        string input = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var uri = new Uri(input, UriKind.Absolute);
            ushort? explicitPort = uri.IsDefaultPort || uri.Port < 0 ? null : (ushort)uri.Port;
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(uri.AbsoluteUri);
                w.WriteString(uri.Authority);
                w.WriteOption(explicitPort, static (wr, p) => wr.WriteU16(p));
                w.WriteString(uri.Authority);
            });
        });
    }

    private static RpcOutcome HandleUriResolve(BinaryPayloadReader reader)
    {
        string baseStr = reader.ReadString();
        string refStr = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var baseUri = new Uri(baseStr, UriKind.Absolute);
            var resolved = new Uri(baseUri, refStr);
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(resolved.AbsoluteUri);
                w.WriteString(resolved.Scheme);
                w.WriteString(resolved.DnsSafeHost);
                ushort? portOrDefault = resolved.Port >= 0 ? (ushort)resolved.Port : null;
                w.WriteOption(portOrDefault, static (wr, p) => wr.WriteU16(p));
                w.WriteString(resolved.AbsolutePath);
                string? query = ExtractTrimmedOptional(resolved.Query, '?');
                w.WriteOptionClass(query, static (wr, q) => wr.WriteString(q));
                string? fragment = ExtractTrimmedOptional(resolved.Fragment, '#');
                w.WriteOptionClass(fragment, static (wr, f) => wr.WriteString(f));
            });
        });
    }

    private static RpcOutcome HandleUriEncodeComponent(BinaryPayloadReader reader)
    {
        string input = reader.ReadString();
        reader.EnsureExhausted();

        string encoded = Uri.EscapeDataString(input);
        return RpcOutcome.Ok(w => w.WriteString(encoded));
    }

    private static RpcOutcome HandleUriDecodeComponent(BinaryPayloadReader reader)
    {
        string input = reader.ReadString();
        reader.EnsureExhausted();

        string decoded = Uri.UnescapeDataString(input);
        return RpcOutcome.Ok(w => w.WriteString(decoded));
    }

    private static RpcOutcome HandleUriFilePathRoundTrip(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        string input = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            switch (mode)
            {
                case 0:
                {
                    if (string.IsNullOrEmpty(input) || !Path.IsPathFullyQualified(input))
                    {
                        throw new UriFormatException("絶対ファイルパスではありません");
                    }
                    var uri = new Uri(input);
                    if (!uri.IsFile)
                    {
                        throw new UriFormatException("file URI ではありません");
                    }
                    return RpcOutcome.Ok(w => w.WriteString(uri.AbsoluteUri));
                }
                case 1:
                {
                    var uri = new Uri(input, UriKind.Absolute);
                    if (!uri.IsFile || !string.IsNullOrEmpty(uri.UserInfo))
                    {
                        throw new UriFormatException("有効な file URI ではありません");
                    }
                    if (!uri.IsDefaultPort && uri.Port >= 0)
                    {
                        throw new UriFormatException("file URI にポートは指定できません");
                    }
                    string local = uri.LocalPath;
                    if (local.Contains('\0'))
                    {
                        throw new UriFormatException("NUL 文字が含まれています");
                    }
                    return RpcOutcome.Ok(w => w.WriteString(local));
                }
                case 2:
                {
                    if (string.IsNullOrEmpty(input) || !Path.IsPathFullyQualified(input))
                    {
                        throw new UriFormatException("絶対ファイルパスではありません");
                    }
                    var uri = new Uri(input);
                    if (!uri.IsFile)
                    {
                        throw new UriFormatException("file URI ではありません");
                    }
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteString(uri.AbsoluteUri);
                        w.WriteString(uri.LocalPath);
                    });
                }
                default:
                    throw new RpcProtocolException($"不正な FilePath mode です: {mode}");
            }
        });
    }

    private static RpcOutcome HandleUriBuilderModify(BinaryPayloadReader reader)
    {
        string? baseUri = reader.ReadOptionClass(static r => r.ReadString());
        string? scheme = reader.ReadOptionClass(static r => r.ReadString());
        bool hasUserInfoPatch = reader.ReadBool();
        string? userInfoVal = hasUserInfoPatch ? reader.ReadOptionClass(static r => r.ReadString()) : null;
        string? host = reader.ReadOptionClass(static r => r.ReadString());
        bool hasPortPatch = reader.ReadBool();
        ushort? portVal = hasPortPatch ? reader.ReadOption(static r => r.ReadU16()) : null;
        string? path = reader.ReadOptionClass(static r => r.ReadString());
        bool hasFragmentPatch = reader.ReadBool();
        string? fragmentVal = hasFragmentPatch ? reader.ReadOptionClass(static r => r.ReadString()) : null;
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            UriBuilder builder = baseUri is not null ? new UriBuilder(baseUri) : new UriBuilder();
            if (scheme is not null)
            {
                builder.Scheme = scheme;
            }
            if (hasUserInfoPatch)
            {
                if (userInfoVal is null)
                {
                    builder.UserName = string.Empty;
                    builder.Password = string.Empty;
                }
                else
                {
                    int colonIdx = userInfoVal.IndexOf(':');
                    if (colonIdx >= 0)
                    {
                        builder.UserName = userInfoVal.Substring(0, colonIdx);
                        builder.Password = userInfoVal.Substring(colonIdx + 1);
                    }
                    else
                    {
                        builder.UserName = userInfoVal;
                        builder.Password = string.Empty;
                    }
                }
            }
            if (host is not null)
            {
                builder.Host = host;
            }
            if (hasPortPatch)
            {
                builder.Port = portVal.HasValue ? portVal.Value : -1;
            }
            if (path is not null)
            {
                builder.Path = path;
            }
            if (hasFragmentPatch)
            {
                builder.Fragment = fragmentVal is null ? string.Empty : fragmentVal.TrimStart('#');
            }

            Uri built = builder.Uri;
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(built.AbsoluteUri);
                w.WriteString(built.Scheme);
                w.WriteString(built.DnsSafeHost);
                ushort? portOrDefault = built.Port >= 0 ? (ushort)built.Port : null;
                w.WriteOption(portOrDefault, static (wr, p) => wr.WriteU16(p));
                w.WriteString(built.AbsolutePath);
                string? frag = ExtractTrimmedOptional(built.Fragment, '#');
                w.WriteOptionClass(frag, static (wr, f) => wr.WriteString(f));
                string? ui = string.IsNullOrEmpty(built.UserInfo) ? null : built.UserInfo;
                w.WriteOptionClass(ui, static (wr, u) => wr.WriteString(u));
            });
        });
    }

    private static RpcOutcome HandleQueryParamsParseCompare(BinaryPayloadReader reader)
    {
        string raw = reader.ReadString();
        _ = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            NameValueCollection nvc = HttpUtility.ParseQueryString(raw);
            var pairs = new List<(string Key, string Value)>();
            for (int i = 0; i < nvc.Count; i++)
            {
                string key = nvc.GetKey(i) ?? string.Empty;
                string[]? vals = nvc.GetValues(i);
                if (vals is null)
                {
                    pairs.Add((key, string.Empty));
                }
                else
                {
                    foreach (string v in vals)
                    {
                        pairs.Add((key, v));
                    }
                }
            }

            string encoded = nvc.ToString() ?? string.Empty;
            return RpcOutcome.Ok(w =>
            {
                w.WriteArray(pairs, static (wr, kv) =>
                {
                    wr.WriteString(kv.Key);
                    wr.WriteString(kv.Value);
                });
                w.WriteString(encoded);
            });
        });
    }
}
