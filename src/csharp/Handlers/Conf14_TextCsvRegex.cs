using System.Globalization;
using System.Text.RegularExpressions;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-14（System.Text.RegularExpressions）の .NET 11 側ハンドラモジュールです。
/// </summary>
public sealed partial class Conf14_TextCsvRegex : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Text.RegularExpressions.Regex.Compile", HandleRegexCompile);
        registry.Register("System.Text.RegularExpressions.Regex.IsMatch", HandleRegexIsMatch);
        registry.Register("System.Text.RegularExpressions.Regex.IsMatchTimeoutDiff", HandleRegexIsMatchTimeoutDiff);
        registry.Register("System.Text.RegularExpressions.Regex.Count", HandleRegexCount);
        registry.Register("System.Text.RegularExpressions.Regex.EnumerateMatches", HandleRegexEnumerateMatches);
        registry.Register("System.Text.RegularExpressions.Regex.MatchFirst", HandleRegexMatchFirst);
        registry.Register("System.Text.RegularExpressions.Regex.MatchesAll", HandleRegexMatchesAll);
        registry.Register("System.Text.RegularExpressions.Regex.GroupLookup", HandleRegexGroupLookup);
        registry.Register("System.Text.RegularExpressions.Regex.Replace", HandleRegexReplace);
        registry.Register("System.Text.RegularExpressions.Regex.ReplaceWith", HandleRegexReplaceWith);
        registry.Register("System.Text.RegularExpressions.Regex.Split", HandleRegexSplit);
        registry.Register("System.Text.RegularExpressions.Regex.Escape", HandleRegexEscape);
        registry.Register("System.Text.RegularExpressions.Regex.Unescape", HandleRegexUnescape);
    }

    private static RegexOptions MapOptions(uint bits)
    {
        if ((bits & ~0x1Fu) != 0)
        {
            throw new RpcProtocolException($"未知の RegexOptions ビットが含まれています: 0x{bits:X}");
        }

        RegexOptions opts = RegexOptions.None;
        if ((bits & 1u) != 0)
        {
            opts |= RegexOptions.IgnoreCase;
        }
        if ((bits & 2u) != 0)
        {
            opts |= RegexOptions.Multiline;
        }
        if ((bits & 4u) != 0)
        {
            opts |= RegexOptions.Singleline;
        }
        if ((bits & 8u) != 0)
        {
            opts |= RegexOptions.IgnorePatternWhitespace;
        }
        if ((bits & 16u) != 0)
        {
            opts |= RegexOptions.ExplicitCapture;
        }
        return opts;
    }

    private static RpcOutcome HandleRegexCompile(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            string[] groupNames = re.GetGroupNames();
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(re.ToString());
                w.WriteStringArray(groupNames);
            });
        });
    }

    private static RpcOutcome HandleRegexIsMatch(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            bool matched = re.IsMatch(input);
            return RpcOutcome.Ok(w => w.WriteBool(matched));
        });
    }

    private static RpcOutcome HandleRegexIsMatchTimeoutDiff(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        string input = reader.ReadString();
        uint timeoutMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(timeoutMs));
            bool matched = re.IsMatch(input);
            return RpcOutcome.Ok(w => w.WriteBool(matched));
        });
    }

    private static RpcOutcome HandleRegexCount(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            uint count = checked((uint)re.Count(input));
            return RpcOutcome.Ok(w => w.WriteU32(count));
        });
    }

    private static RpcOutcome HandleRegexEnumerateMatches(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            var items = new List<(uint Index, uint Length, string Value)>();
            foreach (ValueMatch vm in re.EnumerateMatches(input.AsSpan()))
            {
                items.Add((checked((uint)vm.Index), checked((uint)vm.Length), input.Substring(vm.Index, vm.Length)));
            }

            return RpcOutcome.Ok(w => w.WriteArray(items, static (pw, item) =>
            {
                pw.WriteU32(item.Index);
                pw.WriteU32(item.Length);
                pw.WriteString(item.Value);
            }));
        });
    }

    private static RpcOutcome HandleRegexMatchFirst(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            Match m = re.Match(input);
            return RpcOutcome.Ok(w =>
            {
                if (!m.Success)
                {
                    w.WriteBool(false);
                    return;
                }

                w.WriteBool(true);
                w.WriteU32(checked((uint)m.Index));
                w.WriteU32(checked((uint)m.Length));
                w.WriteString(m.Value);
                w.WriteU32(checked((uint)m.Groups.Count));
                for (int i = 0; i < m.Groups.Count; i++)
                {
                    Group g = m.Groups[i];
                    w.WriteBool(g.Success);
                    w.WriteU32(checked((uint)g.Index));
                    w.WriteU32(checked((uint)g.Length));
                    w.WriteString(g.Value);
                    w.WriteString(g.Name);
                }
            });
        });
    }

    private static RpcOutcome HandleRegexMatchesAll(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            MatchCollection mc = re.Matches(input);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)mc.Count));
                for (int i = 0; i < mc.Count; i++)
                {
                    Match m = mc[i];
                    w.WriteU32(checked((uint)m.Index));
                    w.WriteU32(checked((uint)m.Length));
                    w.WriteString(m.Value);
                    w.WriteU32(checked((uint)m.Groups.Count));
                    for (int gi = 0; gi < m.Groups.Count; gi++)
                    {
                        Group g = m.Groups[gi];
                        w.WriteBool(g.Success);
                        w.WriteU32(checked((uint)g.Index));
                        w.WriteU32(checked((uint)g.Length));
                        w.WriteString(g.Value);
                    }
                }
            });
        });
    }

    private static RpcOutcome HandleRegexGroupLookup(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        string lookupName = reader.ReadString();
        uint lookupIndex = reader.ReadU32();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            int num = re.GroupNumberFromName(lookupName);
            uint? groupIdxOpt = num >= 0 ? checked((uint)num) : null;
            Match m = re.Match(input);

            return RpcOutcome.Ok(w =>
            {
                w.WriteOption(groupIdxOpt, static (pw, v) => pw.WriteU32(v));
                if (!m.Success)
                {
                    w.WriteBool(false);
                    return;
                }

                w.WriteBool(true);
                if (num >= 0)
                {
                    Group ng = m.Groups[num];
                    w.WriteBool(true);
                    w.WriteBool(ng.Success);
                    w.WriteU32(checked((uint)ng.Index));
                    w.WriteU32(checked((uint)ng.Length));
                    w.WriteString(ng.Value);
                }
                else
                {
                    w.WriteBool(false);
                }

                if (lookupIndex < (uint)m.Groups.Count)
                {
                    Group ig = m.Groups[checked((int)lookupIndex)];
                    w.WriteBool(true);
                    w.WriteBool(ig.Success);
                    w.WriteU32(checked((uint)ig.Index));
                    w.WriteU32(checked((uint)ig.Length));
                    w.WriteString(ig.Value);
                }
                else
                {
                    w.WriteBool(false);
                }
            });
        });
    }

    private static RpcOutcome HandleRegexReplace(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        string replacement = reader.ReadString();
        uint? maxCount = reader.ReadOption(static r => r.ReadU32());
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            string output = maxCount.HasValue
                ? re.Replace(input, replacement, checked((int)maxCount.Value))
                : re.Replace(input, replacement);
            return RpcOutcome.Ok(w => w.WriteString(output));
        });
    }

    private static RpcOutcome HandleRegexReplaceWith(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        byte evaluatorId = reader.ReadU8();
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);
        if (evaluatorId > 2)
        {
            throw new RpcProtocolException($"未知の evaluatorId です: {evaluatorId}");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            string output = re.Replace(input, m => evaluatorId switch
            {
                0 => long.TryParse(m.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long n)
                    ? checked(n * 2).ToString(CultureInfo.InvariantCulture)
                    : m.Value,
                1 => $"[{m.Index}:{m.Value}]",
                2 => m.Groups.Count > 1 && m.Groups[1].Success
                    ? $"<{m.Groups[1].Value.ToUpperInvariant()}>"
                    : "<>",
                _ => m.Value,
            });
            return RpcOutcome.Ok(w => w.WriteString(output));
        });
    }

    private static RpcOutcome HandleRegexSplit(BinaryPayloadReader reader)
    {
        string pattern = reader.ReadString();
        uint optionsBits = reader.ReadU32();
        string input = reader.ReadString();
        uint? maxParts = reader.ReadOption(static r => r.ReadU32());
        reader.EnsureExhausted();
        RegexOptions opts = MapOptions(optionsBits);

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var re = new Regex(pattern, opts);
            string[] parts = maxParts.HasValue
                ? re.Split(input, checked((int)maxParts.Value))
                : re.Split(input);
            return RpcOutcome.Ok(w => w.WriteStringArray(parts));
        });
    }

    private static RpcOutcome HandleRegexEscape(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string escaped = Regex.Escape(text);
            return RpcOutcome.Ok(w => w.WriteString(escaped));
        });
    }

    private static RpcOutcome HandleRegexUnescape(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string unescaped = Regex.Unescape(text);
            return RpcOutcome.Ok(w => w.WriteString(unescaped));
        });
    }
}
