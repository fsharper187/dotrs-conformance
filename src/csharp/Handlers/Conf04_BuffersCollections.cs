using System.Buffers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-04（System.Buffers &amp; System.Collections）の .NET 11 (Original) 側ハンドラ（前半）です。
/// </summary>
public sealed partial class Conf04_BuffersCollections : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        // System.Buffers: ByteSet (SearchValues<byte>)
        registry.Register("System.Buffers.ByteSet.SearchContains", HandleByteSetSearchContains);
        registry.Register("System.Buffers.ByteSet.SearchIndices", HandleByteSetSearchIndices);
        registry.Register("System.Buffers.ByteSet.SetAlgebra", HandleByteSetSetAlgebra);

        // System.Collections: Dictionary
        registry.Register("System.Collections.Dictionary.BasicOps", HandleDictionaryBasicOps);
        registry.Register("System.Collections.Dictionary.TryGetFound", HandleDictionaryTryGetFound);
        registry.Register("System.Collections.Dictionary.TryGetMissing", HandleDictionaryTryGetMissing);
        registry.Register("System.Collections.Dictionary.MissingKeySemantics", HandleDictionaryMissingKeySemantics);
        registry.Register("System.Collections.Dictionary.CapacityAndEquality", HandleDictionaryCapacityAndEquality);

        // System.Collections: AsciiIgnoreCase
        registry.Register("System.Collections.AsciiIgnoreCase.CompareHash", HandleAsciiIgnoreCaseCompareHash);
        registry.Register("System.Collections.AsciiIgnoreCase.NonAsciiAndOrdDiff", HandleAsciiIgnoreCaseNonAsciiAndOrdDiff);
        registry.Register("System.Collections.AsciiIgnoreCase.DictSetStrOps", HandleAsciiIgnoreCaseDictSetStrOps);

        // Part2: OrderedDictionary, HashSet, PriorityQueue, CollectionAliases
        RegisterPart2(registry);
    }

    private static SearchValues<byte> BuildSearchValues(byte kind, byte[] customBytes) => kind switch
    {
        0 => SearchValues.Create(customBytes),
        1 => SearchValues.Create(" \t\r\n"u8),
        2 => SearchValues.Create("0123456789"u8),
        3 => SearchValues.Create("0123456789abcdefABCDEF"u8),
        4 => SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"u8),
        _ => throw new RpcProtocolException($"不正な ByteSet 種別です: {kind}")
    };

    private static RpcOutcome HandleByteSetSearchContains(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        byte[] needleBytes = reader.ReadBytes();
        byte[] haystack = reader.ReadBytes();
        byte[] probes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            SearchValues<byte> sv = BuildSearchValues(kind, needleBytes);
            bool containsAny = haystack.AsSpan().ContainsAny(sv);
            byte[] probeFlags = new byte[probes.Length];
            for (int i = 0; i < probes.Length; i++)
            {
                probeFlags[i] = sv.Contains(probes[i]) ? (byte)1 : (byte)0;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(containsAny);
                w.WriteBytes(probeFlags);
            });
        });
    }

    private static RpcOutcome HandleByteSetSearchIndices(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        byte[] needleBytes = reader.ReadBytes();
        byte[] haystack = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            SearchValues<byte> sv = BuildSearchValues(kind, needleBytes);
            ReadOnlySpan<byte> span = haystack.AsSpan();
            int idxAny = span.IndexOfAny(sv);
            int idxExcept = span.IndexOfAnyExcept(sv);
            int lastAny = span.LastIndexOfAny(sv);

            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(idxAny);
                w.WriteI32(idxExcept);
                w.WriteI32(lastAny);
            });
        });
    }

    private static RpcOutcome HandleByteSetSetAlgebra(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        byte rStart = reader.ReadU8();
        byte rEnd = reader.ReadU8();
        byte[] a = reader.ReadBytes();
        byte[] b = reader.ReadBytes();
        byte b1 = reader.ReadU8();
        byte b2 = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var set = new HashSet<byte>();
            switch (op)
            {
                case 0:
                    if (rStart <= rEnd)
                    {
                        for (int x = rStart; x <= rEnd; x++)
                        {
                            set.Add((byte)x);
                        }
                    }
                    break;
                case 1:
                    foreach (byte x in a) set.Add(x);
                    foreach (byte x in b) set.Add(x);
                    break;
                case 2:
                    foreach (byte x in a) set.Add(x);
                    set.IntersectWith(b);
                    break;
                case 3:
                    for (int x = 0; x <= 255; x++) set.Add((byte)x);
                    foreach (byte x in a) set.Remove(x);
                    break;
                case 4:
                    foreach (byte x in a) set.Add(x);
                    foreach (byte x in b) set.Remove(x);
                    break;
                case 5:
                    if (rStart <= rEnd)
                    {
                        for (int x = rStart; x <= rEnd; x++) set.Add((byte)x);
                    }
                    set.Add(b1);
                    set.Remove(b2);
                    break;
                default:
                    throw new RpcProtocolException($"不正な SetAlgebra op です: {op}");
            }

            byte[] arr = set.ToArray();
            SearchValues<byte> sv = SearchValues.Create(arr);
            byte[] bitmap = new byte[32];
            for (int x = 0; x <= 255; x++)
            {
                if (sv.Contains((byte)x))
                {
                    bitmap[x >> 3] |= (byte)(1 << (x & 7));
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(bitmap);
                w.WriteBool(arr.Length == 0);
            });
        });
    }

    private static RpcOutcome HandleDictionaryBasicOps(BinaryPayloadReader reader)
    {
        uint opCount = reader.ReadU32();
        var ops = new List<(byte op, string key, int val)>((int)opCount);
        for (uint i = 0; i < opCount; i++)
        {
            byte op = reader.ReadU8();
            string key = reader.ReadString();
            int val = reader.ReadI32();
            ops.Add((op, key, val));
        }
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var dict = new Dictionary<string, int>(StringComparer.Ordinal);
            var outWriter = new BinaryPayloadWriter();

            foreach ((byte op, string key, int val) in ops)
            {
                switch (op)
                {
                    case 0: // insert
                    {
                        int? prev = dict.TryGetValue(key, out int old) ? old : null;
                        dict[key] = val;
                        outWriter.WriteU8(0);
                        outWriter.WriteOption(prev, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 1: // try_add
                    {
                        bool added = dict.TryAdd(key, val);
                        outWriter.WriteU8(1);
                        outWriter.WriteBool(added);
                        break;
                    }
                    case 2: // remove
                    {
                        int? prev = dict.Remove(key, out int old) ? old : null;
                        outWriter.WriteU8(2);
                        outWriter.WriteOption(prev, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 3: // get
                    {
                        int? found = dict.TryGetValue(key, out int cur) ? cur : null;
                        outWriter.WriteU8(3);
                        outWriter.WriteOption(found, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 4: // get_or
                    {
                        int v = dict.GetValueOrDefault(key, val);
                        outWriter.WriteU8(4);
                        outWriter.WriteI32(v);
                        break;
                    }
                    case 5: // contains_key
                    {
                        outWriter.WriteU8(5);
                        outWriter.WriteBool(dict.ContainsKey(key));
                        break;
                    }
                    case 6: // clear
                    {
                        dict.Clear();
                        break;
                    }
                    case 7: // retain (val >= threshold)
                    {
                        string[] allKeys = dict.Keys.ToArray();
                        foreach (string k in allKeys)
                        {
                            if (dict[k] < val)
                            {
                                dict.Remove(k);
                            }
                        }
                        break;
                    }
                    case 8: // get_or_add
                    {
                        if (!dict.TryGetValue(key, out int cur))
                        {
                            cur = val;
                            dict[key] = cur;
                        }
                        outWriter.WriteU8(8);
                        outWriter.WriteI32(cur);
                        break;
                    }
                    case 9: // get_mut_add
                    {
                        int? updated = null;
                        if (dict.TryGetValue(key, out int cur))
                        {
                            cur += val;
                            dict[key] = cur;
                            updated = cur;
                        }
                        outWriter.WriteU8(9);
                        outWriter.WriteOption(updated, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    default:
                        throw new RpcProtocolException($"不正な Dictionary op です: {op}");
                }
            }

            // 全件列挙比較時のみキー・値昇順ソートを許可
            KeyValuePair<string, int>[] sortedPairs = dict.OrderBy(static kv => kv.Key, StringComparer.Ordinal).ToArray();
            string[] sortedKeys = dict.Keys.OrderBy(static k => k, StringComparer.Ordinal).ToArray();
            int[] sortedValues = dict.Values.OrderBy(static v => v).ToArray();

            byte[] opsBytes = outWriter.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(opsBytes);
                w.WriteU32((uint)dict.Count);
                w.WriteBool(dict.Count == 0);
                w.WriteArray(sortedPairs, static (pw, kv) =>
                {
                    pw.WriteString(kv.Key);
                    pw.WriteI32(kv.Value);
                });
                w.WriteStringArray(sortedKeys);
                w.WriteI32Array(sortedValues);
            });
        });
    }

    private static RpcOutcome HandleDictionaryTryGetFound(BinaryPayloadReader reader)
    {
        (string k, int v)[] pairs = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        string query = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var dict = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in pairs)
            {
                dict[k] = v;
            }
            int found = dict[query];
            return RpcOutcome.Ok(w => w.WriteI32(found));
        });
    }

    private static RpcOutcome HandleDictionaryTryGetMissing(BinaryPayloadReader reader)
    {
        (string k, int v)[] pairs = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        string query = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var dict = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in pairs)
            {
                dict[k] = v;
            }
            int found = dict[query];
            return RpcOutcome.Ok(w => w.WriteI32(found));
        });
    }

    private static RpcOutcome HandleDictionaryMissingKeySemantics(BinaryPayloadReader reader)
    {
        (string k, int v)[] pairs = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        string query = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var dict = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in pairs)
            {
                dict[k] = v;
            }
            int found = dict[query];
            return RpcOutcome.Ok(w => w.WriteI32(found));
        });
    }

    private static RpcOutcome HandleDictionaryCapacityAndEquality(BinaryPayloadReader reader)
    {
        uint cap = reader.ReadU32();
        (string k, int v)[] pairsA = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        (string k, int v)[] pairsB = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var dictA = new Dictionary<string, int>((int)cap, StringComparer.Ordinal);
            dictA.EnsureCapacity((int)cap + 8);
            foreach ((string k, int v) in pairsA)
            {
                dictA[k] = v;
            }

            var dictB = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in pairsB)
            {
                dictB[k] = v;
            }

            bool equal = dictA.Count == dictB.Count;
            if (equal)
            {
                foreach (KeyValuePair<string, int> kv in dictA)
                {
                    if (!dictB.TryGetValue(kv.Key, out int bv) || bv != kv.Value)
                    {
                        equal = false;
                        break;
                    }
                }
            }

            dictA.TrimExcess();
            uint countAfterTrim = (uint)dictA.Count;
            dictA.Clear();
            dictA.TrimExcess();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(equal);
                w.WriteU32(countAfterTrim);
                w.WriteBool(dictA.Count == 0);
            });
        });
    }

    private static RpcOutcome HandleAsciiIgnoreCaseCompareHash(BinaryPayloadReader reader)
    {
        string a = reader.ReadString();
        string b = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            StringComparer cmp = StringComparer.OrdinalIgnoreCase;
            bool eq = cmp.Equals(a, b);
            int ordSign = Math.Sign(cmp.Compare(a, b));
            bool hashEq = cmp.GetHashCode(a) == cmp.GetHashCode(b);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(eq);
                w.WriteI32(ordSign);
                if (eq)
                {
                    w.WriteBool(hashEq);
                }
                else
                {
                    w.WriteBool(true); // 不等価時のハッシュ値は非決定的衝突があり得るため比較対象外として固定値
                }
            });
        });
    }

    private static RpcOutcome HandleAsciiIgnoreCaseNonAsciiAndOrdDiff(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        string a = reader.ReadString();
        string b = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            _ = kind;
            StringComparer cmp = StringComparer.OrdinalIgnoreCase;
            bool eq = cmp.Equals(a, b);
            int ordSign = Math.Sign(cmp.Compare(a, b));
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(eq);
                w.WriteI32(ordSign);
            });
        });
    }

    private static RpcOutcome HandleAsciiIgnoreCaseDictSetStrOps(BinaryPayloadReader reader)
    {
        (string k, int v)[] inserts = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        string tryAddKey = reader.ReadString();
        int tryAddVal = reader.ReadI32();
        string mutKey = reader.ReadString();
        int mutDelta = reader.ReadI32();
        string[] queries = reader.ReadStringArray();
        string removeKey = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var dict = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var insertPrevs = new int?[inserts.Length];
            var setAdds = new bool[inserts.Length];
            for (int i = 0; i < inserts.Length; i++)
            {
                (string k, int v) = inserts[i];
                insertPrevs[i] = dict.TryGetValue(k, out int old) ? old : null;
                dict[k] = v;
                setAdds[i] = set.Add(k);
            }

            bool tryAddOk = dict.TryAdd(tryAddKey, tryAddVal);
            bool mutFound = false;
            if (dict.TryGetValue(mutKey, out int mv))
            {
                dict[mutKey] = mv + mutDelta;
                mutFound = true;
            }

            var queryOut = new (bool dictContains, int? dictVal, int dictOr, bool setContains)[queries.Length];
            for (int i = 0; i < queries.Length; i++)
            {
                string q = queries[i];
                bool dc = dict.ContainsKey(q);
                int? dv = dict.TryGetValue(q, out int qv) ? qv : null;
                int dor = dict.GetValueOrDefault(q, -999);
                bool sc = set.Contains(q);
                queryOut[i] = (dc, dv, dor, sc);
            }

            int? removedDictVal = dict.Remove(removeKey, out int rd) ? rd : null;
            bool removedSetOk = set.Remove(removeKey);

            KeyValuePair<string, int>[] sortedDict = dict.OrderBy(static kv => kv.Key, StringComparer.Ordinal).ToArray();
            string[] sortedSet = set.OrderBy(static s => s, StringComparer.Ordinal).ToArray();

            return RpcOutcome.Ok(w =>
            {
                w.WriteArray(insertPrevs, static (pw, opt) => pw.WriteOption(opt, static (pw2, x) => pw2.WriteI32(x)));
                w.WriteArray(setAdds, static (pw, b) => pw.WriteBool(b));
                w.WriteBool(tryAddOk);
                w.WriteBool(mutFound);
                w.WriteArray(queryOut, static (pw, item) =>
                {
                    pw.WriteBool(item.dictContains);
                    pw.WriteOption(item.dictVal, static (pw2, x) => pw2.WriteI32(x));
                    pw.WriteI32(item.dictOr);
                    pw.WriteBool(item.setContains);
                });
                w.WriteOption(removedDictVal, static (pw, x) => pw.WriteI32(x));
                w.WriteBool(removedSetOk);
                w.WriteArray(sortedDict, static (pw, kv) =>
                {
                    pw.WriteString(kv.Key);
                    pw.WriteI32(kv.Value);
                });
                w.WriteStringArray(sortedSet);
            });
        });
    }
}
