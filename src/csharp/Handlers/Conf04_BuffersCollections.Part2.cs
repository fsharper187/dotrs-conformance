using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf04_BuffersCollections
{
    private static void RegisterPart2(HandlerRegistry registry)
    {
        // System.Collections: OrderedDictionary
        registry.Register("System.Collections.OrderedDictionary.SequenceOps", HandleOrderedDictionarySequenceOps);
        registry.Register("System.Collections.OrderedDictionary.TryInsertAtError", HandleOrderedDictionaryTryInsertAtError);
        registry.Register("System.Collections.OrderedDictionary.InsertAtSameIndex", HandleOrderedDictionaryInsertAtSameIndex);
        registry.Register("System.Collections.OrderedDictionary.RemoveAtOutOfBounds", HandleOrderedDictionaryRemoveAtOutOfBounds);

        // System.Collections: HashSet
        registry.Register("System.Collections.HashSet.BasicAndSetOps", HandleHashSetBasicAndSetOps);
        registry.Register("System.Collections.HashSet.Relations", HandleHashSetRelations);

        // System.Collections: PriorityQueue
        registry.Register("System.Collections.PriorityQueue.HeapOps", HandlePriorityQueueHeapOps);
        registry.Register("System.Collections.PriorityQueue.FromVecBuild", HandlePriorityQueueFromVecBuild);
        registry.Register("System.Collections.PriorityQueue.EmptyBehavior", HandlePriorityQueueEmptyBehavior);

        // System.Collections: CollectionAliases (List, Queue, SortedDictionary, SortedSet)
        registry.Register("System.Collections.CollectionAliases.ListOps", HandleCollectionAliasesListOps);
        registry.Register("System.Collections.CollectionAliases.QueueOps", HandleCollectionAliasesQueueOps);
        registry.Register("System.Collections.CollectionAliases.SortedDictionaryOps", HandleCollectionAliasesSortedDictionaryOps);
        registry.Register("System.Collections.CollectionAliases.SortedSetOps", HandleCollectionAliasesSortedSetOps);
    }

    private static RpcOutcome HandleOrderedDictionarySequenceOps(BinaryPayloadReader reader)
    {
        uint opCount = reader.ReadU32();
        var ops = new List<(byte op, int idx, string key, int val)>((int)opCount);
        for (uint i = 0; i < opCount; i++)
        {
            byte op = reader.ReadU8();
            int idx = reader.ReadI32();
            string key = reader.ReadString();
            int val = reader.ReadI32();
            ops.Add((op, idx, key, val));
        }
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var od = new OrderedDictionary<string, int>(StringComparer.Ordinal);
            var outWriter = new BinaryPayloadWriter();

            foreach ((byte op, int idx, string key, int val) in ops)
            {
                switch (op)
                {
                    case 0: // insert
                    {
                        int? prev = od.TryGetValue(key, out int old) ? old : null;
                        od[key] = val;
                        outWriter.WriteU8(0);
                        outWriter.WriteOption(prev, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 1: // try_add
                    {
                        bool added = od.TryAdd(key, val);
                        outWriter.WriteU8(1);
                        outWriter.WriteBool(added);
                        break;
                    }
                    case 2: // get_at
                    {
                        outWriter.WriteU8(2);
                        if (idx >= 0 && idx < od.Count)
                        {
                            KeyValuePair<string, int> kv = od.GetAt(idx);
                            outWriter.WriteBool(true);
                            outWriter.WriteString(kv.Key);
                            outWriter.WriteI32(kv.Value);
                        }
                        else
                        {
                            outWriter.WriteBool(false);
                        }
                        break;
                    }
                    case 3: // set_at
                    {
                        outWriter.WriteU8(3);
                        if (idx >= 0 && idx < od.Count)
                        {
                            od.SetAt(idx, val);
                            outWriter.WriteBool(true);
                        }
                        else
                        {
                            outWriter.WriteBool(false);
                        }
                        break;
                    }
                    case 4: // remove
                    {
                        int? prev = od.Remove(key, out int old) ? old : null;
                        outWriter.WriteU8(4);
                        outWriter.WriteOption(prev, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 5: // remove_at
                    {
                        outWriter.WriteU8(5);
                        if (idx >= 0 && idx < od.Count)
                        {
                            KeyValuePair<string, int> kv = od.GetAt(idx);
                            od.RemoveAt(idx);
                            outWriter.WriteBool(true);
                            outWriter.WriteString(kv.Key);
                            outWriter.WriteI32(kv.Value);
                        }
                        else
                        {
                            outWriter.WriteBool(false);
                        }
                        break;
                    }
                    case 6: // index_of
                    {
                        int pos = od.IndexOf(key);
                        outWriter.WriteU8(6);
                        outWriter.WriteOption(pos >= 0 ? (uint?)pos : null, static (w, x) => w.WriteU32(x));
                        break;
                    }
                    case 7: // get
                    {
                        int? found = od.TryGetValue(key, out int cur) ? cur : null;
                        outWriter.WriteU8(7);
                        outWriter.WriteOption(found, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 8: // get_or
                    {
                        int res = od.TryGetValue(key, out int cur) ? cur : val;
                        outWriter.WriteU8(8);
                        outWriter.WriteI32(res);
                        break;
                    }
                    case 9: // contains_key
                    {
                        outWriter.WriteU8(9);
                        outWriter.WriteBool(od.ContainsKey(key));
                        break;
                    }
                    case 10: // clear
                    {
                        od.Clear();
                        break;
                    }
                    case 11: // retain (val >= threshold)
                    {
                        for (int i = od.Count - 1; i >= 0; i--)
                        {
                            if (od.GetAt(i).Value < val)
                            {
                                od.RemoveAt(i);
                            }
                        }
                        break;
                    }
                    case 12: // try_insert_at (成功ケースのみ)
                    {
                        od.Insert(idx, key, val);
                        outWriter.WriteU8(12);
                        outWriter.WriteBool(true);
                        break;
                    }
                    default:
                        throw new RpcProtocolException($"不正な OrderedDictionary op です: {op}");
                }
            }

            // ソート厳禁：挿入順をそのまま出力
            var items = new KeyValuePair<string, int>[od.Count];
            for (int i = 0; i < od.Count; i++)
            {
                items[i] = od.GetAt(i);
            }

            byte[] opsBytes = outWriter.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(opsBytes);
                w.WriteU32((uint)od.Count);
                w.WriteBool(od.Count == 0);
                w.WriteArray(items, static (pw, kv) =>
                {
                    pw.WriteString(kv.Key);
                    pw.WriteI32(kv.Value);
                });
            });
        });
    }

    private static RpcOutcome HandleOrderedDictionaryTryInsertAtError(BinaryPayloadReader reader)
    {
        (string k, int v)[] initial = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        uint idx = reader.ReadU32();
        string key = reader.ReadString();
        int val = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var od = new OrderedDictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in initial)
            {
                od[k] = v;
            }
            od.Insert(checked((int)idx), key, val);
            return RpcOutcome.Ok(static _ => { });
        });
    }

    private static RpcOutcome HandleOrderedDictionaryInsertAtSameIndex(BinaryPayloadReader reader)
    {
        (string k, int v)[] initial = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        uint idx = reader.ReadU32();
        string key = reader.ReadString();
        int val = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var od = new OrderedDictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in initial)
            {
                od[k] = v;
            }
            od.Insert(checked((int)idx), key, val);
            return RpcOutcome.Ok(static _ => { });
        });
    }

    private static RpcOutcome HandleOrderedDictionaryRemoveAtOutOfBounds(BinaryPayloadReader reader)
    {
        (string k, int v)[] initial = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        uint idx = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var od = new OrderedDictionary<string, int>(StringComparer.Ordinal);
            foreach ((string k, int v) in initial)
            {
                od[k] = v;
            }
            od.RemoveAt(checked((int)idx));
            return RpcOutcome.Ok(static _ => { });
        });
    }

    private static RpcOutcome HandleHashSetBasicAndSetOps(BinaryPayloadReader reader)
    {
        int[] initA = reader.ReadI32Array();
        byte op = reader.ReadU8();
        int[] argB = reader.ReadI32Array();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var set = new HashSet<int>();
            var addResults = new List<bool>(initA.Length);
            foreach (int x in initA)
            {
                addResults.Add(set.Add(x));
            }

            var opFlags = new List<bool>();
            switch (op)
            {
                case 0: // remove / contains / retain(even) / conditional clear
                    foreach (int x in argB)
                    {
                        opFlags.Add(set.Contains(x));
                        opFlags.Add(set.Remove(x));
                    }
                    set.RemoveWhere(static x => x % 2 != 0);
                    break;
                case 1: // union_with
                    set.UnionWith(argB);
                    break;
                case 2: // intersect_with
                    set.IntersectWith(argB);
                    break;
                case 3: // except_with
                    set.ExceptWith(argB);
                    break;
                case 4: // symmetric_difference_with (重複要素含む配列)
                    set.SymmetricExceptWith(argB);
                    break;
                case 5: // clear
                    set.Clear();
                    break;
                default:
                    throw new RpcProtocolException($"不正な HashSet op です: {op}");
            }

            // 全件列挙比較時のみ要素昇順ソートを許可
            int[] sorted = set.OrderBy(static x => x).ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteArray(addResults, static (pw, b) => pw.WriteBool(b));
                w.WriteArray(opFlags, static (pw, b) => pw.WriteBool(b));
                w.WriteU32((uint)set.Count);
                w.WriteBool(set.Count == 0);
                w.WriteI32Array(sorted);
            });
        });
    }

    private static RpcOutcome HandleHashSetRelations(BinaryPayloadReader reader)
    {
        int[] a = reader.ReadI32Array();
        int[] b = reader.ReadI32Array();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var setA = new HashSet<int>(a);
            var setB = new HashSet<int>(b);

            bool isSubset = setA.IsSubsetOf(setB);
            bool isSuperset = setA.IsSupersetOf(setB);
            bool isProperSubset = setA.IsProperSubsetOf(setB);
            bool isProperSuperset = setA.IsProperSupersetOf(setB);
            bool overlaps = setA.Overlaps(setB);
            bool isDisjoint = !overlaps;
            bool setEquals = setA.SetEquals(setB);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(isSubset);
                w.WriteBool(isSuperset);
                w.WriteBool(isProperSubset);
                w.WriteBool(isProperSuperset);
                w.WriteBool(overlaps);
                w.WriteBool(isDisjoint);
                w.WriteBool(setEquals);
            });
        });
    }

    private static RpcOutcome HandlePriorityQueueHeapOps(BinaryPayloadReader reader)
    {
        (string elem, int prio)[] initial = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        (byte op, string elem, int prio)[] ops = reader.ReadArray(static r => (r.ReadU8(), r.ReadString(), r.ReadI32()));
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var pq = new PriorityQueue<string, int>();
            foreach ((string e, int p) in initial)
            {
                pq.Enqueue(e, p);
            }

            var outWriter = new BinaryPayloadWriter();
            foreach ((byte op, string elem, int prio) in ops)
            {
                switch (op)
                {
                    case 0: // enqueue
                        pq.Enqueue(elem, prio);
                        break;
                    case 1: // dequeue -> Option<string>
                    {
                        bool ok = pq.TryDequeue(out string? deq, out _);
                        outWriter.WriteU8(1);
                        outWriter.WriteOptionClass(ok ? deq : null, static (w, s) => w.WriteString(s));
                        break;
                    }
                    case 2: // dequeue_with_priority -> Option<(string, i32)>
                    {
                        outWriter.WriteU8(2);
                        if (pq.TryDequeue(out string? deq, out int dp))
                        {
                            outWriter.WriteBool(true);
                            outWriter.WriteString(deq);
                            outWriter.WriteI32(dp);
                        }
                        else
                        {
                            outWriter.WriteBool(false);
                        }
                        break;
                    }
                    case 3: // peek -> Option<(string, i32)>
                    {
                        outWriter.WriteU8(3);
                        if (pq.TryPeek(out string? pk, out int pp))
                        {
                            outWriter.WriteBool(true);
                            outWriter.WriteString(pk);
                            outWriter.WriteI32(pp);
                        }
                        else
                        {
                            outWriter.WriteBool(false);
                        }
                        break;
                    }
                    case 4: // enqueue_dequeue -> (string, i32)
                    {
                        bool hasRoot = pq.TryPeek(out _, out int rootP);
                        string retE = pq.EnqueueDequeue(elem, prio);
                        int retP = (!hasRoot || prio < rootP) ? prio : rootP;
                        outWriter.WriteU8(4);
                        outWriter.WriteString(retE);
                        outWriter.WriteI32(retP);
                        break;
                    }
                    case 5: // dequeue_then_enqueue -> Option<(string, i32)>
                    {
                        outWriter.WriteU8(5);
                        if (pq.TryDequeue(out string? deq, out int dp))
                        {
                            outWriter.WriteBool(true);
                            outWriter.WriteString(deq);
                            outWriter.WriteI32(dp);
                        }
                        else
                        {
                            outWriter.WriteBool(false);
                        }
                        pq.Enqueue(elem, prio);
                        break;
                    }
                    case 6: // clear
                        pq.Clear();
                        break;
                    default:
                        throw new RpcProtocolException($"不正な PriorityQueue op です: {op}");
                }
            }

            uint count = (uint)pq.Count;
            bool isEmpty = pq.Count == 0;
            // ソート厳禁：dequeue 順をそのまま出力
            var drained = new List<(string elem, int prio)>(pq.Count);
            while (pq.TryDequeue(out string? deq, out int dp))
            {
                drained.Add((deq, dp));
            }

            byte[] opsBytes = outWriter.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(opsBytes);
                w.WriteU32(count);
                w.WriteBool(isEmpty);
                w.WriteArray(drained, static (pw, item) =>
                {
                    pw.WriteString(item.elem);
                    pw.WriteI32(item.prio);
                });
            });
        });
    }

    private static RpcOutcome HandlePriorityQueueFromVecBuild(BinaryPayloadReader reader)
    {
        (string elem, int prio)[] items = reader.ReadArray(static r => (r.ReadString(), r.ReadI32()));
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var pq = new PriorityQueue<string, int>(items);
            uint count = (uint)pq.Count;
            var drained = new List<(string elem, int prio)>(pq.Count);
            while (pq.TryDequeue(out string? e, out int p))
            {
                drained.Add((e, p));
            }
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(count);
                w.WriteArray(drained, static (pw, item) =>
                {
                    pw.WriteString(item.elem);
                    pw.WriteI32(item.prio);
                });
            });
        });
    }

    private static RpcOutcome HandlePriorityQueueEmptyBehavior(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var pq = new PriorityQueue<string, int>();
            if (mode == 0)
            {
                string val = pq.Dequeue();
                return RpcOutcome.Ok(w => w.WriteString(val));
            }
            if (mode == 1)
            {
                string val = pq.Peek();
                return RpcOutcome.Ok(w => w.WriteString(val));
            }
            throw new RpcProtocolException($"不正な PriorityQueueEmptyBehavior mode です: {mode}");
        });
    }

    private static RpcOutcome HandleCollectionAliasesListOps(BinaryPayloadReader reader)
    {
        (byte op, int idx, int val)[] ops = reader.ReadArray(static r => (r.ReadU8(), r.ReadI32(), r.ReadI32()));
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var list = new List<int>();
            var outWriter = new BinaryPayloadWriter();

            foreach ((byte op, int idx, int val) in ops)
            {
                switch (op)
                {
                    case 0: // push
                        list.Add(val);
                        break;
                    case 1: // insert (境界チェック)
                    {
                        bool ok = idx >= 0 && idx <= list.Count;
                        if (ok) list.Insert(idx, val);
                        outWriter.WriteU8(1);
                        outWriter.WriteBool(ok);
                        break;
                    }
                    case 2: // remove_at
                    {
                        int? removed = null;
                        if (idx >= 0 && idx < list.Count)
                        {
                            removed = list[idx];
                            list.RemoveAt(idx);
                        }
                        outWriter.WriteU8(2);
                        outWriter.WriteOption(removed, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 3: // get
                    {
                        int? got = (idx >= 0 && idx < list.Count) ? list[idx] : null;
                        outWriter.WriteU8(3);
                        outWriter.WriteOption(got, static (w, x) => w.WriteI32(x));
                        break;
                    }
                    case 4: // set
                    {
                        bool ok = idx >= 0 && idx < list.Count;
                        if (ok) list[idx] = val;
                        outWriter.WriteU8(4);
                        outWriter.WriteBool(ok);
                        break;
                    }
                    case 5: // contains
                        outWriter.WriteU8(5);
                        outWriter.WriteBool(list.Contains(val));
                        break;
                    case 6: // clear
                        list.Clear();
                        break;
                    default:
                        throw new RpcProtocolException($"不正な List op です: {op}");
                }
            }

            byte[] opsBytes = outWriter.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(opsBytes);
                w.WriteU32((uint)list.Count);
                w.WriteBool(list.Count == 0);
                w.WriteI32Array(list);
            });
        });
    }

    private static RpcOutcome HandleCollectionAliasesQueueOps(BinaryPayloadReader reader)
    {
        (byte op, string val)[] ops = reader.ReadArray(static r => (r.ReadU8(), r.ReadString()));
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var queue = new Queue<string>();
            var outWriter = new BinaryPayloadWriter();

            foreach ((byte op, string val) in ops)
            {
                switch (op)
                {
                    case 0: // enqueue
                        queue.Enqueue(val);
                        break;
                    case 1: // dequeue
                    {
                        bool ok = queue.TryDequeue(out string? item);
                        outWriter.WriteU8(1);
                        outWriter.WriteOptionClass(ok ? item : null, static (w, s) => w.WriteString(s));
                        break;
                    }
                    case 2: // peek
                    {
                        bool ok = queue.TryPeek(out string? item);
                        outWriter.WriteU8(2);
                        outWriter.WriteOptionClass(ok ? item : null, static (w, s) => w.WriteString(s));
                        break;
                    }
                    case 3: // clear
                        queue.Clear();
                        break;
                    default:
                        throw new RpcProtocolException($"不正な Queue op です: {op}");
                }
            }

            uint count = (uint)queue.Count;
            bool isEmpty = queue.Count == 0;
            // ソート厳禁：FIFO 順をそのまま出力
            var remaining = new List<string>(queue.Count);
            while (queue.TryDequeue(out string? s))
            {
                remaining.Add(s);
            }

            byte[] opsBytes = outWriter.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(opsBytes);
                w.WriteU32(count);
                w.WriteBool(isEmpty);
                w.WriteStringArray(remaining);
            });
        });
    }

    private static RpcOutcome HandleCollectionAliasesSortedDictionaryOps(BinaryPayloadReader reader)
    {
        (byte op, int key, string val)[] ops = reader.ReadArray(static r => (r.ReadU8(), r.ReadI32(), r.ReadString()));
        int rangeMin = reader.ReadI32();
        int rangeMax = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var sd = new SortedDictionary<int, string>();
            var outWriter = new BinaryPayloadWriter();

            foreach ((byte op, int key, string val) in ops)
            {
                switch (op)
                {
                    case 0: // insert
                    {
                        string? prev = sd.TryGetValue(key, out string? old) ? old : null;
                        sd[key] = val;
                        outWriter.WriteU8(0);
                        outWriter.WriteOptionClass(prev, static (w, s) => w.WriteString(s));
                        break;
                    }
                    case 1: // get
                    {
                        string? cur = sd.TryGetValue(key, out string? found) ? found : null;
                        outWriter.WriteU8(1);
                        outWriter.WriteOptionClass(cur, static (w, s) => w.WriteString(s));
                        break;
                    }
                    case 2: // contains_key
                        outWriter.WriteU8(2);
                        outWriter.WriteBool(sd.ContainsKey(key));
                        break;
                    case 3: // remove
                    {
                        string? prev = sd.Remove(key, out string? old) ? old : null;
                        outWriter.WriteU8(3);
                        outWriter.WriteOptionClass(prev, static (w, s) => w.WriteString(s));
                        break;
                    }
                    case 4: // clear
                        sd.Clear();
                        break;
                    default:
                        throw new RpcProtocolException($"不正な SortedDictionary op です: {op}");
                }
            }

            // ソート禁止：ネイティブのキー昇順をそのまま出力
            var allItems = new List<(int k, string v)>(sd.Count);
            var rangeItems = new List<(int k, string v)>();
            foreach (KeyValuePair<int, string> kv in sd)
            {
                allItems.Add((kv.Key, kv.Value));
                if (kv.Key >= rangeMin && kv.Key <= rangeMax)
                {
                    rangeItems.Add((kv.Key, kv.Value));
                }
            }

            byte[] opsBytes = outWriter.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(opsBytes);
                w.WriteU32((uint)sd.Count);
                w.WriteBool(sd.Count == 0);
                w.WriteArray(allItems, static (pw, item) =>
                {
                    pw.WriteI32(item.k);
                    pw.WriteString(item.v);
                });
                w.WriteArray(rangeItems, static (pw, item) =>
                {
                    pw.WriteI32(item.k);
                    pw.WriteString(item.v);
                });
            });
        });
    }

    private static RpcOutcome HandleCollectionAliasesSortedSetOps(BinaryPayloadReader reader)
    {
        int[] a = reader.ReadI32Array();
        int[] b = reader.ReadI32Array();
        int rangeMin = reader.ReadI32();
        int rangeMax = reader.ReadI32();
        int removeVal = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var setA = new SortedSet<int>();
            var addFlags = new bool[a.Length];
            for (int i = 0; i < a.Length; i++)
            {
                addFlags[i] = setA.Add(a[i]);
            }
            var setB = new SortedSet<int>(b);

            int? minVal = setA.Count > 0 ? setA.Min : null;
            int? maxVal = setA.Count > 0 ? setA.Max : null;
            int[] view = rangeMin <= rangeMax ? setA.GetViewBetween(rangeMin, rangeMax).ToArray() : [];
            bool isSubset = setA.IsSubsetOf(setB);
            bool isSuperset = setA.IsSupersetOf(setB);
            bool overlaps = setA.Overlaps(setB);
            bool removed = setA.Remove(removeVal);

            // ソート禁止：SortedSet ネイティブ昇順をそのまま出力
            int[] afterAll = setA.ToArray();

            return RpcOutcome.Ok(w =>
            {
                w.WriteArray(addFlags, static (pw, flag) => pw.WriteBool(flag));
                w.WriteOption(minVal, static (pw, x) => pw.WriteI32(x));
                w.WriteOption(maxVal, static (pw, x) => pw.WriteI32(x));
                w.WriteI32Array(view);
                w.WriteBool(isSubset);
                w.WriteBool(isSuperset);
                w.WriteBool(overlaps);
                w.WriteBool(removed);
                w.WriteU32((uint)setA.Count);
                w.WriteI32Array(afterAll);
            });
        });
    }
}
