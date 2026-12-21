using System.Threading.Channels;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf17_ThreadingAsyncChannels
{
    private static RpcOutcome HandleSemaphoreBasicAndTry(BinaryPayloadReader reader)
    {
        uint initial = reader.ReadU32();
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (op == 0)
            {
                using var sem = new SemaphoreSlim(checked((int)initial));
                uint acquired = 0;
                for (uint i = 0; i < initial; i++)
                {
                    if (sem.Wait(0))
                    {
                        acquired++;
                    }
                }

                bool extra = sem.Wait(0);
                if (acquired > 0)
                {
                    sem.Release(checked((int)acquired));
                }

                uint finalCount = checked((uint)sem.CurrentCount);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU32(acquired);
                    w.WriteBool(extra);
                    w.WriteU32(finalCount);
                });
            }

            if (op == 1)
            {
                using var sem = new SemaphoreSlim(0);
                sem.Release(3);
                bool got1 = sem.Wait(0);
                bool duringIs2 = sem.CurrentCount == 2;
                if (got1)
                {
                    sem.Release();
                }

                uint finalCount = checked((uint)sem.CurrentCount);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU32(got1 ? 1u : 0u);
                    w.WriteBool(duringIs2);
                    w.WriteU32(finalCount);
                });
            }

            throw new RpcProtocolException($"不明な op です: {op}");
        });
    }

    private static RpcOutcome HandleSemaphoreConcurrentCap(BinaryPayloadReader reader)
    {
        uint permits = reader.ReadU32();
        uint taskCount = reader.ReadU32();
        uint holdMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var sem = new SemaphoreSlim(checked((int)permits));
            int active = 0;
            int maxSeen = 0;

            var tasks = new Task[taskCount];
            for (uint i = 0; i < taskCount; i++)
            {
                tasks[i] = Task.Run(async () =>
                {
                    await sem.WaitAsync().ConfigureAwait(false);
                    try
                    {
                        int cur = Interlocked.Increment(ref active);
                        UpdateMax(ref maxSeen, cur);
                        await Task.Delay(checked((int)holdMs)).ConfigureAwait(false);
                        Interlocked.Decrement(ref active);
                    }
                    finally
                    {
                        sem.Release();
                    }
                });
            }

            Task.WhenAll(tasks).GetAwaiter().GetResult();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)Volatile.Read(ref maxSeen)));
                w.WriteU32(checked((uint)sem.CurrentCount));
            });
        });
    }

    private static void UpdateMax(ref int target, int value)
    {
        int snapshot = Volatile.Read(ref target);
        while (value > snapshot)
        {
            int prev = Interlocked.CompareExchange(ref target, value, snapshot);
            if (prev == snapshot)
            {
                break;
            }
            snapshot = prev;
        }
    }

    private static RpcOutcome HandleSemaphoreAcquireWithToken(BinaryPayloadReader reader)
    {
        uint initial = reader.ReadU32();
        byte cancelMode = reader.ReadU8();
        uint cancelAfterMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var sem = new SemaphoreSlim(checked((int)initial));
            using var cts = new CancellationTokenSource();
            bool held = false;

            if (cancelMode == 1)
            {
                cts.Cancel();
            }
            else if (cancelMode == 2)
            {
                held = sem.Wait(0);
                cts.CancelAfter(checked((int)cancelAfterMs));
            }
            else if (cancelMode != 0)
            {
                throw new RpcProtocolException($"不明な cancelMode です: {cancelMode}");
            }

            try
            {
                sem.WaitAsync(cts.Token).GetAwaiter().GetResult();
                sem.Release();
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }
            finally
            {
                if (held)
                {
                    sem.Release();
                }
            }
        });
    }

    private static RpcOutcome HandleChannelUnboundedSyncAndClose(BinaryPayloadReader reader)
    {
        int[] items = reader.ReadI32Array();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Channel<int> ch = Channel.CreateUnbounded<int>();
            bool allSent = true;
            for (int i = 0; i < items.Length; i++)
            {
                if (!ch.Writer.TryWrite(items[i]))
                {
                    allSent = false;
                }
            }

            bool firstClose = ch.Writer.TryComplete();
            bool secondClose = ch.Writer.TryComplete();
            bool sendAfterClose = ch.Writer.TryWrite(999);

            var drained = new List<int>();
            while (ch.Reader.TryRead(out int val))
            {
                drained.Add(val);
            }

            bool extraRecv = ch.Reader.TryRead(out _);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(allSent);
                w.WriteBool(firstClose);
                w.WriteBool(secondClose);
                w.WriteBool(sendAfterClose);
                w.WriteI32Array(drained);
                w.WriteBool(extraRecv);
            });
        });
    }

    private static RpcOutcome HandleChannelUnboundedMpmc(BinaryPayloadReader reader)
    {
        uint producers = reader.ReadU32();
        uint itemsPer = reader.ReadU32();
        uint consumers = reader.ReadU32();
        reader.EnsureExhausted();

        if (producers == 0 || consumers == 0)
        {
            throw new RpcProtocolException("producers と consumers は 1 以上である必要があります");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Channel<int> ch = Channel.CreateUnbounded<int>();

            var producerTasks = new Task[producers];
            for (uint p = 0; p < producers; p++)
            {
                uint pid = p;
                producerTasks[p] = Task.Run(async () =>
                {
                    for (uint seq = 0; seq < itemsPer; seq++)
                    {
                        int val = checked((int)(pid * 1000u + seq));
                        await ch.Writer.WriteAsync(val).ConfigureAwait(false);
                    }
                });
            }

            var consumerTasks = new Task<List<int>>[consumers];
            for (uint c = 0; c < consumers; c++)
            {
                consumerTasks[c] = Task.Run(async () =>
                {
                    var list = new List<int>();
                    while (await ch.Reader.WaitToReadAsync().ConfigureAwait(false))
                    {
                        while (ch.Reader.TryRead(out int v))
                        {
                            list.Add(v);
                        }
                    }
                    return list;
                });
            }

            Task.WhenAll(producerTasks).GetAwaiter().GetResult();
            ch.Writer.Complete();
            List<int>[] buckets = Task.WhenAll(consumerTasks).GetAwaiter().GetResult();

            int expectedTotal = checked((int)(producers * itemsPer));
            var seen = new bool[expectedTotal];
            uint total = 0;
            bool allUnique = true;

            for (int b = 0; b < buckets.Length; b++)
            {
                List<int> list = buckets[b];
                for (int i = 0; i < list.Count; i++)
                {
                    total++;
                    int v = list[i];
                    int pid = v / 1000;
                    int seq = v % 1000;
                    if (v < 0 || pid < 0 || pid >= (int)producers || seq < 0 || seq >= (int)itemsPer)
                    {
                        allUnique = false;
                        continue;
                    }

                    int idx = checked(pid * (int)itemsPer + seq);
                    if (seen[idx])
                    {
                        allUnique = false;
                    }
                    else
                    {
                        seen[idx] = true;
                    }
                }
            }

            for (int i = 0; i < seen.Length; i++)
            {
                if (!seen[i])
                {
                    allUnique = false;
                    break;
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(total);
                w.WriteBool(allUnique);
            });
        });
    }

    private static RpcOutcome HandleChannelBoundedWait(BinaryPayloadReader reader)
    {
        uint cap = reader.ReadU32();
        int extra = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Channel<int> ch = Channel.CreateBounded<int>(checked((int)cap));
            for (int i = 1; i <= (int)cap; i++)
            {
                if (!ch.Writer.TryWrite(i))
                {
                    throw new InvalidOperationException("初期充填に失敗しました");
                }
            }

            bool fullTrySend = ch.Writer.TryWrite(extra);
            Task<bool> sendTask = Task.Run(async () =>
            {
                await ch.Writer.WriteAsync(extra).ConfigureAwait(false);
                return true;
            });
            Task<List<int>> recvTask = Task.Run(async () =>
            {
                await Task.Delay(10).ConfigureAwait(false);
                var list = new List<int>(checked((int)cap + 1));
                for (int i = 0; i < (int)cap + 1; i++)
                {
                    list.Add(await ch.Reader.ReadAsync().ConfigureAwait(false));
                }
                return list;
            });

            Task.WhenAll(sendTask, recvTask).GetAwaiter().GetResult();
            bool asyncSendOk = sendTask.GetAwaiter().GetResult();
            List<int> received = recvTask.GetAwaiter().GetResult();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(fullTrySend);
                w.WriteBool(asyncSendOk);
                w.WriteI32Array(received);
            });
        });
    }

    private static RpcOutcome HandleChannelBoundedFullModes(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        uint cap = reader.ReadU32();
        int[] items = reader.ReadI32Array();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            BoundedChannelFullMode fullMode = mode switch
            {
                0 => BoundedChannelFullMode.Wait,
                1 => BoundedChannelFullMode.DropOldest,
                2 => BoundedChannelFullMode.DropNewest,
                3 => BoundedChannelFullMode.DropWrite,
                _ => throw new RpcProtocolException($"不明な fullMode です: {mode}")
            };

            Channel<int> ch = Channel.CreateBounded<int>(new BoundedChannelOptions(checked((int)cap))
            {
                FullMode = fullMode,
            });

            uint okCount = 0;
            for (int i = 0; i < items.Length; i++)
            {
                if (ch.Writer.TryWrite(items[i]))
                {
                    okCount++;
                }
            }

            var drained = new List<int>();
            while (ch.Reader.TryRead(out int v))
            {
                drained.Add(v);
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(okCount);
                w.WriteI32Array(drained);
            });
        });
    }

    private static RpcOutcome HandleChannelBoundedZeroClamp(BinaryPayloadReader reader)
    {
        byte apiKind = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            _ = apiKind switch
            {
                0 => Channel.CreateBounded<int>(0),
                1 => Channel.CreateBounded<int>(new BoundedChannelOptions(0)),
                2 => Channel.CreateBounded<int>(new BoundedChannelOptions(0) { FullMode = BoundedChannelFullMode.Wait }),
                _ => throw new RpcProtocolException($"不明な apiKind です: {apiKind}")
            };

            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleChannelCancelAndClosedErrors(BinaryPayloadReader reader)
    {
        byte scenario = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            switch (scenario)
            {
                case 0:
                {
                    Channel<int> ch = Channel.CreateBounded<int>(1);
                    ch.Writer.TryWrite(1);
                    using var cts = new CancellationTokenSource();
                    cts.Cancel();
                    ch.Writer.WriteAsync(2, cts.Token).AsTask().GetAwaiter().GetResult();
                    break;
                }
                case 1:
                {
                    Channel<int> ch = Channel.CreateBounded<int>(1);
                    ch.Writer.TryWrite(1);
                    using var cts = new CancellationTokenSource();
                    cts.CancelAfter(10);
                    ch.Writer.WriteAsync(2, cts.Token).AsTask().GetAwaiter().GetResult();
                    break;
                }
                case 2:
                {
                    Channel<int> ch = Channel.CreateUnbounded<int>();
                    using var cts = new CancellationTokenSource();
                    cts.Cancel();
                    _ = ch.Reader.ReadAsync(cts.Token).AsTask().GetAwaiter().GetResult();
                    break;
                }
                case 3:
                {
                    Channel<int> ch = Channel.CreateUnbounded<int>();
                    ch.Writer.TryWrite(42);
                    using var cts = new CancellationTokenSource();
                    cts.Cancel();
                    _ = ch.Reader.ReadAsync(cts.Token).AsTask().GetAwaiter().GetResult();
                    break;
                }
                case 4:
                {
                    Channel<int> ch = Channel.CreateUnbounded<int>();
                    using var cts = new CancellationTokenSource();
                    cts.CancelAfter(10);
                    _ = ch.Reader.ReadAsync(cts.Token).AsTask().GetAwaiter().GetResult();
                    break;
                }
                case 5:
                {
                    Channel<int> ch = Channel.CreateUnbounded<int>();
                    ch.Writer.TryComplete();
                    ch.Writer.WriteAsync(1).AsTask().GetAwaiter().GetResult();
                    break;
                }
                case 6:
                {
                    Channel<int> ch = Channel.CreateUnbounded<int>();
                    ch.Writer.TryComplete();
                    _ = ch.Reader.ReadAsync().AsTask().GetAwaiter().GetResult();
                    break;
                }
                default:
                    throw new RpcProtocolException($"不明な scenario です: {scenario}");
            }

            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }
}
