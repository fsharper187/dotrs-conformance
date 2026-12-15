using System.Globalization;
using System.Threading.Channels;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-17（System.Threading 非同期タスク ＆ System.Threading.Channels）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf17_ThreadingAsyncChannels : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Threading.Task.BlockOnAndRun", HandleTaskBlockOnAndRun);
        registry.Register("System.Threading.Task.Delay", HandleTaskDelay);
        registry.Register("System.Threading.Task.DelayWithToken", HandleTaskDelayWithToken);
        registry.Register("System.Threading.Task.WithTimeout", HandleTaskWithTimeout);
        registry.Register("System.Threading.Task.WhenAll", HandleTaskWhenAll);
        registry.Register("System.Threading.Task.WhenAllVec", HandleTaskWhenAllVec);
        registry.Register("System.Threading.Task.WhenAny", HandleTaskWhenAny);
        registry.Register("System.Threading.Task.WhenAnyVec", HandleTaskWhenAnyVec);
        registry.Register("System.Threading.Task.YieldNow", HandleTaskYieldNow);

        registry.Register("System.Threading.CancellationTokenSource.BasicAndCheck", HandleCtsBasicAndCheck);
        registry.Register("System.Threading.CancellationTokenSource.Linked", HandleCtsLinked);
        registry.Register("System.Threading.CancellationTokenSource.CancelAfterAndCancelled", HandleCtsCancelAfterAndCancelled);

        registry.Register("System.Threading.PeriodicTimer.CreateZero", HandlePeriodicTimerCreateZero);
        registry.Register("System.Threading.PeriodicTimer.TicksAndClose", HandlePeriodicTimerTicksAndClose);
        registry.Register("System.Threading.PeriodicTimer.WithToken", HandlePeriodicTimerWithToken);

        registry.Register("System.Threading.AsyncSemaphore.BasicAndTry", HandleSemaphoreBasicAndTry);
        registry.Register("System.Threading.AsyncSemaphore.ConcurrentCap", HandleSemaphoreConcurrentCap);
        registry.Register("System.Threading.AsyncSemaphore.AcquireWithToken", HandleSemaphoreAcquireWithToken);

        registry.Register("System.Threading.Channels.Channel.UnboundedSyncAndClose", HandleChannelUnboundedSyncAndClose);
        registry.Register("System.Threading.Channels.Channel.UnboundedMpmc", HandleChannelUnboundedMpmc);
        registry.Register("System.Threading.Channels.Channel.BoundedWait", HandleChannelBoundedWait);
        registry.Register("System.Threading.Channels.Channel.BoundedFullModes", HandleChannelBoundedFullModes);
        registry.Register("System.Threading.Channels.Channel.BoundedZeroClamp", HandleChannelBoundedZeroClamp);
        registry.Register("System.Threading.Channels.Channel.CancelAndClosedErrors", HandleChannelCancelAndClosedErrors);
    }

    private static RpcOutcome HandleTaskBlockOnAndRun(BinaryPayloadReader reader)
    {
        int a = reader.ReadI32();
        int b = reader.ReadI32();
        bool useTryRun = reader.ReadBool();
        reader.EnsureExhausted();
        _ = useTryRun;

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Task<int> t1 = Task.Run(async () =>
            {
                await Task.Delay(5).ConfigureAwait(false);
                return unchecked(a + b);
            });
            Task<int> t2 = Task.Run(() => unchecked(a * 2));
            Task.WhenAll(t1, t2).GetAwaiter().GetResult();

            int sum = t1.GetAwaiter().GetResult();
            int doubled = t2.GetAwaiter().GetResult();
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(sum);
                w.WriteI32(doubled);
            });
        });
    }

    private static RpcOutcome HandleTaskDelay(BinaryPayloadReader reader)
    {
        uint millis = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Task.Delay(checked((int)millis)).GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleTaskDelayWithToken(BinaryPayloadReader reader)
    {
        uint delayMs = reader.ReadU32();
        byte cancelMode = reader.ReadU8();
        uint cancelAfterMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cts = new CancellationTokenSource();
            if (cancelMode == 1)
            {
                cts.Cancel();
            }
            else if (cancelMode == 2)
            {
                cts.CancelAfter(checked((int)cancelAfterMs));
            }
            else if (cancelMode != 0)
            {
                throw new RpcProtocolException($"不明な cancelMode です: {cancelMode}");
            }

            Task.Delay(checked((int)delayMs), cts.Token).GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleTaskWithTimeout(BinaryPayloadReader reader)
    {
        bool useDuration = reader.ReadBool();
        uint timeoutMs = reader.ReadU32();
        uint workMs = reader.ReadU32();
        bool immediate = reader.ReadBool();
        int val = reader.ReadI32();
        reader.EnsureExhausted();
        _ = useDuration;

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cts = new CancellationTokenSource();
            Task<int> target = immediate
                ? Task.FromResult(val)
                : Task.Run(async () =>
                {
                    await Task.Delay(checked((int)workMs), cts.Token).ConfigureAwait(false);
                    return val;
                });

            try
            {
                int res = target.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs)).GetAwaiter().GetResult();
                return RpcOutcome.Ok(w => w.WriteI32(res));
            }
            finally
            {
                cts.Cancel();
            }
        });
    }

    private static RpcOutcome HandleTaskWhenAll(BinaryPayloadReader reader)
    {
        uint d1Ms = reader.ReadU32();
        int v1 = reader.ReadI32();
        uint d2Ms = reader.ReadU32();
        string v2 = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Task<int> t1 = Task.Run(async () =>
            {
                if (d1Ms > 0)
                {
                    await Task.Delay(checked((int)d1Ms)).ConfigureAwait(false);
                }
                return v1;
            });
            Task<string> t2 = Task.Run(async () =>
            {
                if (d2Ms > 0)
                {
                    await Task.Delay(checked((int)d2Ms)).ConfigureAwait(false);
                }
                return v2;
            });
            Task.WhenAll(t1, t2).GetAwaiter().GetResult();

            int r1 = t1.GetAwaiter().GetResult();
            string r2 = t2.GetAwaiter().GetResult();
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(r1);
                w.WriteString(r2);
            });
        });
    }

    private static RpcOutcome HandleTaskWhenAllVec(BinaryPayloadReader reader)
    {
        int[] delays = reader.ReadI32Array();
        int[] values = reader.ReadI32Array();
        reader.EnsureExhausted();

        if (delays.Length != values.Length)
        {
            throw new RpcProtocolException("delays と values の要素数が一致しません");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var tasks = new Task<int>[delays.Length];
            for (int i = 0; i < delays.Length; i++)
            {
                int d = delays[i];
                int v = values[i];
                tasks[i] = Task.Run(async () =>
                {
                    if (d > 0)
                    {
                        await Task.Delay(d).ConfigureAwait(false);
                    }
                    return v;
                });
            }

            int[] results = Task.WhenAll(tasks).GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteI32Array(results));
        });
    }

    private static RpcOutcome HandleTaskWhenAny(BinaryPayloadReader reader)
    {
        uint d1Ms = reader.ReadU32();
        int v1 = reader.ReadI32();
        uint d2Ms = reader.ReadU32();
        string v2 = reader.ReadString();
        bool immediateBoth = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cts = new CancellationTokenSource();
            Task<int> t1 = immediateBoth
                ? Task.FromResult(v1)
                : Task.Run(async () =>
                {
                    if (d1Ms > 0)
                    {
                        await Task.Delay(checked((int)d1Ms), cts.Token).ConfigureAwait(false);
                    }
                    return v1;
                });
            Task<string> t2 = immediateBoth
                ? Task.FromResult(v2)
                : Task.Run(async () =>
                {
                    if (d2Ms > 0)
                    {
                        await Task.Delay(checked((int)d2Ms), cts.Token).ConfigureAwait(false);
                    }
                    return v2;
                });

            Task winner = Task.WhenAny(t1, t2).GetAwaiter().GetResult();
            cts.Cancel();

            if (ReferenceEquals(winner, t1))
            {
                int res1 = t1.GetAwaiter().GetResult();
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU8(1);
                    w.WriteString(res1.ToString(CultureInfo.InvariantCulture));
                });
            }

            string res2 = t2.GetAwaiter().GetResult();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(2);
                w.WriteString(res2);
            });
        });
    }

    private static RpcOutcome HandleTaskWhenAnyVec(BinaryPayloadReader reader)
    {
        int[] delays = reader.ReadI32Array();
        int[] values = reader.ReadI32Array();
        reader.EnsureExhausted();

        if (delays.Length != values.Length || delays.Length == 0)
        {
            throw new RpcProtocolException("WhenAnyVec の入力配列が不正です");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cts = new CancellationTokenSource();
            var tasks = new Task<int>[delays.Length];
            for (int i = 0; i < delays.Length; i++)
            {
                int d = delays[i];
                int v = values[i];
                tasks[i] = d == 0
                    ? Task.FromResult(v)
                    : Task.Run(async () =>
                    {
                        await Task.Delay(d, cts.Token).ConfigureAwait(false);
                        return v;
                    });
            }

            Task<int> winner = Task.WhenAny(tasks).GetAwaiter().GetResult();
            cts.Cancel();

            int idx = Array.IndexOf(tasks, winner);
            int val = winner.GetAwaiter().GetResult();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)idx));
                w.WriteI32(val);
            });
        });
    }

    private static RpcOutcome HandleTaskYieldNow(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Task t1 = Task.Run(async () => await Task.Yield());
            Task t2 = Task.Run(async () => await Task.Yield());
            Task.WhenAll(t1, t2).GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleCtsBasicAndCheck(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (op == 0)
            {
                CancellationToken none = CancellationToken.None;
                using var cts = new CancellationTokenSource();
                CancellationToken token = cts.Token;
                bool before = cts.IsCancellationRequested;
                cts.Cancel();
                bool after1 = cts.IsCancellationRequested && token.IsCancellationRequested;
                cts.Cancel();
                bool after2 = cts.IsCancellationRequested && token.IsCancellationRequested;

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(!none.CanBeCanceled);
                    w.WriteBool(!none.IsCancellationRequested);
                    w.WriteBool(!before);
                    w.WriteBool(token.CanBeCanceled);
                    w.WriteBool(after1 && after2);
                });
            }

            if (op == 1)
            {
                using var cts = new CancellationTokenSource();
                cts.Token.ThrowIfCancellationRequested();
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }

            if (op == 2)
            {
                using var cts = new CancellationTokenSource();
                cts.Cancel();
                cts.Token.ThrowIfCancellationRequested();
                return RpcOutcome.Ok(w => w.WriteBool(true));
            }

            throw new RpcProtocolException($"不明な op です: {op}");
        });
    }

    private static RpcOutcome HandleCtsLinked(BinaryPayloadReader reader)
    {
        byte scenario = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (scenario == 0)
            {
                using var p1 = new CancellationTokenSource();
                using var p2 = new CancellationTokenSource();
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                    p1.Token,
                    p2.Token,
                    CancellationToken.None);

                bool b0 = !linked.IsCancellationRequested;
                p2.Cancel();
                bool b1 = linked.IsCancellationRequested;
                bool b2 = !p1.IsCancellationRequested;
                bool b3 = linked.Token.IsCancellationRequested;
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(b0);
                    w.WriteBool(b1);
                    w.WriteBool(b2);
                    w.WriteBool(b3);
                });
            }

            if (scenario == 1)
            {
                using var p1 = new CancellationTokenSource();
                using var p2 = new CancellationTokenSource();
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(p1.Token, p2.Token);
                linked.Cancel();
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(linked.IsCancellationRequested);
                    w.WriteBool(!p1.IsCancellationRequested);
                    w.WriteBool(!p2.IsCancellationRequested);
                    w.WriteBool(true);
                });
            }

            if (scenario == 2)
            {
                using var p1 = new CancellationTokenSource();
                using var p2 = new CancellationTokenSource();
                p1.Cancel();
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(p1.Token, p2.Token);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(linked.IsCancellationRequested);
                    w.WriteBool(linked.Token.IsCancellationRequested);
                    w.WriteBool(!p2.IsCancellationRequested);
                    w.WriteBool(true);
                });
            }

            if (scenario == 3)
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(Array.Empty<CancellationToken>());
                bool b0 = !linked.IsCancellationRequested;
                bool b1 = linked.Token.CanBeCanceled;
                linked.Cancel();
                bool b2 = linked.IsCancellationRequested;
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(b0);
                    w.WriteBool(b1);
                    w.WriteBool(b2);
                    w.WriteBool(true);
                });
            }

            throw new RpcProtocolException($"不明な scenario です: {scenario}");
        });
    }

    private static RpcOutcome HandleCtsCancelAfterAndCancelled(BinaryPayloadReader reader)
    {
        uint delayMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cts = new CancellationTokenSource();
            CancellationToken token = cts.Token;
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using CancellationTokenRegistration reg = token.Register(() => tcs.TrySetResult());
            cts.CancelAfter(checked((int)delayMs));
            tcs.Task.GetAwaiter().GetResult();

            return RpcOutcome.Ok(w => w.WriteBool(token.IsCancellationRequested));
        });
    }

    private static RpcOutcome HandlePeriodicTimerCreateZero(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan period = kind switch
            {
                0 => TimeSpan.Zero,
                1 => TimeSpan.FromMilliseconds(0),
                _ => throw new RpcProtocolException($"不明な kind です: {kind}")
            };

            using var timer = new PeriodicTimer(period);
            return RpcOutcome.Ok(w => w.WriteBool(timer.Period > TimeSpan.Zero));
        });
    }

    private static RpcOutcome HandlePeriodicTimerTicksAndClose(BinaryPayloadReader reader)
    {
        uint periodMs = reader.ReadU32();
        uint tickCount = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(periodMs));
            ulong actualMs = checked((ulong)timer.Period.TotalMilliseconds);
            uint fired = 0;
            for (uint i = 0; i < tickCount; i++)
            {
                if (timer.WaitForNextTickAsync().AsTask().GetAwaiter().GetResult())
                {
                    fired++;
                }
                else
                {
                    break;
                }
            }

            timer.Dispose();
            bool afterClose = timer.WaitForNextTickAsync().AsTask().GetAwaiter().GetResult();

            return RpcOutcome.Ok(w =>
            {
                w.WriteU64(actualMs);
                w.WriteU32(fired);
                w.WriteBool(afterClose);
            });
        });
    }

    private static RpcOutcome HandlePeriodicTimerWithToken(BinaryPayloadReader reader)
    {
        uint periodMs = reader.ReadU32();
        byte cancelMode = reader.ReadU8();
        uint cancelAfterMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(periodMs));
            using var cts = new CancellationTokenSource();
            if (cancelMode == 1)
            {
                cts.Cancel();
            }
            else if (cancelMode == 2)
            {
                cts.CancelAfter(checked((int)cancelAfterMs));
            }
            else if (cancelMode != 0)
            {
                throw new RpcProtocolException($"不明な cancelMode です: {cancelMode}");
            }

            bool ticked = timer.WaitForNextTickAsync(cts.Token).AsTask().GetAwaiter().GetResult();
            return RpcOutcome.Ok(w => w.WriteBool(ticked));
        });
    }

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
