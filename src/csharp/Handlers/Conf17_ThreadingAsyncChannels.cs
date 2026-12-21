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
}
