using System.Diagnostics;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-16（System.Threading 前半：スレッド・同期プリミティブ）の .NET 11 側ハンドラ前半です。
/// </summary>
public sealed partial class Conf16_ThreadingSync : IHandlerModule
{
    private static readonly Lock StaticLock = new();
    private static readonly int StaticLockValue = 777;

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Threading.Thread.SpawnAndJoin", HandleThreadSpawnAndJoin);
        registry.Register("System.Threading.Thread.HandleDropDetaches", HandleThreadHandleDropDetaches);
        registry.Register("System.Threading.Thread.CurrentThreadIdUnique", HandleCurrentThreadIdUnique);
        registry.Register("System.Threading.Thread.Sleep", HandleThreadSleep);
        registry.Register("System.Threading.Thread.SleepMs", HandleThreadSleepMs);

        registry.Register("System.Threading.Mutex.StaticAndBasic", HandleMutexStaticAndBasic);
        registry.Register("System.Threading.Mutex.ConcurrentIncrement", HandleMutexConcurrentIncrement);
        registry.Register("System.Threading.Mutex.CrossThreadTryLock", HandleMutexCrossThreadTryLock);
        registry.Register("System.Threading.Mutex.SameThreadTryLock", HandleMutexSameThreadTryLock);

        registry.Register("System.Threading.Condvar.WaitNotifyOne", HandleCondvarWaitNotifyOne);
        registry.Register("System.Threading.Condvar.NotifyAll", HandleCondvarNotifyAll);
        registry.Register("System.Threading.Condvar.WaitTimeout", HandleCondvarWaitTimeout);
        registry.Register("System.Threading.Condvar.WaitTimeoutRawSemantics", HandleCondvarWaitTimeoutRawSemantics);

        registry.Register("System.Threading.RwLock.ConcurrentReaders", HandleRwLockConcurrentReaders);
        registry.Register("System.Threading.RwLock.ExclusiveWrite", HandleRwLockExclusiveWrite);
        registry.Register("System.Threading.RwLock.CrossThreadTryLocks", HandleRwLockCrossThreadTryLocks);
        registry.Register("System.Threading.RwLock.SameThreadTryLocks", HandleRwLockSameThreadTryLocks);

        registry.Register("System.Threading.OnceLock.ConcurrentGetOrInit", HandleOnceLockConcurrentGetOrInit);
        registry.Register("System.Threading.OnceLock.GetOrTryInitRetry", HandleOnceLockGetOrTryInitRetry);
        registry.Register("System.Threading.OnceLock.ConcurrentGetOrTryInit", HandleOnceLockConcurrentGetOrTryInit);

        registry.Register("System.Threading.LazyLock.DeferredAndSingleInit", HandleLazyLockDeferredAndSingleInit);
        registry.Register("System.Threading.LazyLock.ConcurrentDerefAndForce", HandleLazyLockConcurrentDerefAndForce);
    }

    private static RpcOutcome HandleThreadSpawnAndJoin(BinaryPayloadReader reader)
    {
        uint threadCount = reader.ReadU32();
        uint workIters = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var mtx = new Lock();
            long totalSum = 0;
            uint completed = 0;
            var threads = new List<Thread>((int)threadCount);

            for (uint i = 0; i < threadCount; i++)
            {
                uint idx = i;
                var t = new Thread(() =>
                {
                    long local = 0;
                    for (uint k = 0; k < workIters; k++)
                    {
                        local += (long)idx + 1L + (long)k;
                    }
                    using (mtx.EnterScope())
                    {
                        totalSum += local;
                        completed++;
                    }
                });
                t.Start();
                threads.Add(t);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteU32(completed);
                w.WriteI64(totalSum);
            });
        });
    }

    private static RpcOutcome HandleThreadHandleDropDetaches(BinaryPayloadReader reader)
    {
        int expectedMagic = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            object sync = new();
            int? result = null;

            StartDetachedWorker(() =>
            {
                Thread.Sleep(5);
                lock (sync)
                {
                    result = expectedMagic;
                    Monitor.Pulse(sync);
                }
            });

            int observed;
            lock (sync)
            {
                while (!result.HasValue)
                {
                    Monitor.Wait(sync);
                }
                observed = result.Value;
            }

            return RpcOutcome.Ok(w => w.WriteI32(observed));
        });
    }

    private static void StartDetachedWorker(ThreadStart action)
    {
        var t = new Thread(action);
        t.Start();
    }

    private static RpcOutcome HandleCurrentThreadIdUnique(BinaryPayloadReader reader)
    {
        uint workerCount = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            ulong mainTid = (ulong)Environment.CurrentManagedThreadId;
            object sync = new();
            var workerTids = new List<ulong>((int)workerCount);
            var threads = new List<Thread>((int)workerCount);

            for (uint i = 0; i < workerCount; i++)
            {
                var t = new Thread(() =>
                {
                    ulong tid = (ulong)Environment.CurrentManagedThreadId;
                    lock (sync)
                    {
                        workerTids.Add(tid);
                        if (workerTids.Count == (int)workerCount)
                        {
                            Monitor.PulseAll(sync);
                        }
                        while (workerTids.Count < (int)workerCount)
                        {
                            Monitor.Wait(sync);
                        }
                    }
                });
                t.Start();
                threads.Add(t);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            var seen = new HashSet<ulong>();
            bool allNonZero = mainTid != 0;
            bool allDistinct = seen.Add(mainTid);

            foreach (ulong tid in workerTids)
            {
                if (tid == 0)
                {
                    allNonZero = false;
                }
                if (!seen.Add(tid))
                {
                    allDistinct = false;
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(allNonZero);
                w.WriteBool(allDistinct);
                w.WriteU32((uint)workerTids.Count);
            });
        });
    }

    private static RpcOutcome HandleThreadSleep(BinaryPayloadReader reader)
    {
        long nanos = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan ts = TimeSpan.FromTicks(nanos / 100);
            Thread.Sleep(ts);
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleThreadSleepMs(BinaryPayloadReader reader)
    {
        uint millis = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Thread.Sleep(checked((int)millis));
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleMutexStaticAndBasic(BinaryPayloadReader reader)
    {
        int delta = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int staticVal;
            using (StaticLock.EnterScope())
            {
                staticVal = StaticLockValue;
            }

            var mtx = new Lock();
            int val = 100;
            int before;
            using (mtx.EnterScope())
            {
                before = val;
                val += delta;
            }
            int after;
            using (mtx.EnterScope())
            {
                after = val;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(staticVal);
                w.WriteI32(before);
                w.WriteI32(after);
            });
        });
    }

    private static RpcOutcome HandleMutexConcurrentIncrement(BinaryPayloadReader reader)
    {
        uint threadCount = reader.ReadU32();
        uint itersPerThread = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var mtx = new Lock();
            long sum = 0;
            var list = new List<int>((int)(threadCount * itersPerThread));
            var threads = new List<Thread>((int)threadCount);

            for (uint i = 0; i < threadCount; i++)
            {
                var t = new Thread(() =>
                {
                    for (uint k = 0; k < itersPerThread; k++)
                    {
                        using (mtx.EnterScope())
                        {
                            sum += 1;
                            list.Add(1);
                        }
                    }
                });
                t.Start();
                threads.Add(t);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            bool invariantOk = sum == (long)threadCount * (long)itersPerThread && list.Count == sum;
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(sum);
                w.WriteU32((uint)list.Count);
                w.WriteBool(invariantOk);
            });
        });
    }

    private static RpcOutcome HandleMutexCrossThreadTryLock(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var target = new Lock();
            int targetVal = 10;
            object gate = new();
            byte state = 0;
            bool contendedNone = false;
            bool reacquiredOk = false;

            var worker = new Thread(() =>
            {
                lock (gate)
                {
                    while (state < 1)
                    {
                        Monitor.Wait(gate);
                    }
                }

                if (target.TryEnter())
                {
                    target.Exit();
                    contendedNone = false;
                }
                else
                {
                    contendedNone = true;
                }

                lock (gate)
                {
                    state = 2;
                    Monitor.Pulse(gate);
                    while (state < 3)
                    {
                        Monitor.Wait(gate);
                    }
                }

                if (target.TryEnter())
                {
                    try
                    {
                        targetVal += 32;
                        reacquiredOk = true;
                    }
                    finally
                    {
                        target.Exit();
                    }
                }
            });

            using (target.EnterScope())
            {
                worker.Start();
                lock (gate)
                {
                    state = 1;
                    Monitor.Pulse(gate);
                    while (state < 2)
                    {
                        Monitor.Wait(gate);
                    }
                }
            }

            lock (gate)
            {
                state = 3;
                Monitor.Pulse(gate);
            }

            worker.Join();

            int finalVal;
            using (target.EnterScope())
            {
                finalVal = targetVal;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(contendedNone);
                w.WriteBool(reacquiredOk);
                w.WriteI32(finalVal);
            });
        });
    }

    private static RpcOutcome HandleMutexSameThreadTryLock(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var mtx = new Lock();
            bool tryWhileHeld;
            using (mtx.EnterScope())
            {
                tryWhileHeld = mtx.TryEnter();
                if (tryWhileHeld)
                {
                    mtx.Exit();
                }
            }

            bool tryAfterDrop = mtx.TryEnter();
            if (tryAfterDrop)
            {
                mtx.Exit();
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(tryWhileHeld);
                w.WriteBool(tryAfterDrop);
            });
        });
    }

    private static RpcOutcome HandleCondvarWaitNotifyOne(BinaryPayloadReader reader)
    {
        int payloadVal = reader.ReadI32();
        uint delayMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            object sync = new();
            int? slot = null;

            var worker = new Thread(() =>
            {
                if (delayMs > 0)
                {
                    Thread.Sleep((int)delayMs);
                }
                lock (sync)
                {
                    slot = payloadVal;
                    Monitor.Pulse(sync);
                }
            });
            worker.Start();

            int received;
            lock (sync)
            {
                while (!slot.HasValue)
                {
                    Monitor.Wait(sync);
                }
                received = slot.Value;
            }

            worker.Join();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteI32(received);
            });
        });
    }

    private static RpcOutcome HandleCondvarNotifyAll(BinaryPayloadReader reader)
    {
        uint waiterCount = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            object gate = new();
            uint waitingCount = 0;
            bool started = false;
            var doneLock = new Lock();
            uint doneCount = 0;
            var threads = new List<Thread>((int)waiterCount);

            for (uint i = 0; i < waiterCount; i++)
            {
                var t = new Thread(() =>
                {
                    lock (gate)
                    {
                        waitingCount++;
                        if (waitingCount == waiterCount)
                        {
                            Monitor.PulseAll(gate);
                        }
                        while (!started)
                        {
                            Monitor.Wait(gate);
                        }
                    }

                    using (doneLock.EnterScope())
                    {
                        doneCount++;
                    }
                });
                t.Start();
                threads.Add(t);
            }

            lock (gate)
            {
                while (waitingCount < waiterCount)
                {
                    Monitor.Wait(gate);
                }
                started = true;
                Monitor.PulseAll(gate);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteU32(doneCount);
            });
        });
    }

    private static RpcOutcome HandleCondvarWaitTimeout(BinaryPayloadReader reader)
    {
        uint timeoutMs = reader.ReadU32();
        bool willNotify = reader.ReadBool();
        uint notifyDelayMs = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            object sync = new();
            bool flag = false;

            if (!willNotify)
            {
                bool signaled;
                bool flagSnapshot;
                lock (sync)
                {
                    signaled = Monitor.Wait(sync, TimeSpan.FromMilliseconds(timeoutMs));
                    flagSnapshot = flag;
                }
                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(!signaled);
                    w.WriteBool(flagSnapshot);
                });
            }

            var worker = new Thread(() =>
            {
                if (notifyDelayMs > 0)
                {
                    Thread.Sleep((int)notifyDelayMs);
                }
                lock (sync)
                {
                    flag = true;
                    Monitor.Pulse(sync);
                }
            });
            worker.Start();

            bool timedOut = false;
            bool finalFlag;
            var sw = Stopwatch.StartNew();
            lock (sync)
            {
                while (!flag)
                {
                    long remaining = (long)timeoutMs - sw.ElapsedMilliseconds;
                    if (remaining <= 0)
                    {
                        timedOut = true;
                        break;
                    }
                    if (!Monitor.Wait(sync, TimeSpan.FromMilliseconds(remaining)))
                    {
                        if (!flag)
                        {
                            timedOut = true;
                        }
                        break;
                    }
                }
                finalFlag = flag;
            }

            worker.Join();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(timedOut);
                w.WriteBool(finalFlag);
            });
        });
    }

    private static RpcOutcome HandleCondvarWaitTimeoutRawSemantics(BinaryPayloadReader reader)
    {
        bool willNotify = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            object sync = new();
            bool flag = false;

            if (!willNotify)
            {
                bool rawWaitReturn;
                lock (sync)
                {
                    rawWaitReturn = Monitor.Wait(sync, TimeSpan.FromMilliseconds(10));
                }
                return RpcOutcome.Ok(w => w.WriteBool(rawWaitReturn));
            }

            var worker = new Thread(() =>
            {
                Thread.Sleep(5);
                lock (sync)
                {
                    flag = true;
                    Monitor.Pulse(sync);
                }
            });
            worker.Start();

            bool rawSignaled = false;
            lock (sync)
            {
                while (!flag)
                {
                    rawSignaled = Monitor.Wait(sync, TimeSpan.FromMilliseconds(500));
                    if (!rawSignaled)
                    {
                        break;
                    }
                }
            }

            worker.Join();
            return RpcOutcome.Ok(w => w.WriteBool(rawSignaled));
        });
    }
}
