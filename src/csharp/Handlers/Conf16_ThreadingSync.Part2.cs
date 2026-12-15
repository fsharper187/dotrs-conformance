using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// conf-16（System.Threading 前半）の .NET 11 側ハンドラ後半（RwLock / OnceLock / LazyLock）です。
/// </summary>
public sealed partial class Conf16_ThreadingSync
{
    private static readonly ReaderWriterLockSlim StaticRwLock = new();
    private static readonly uint StaticRwValue = 2026;

    private static RpcOutcome HandleRwLockConcurrentReaders(BinaryPayloadReader reader)
    {
        uint readerCount = reader.ReadU32();
        int initialVal = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rw = new ReaderWriterLockSlim();
            int storedVal = initialVal;
            object sync = new();
            uint activeReaders = 0;
            bool allSeen = false;
            bool allValsMatched = true;
            bool allSawConcurrent = true;
            var threads = new List<Thread>((int)readerCount);

            for (uint i = 0; i < readerCount; i++)
            {
                var t = new Thread(() =>
                {
                    rw.EnterReadLock();
                    try
                    {
                        int v = storedVal;
                        bool localConcurrent;
                        lock (sync)
                        {
                            activeReaders++;
                            if (activeReaders == readerCount)
                            {
                                allSeen = true;
                                Monitor.PulseAll(sync);
                            }
                            while (!allSeen)
                            {
                                if (!Monitor.Wait(sync, TimeSpan.FromMilliseconds(2000)))
                                {
                                    break;
                                }
                            }
                            localConcurrent = allSeen;
                            if (v != initialVal)
                            {
                                allValsMatched = false;
                            }
                            if (!localConcurrent)
                            {
                                allSawConcurrent = false;
                            }
                        }
                    }
                    finally
                    {
                        rw.ExitReadLock();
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
                w.WriteBool(allSawConcurrent);
                w.WriteBool(allValsMatched);
            });
        });
    }

    private static RpcOutcome HandleRwLockExclusiveWrite(BinaryPayloadReader reader)
    {
        uint writerCount = reader.ReadU32();
        uint iters = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rw = new ReaderWriterLockSlim();
            long counter = 0;
            long triple = 0;
            var threads = new List<Thread>((int)writerCount);

            for (uint i = 0; i < writerCount; i++)
            {
                var t = new Thread(() =>
                {
                    for (uint k = 0; k < iters; k++)
                    {
                        rw.EnterWriteLock();
                        try
                        {
                            counter += 1;
                            triple += 3;
                        }
                        finally
                        {
                            rw.ExitWriteLock();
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

            long finalCount;
            bool consistencyOk;
            rw.EnterReadLock();
            try
            {
                finalCount = counter;
                consistencyOk = triple == counter * 3 && counter == (long)writerCount * (long)iters;
            }
            finally
            {
                rw.ExitReadLock();
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteI64(finalCount);
                w.WriteBool(consistencyOk);
            });
        });
    }

    private static RpcOutcome HandleRwLockCrossThreadTryLocks(BinaryPayloadReader reader)
    {
        bool holdWrite = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            StaticRwLock.EnterReadLock();
            uint staticCheck;
            try
            {
                staticCheck = StaticRwValue;
            }
            finally
            {
                StaticRwLock.ExitReadLock();
            }
            if (staticCheck != 2026)
            {
                throw new InvalidOperationException("StaticRwLock mismatch");
            }

            using var rw = new ReaderWriterLockSlim();
            int storedVal = 55;
            object gate = new();
            byte state = 0;

            var worker = new Thread(() =>
            {
                if (holdWrite)
                {
                    rw.EnterWriteLock();
                    try
                    {
                        storedVal = 77;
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
                    finally
                    {
                        rw.ExitWriteLock();
                    }
                }
                else
                {
                    rw.EnterReadLock();
                    try
                    {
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
                    finally
                    {
                        rw.ExitReadLock();
                    }
                }
            });
            worker.Start();

            lock (gate)
            {
                while (state < 1)
                {
                    Monitor.Wait(gate);
                }
            }

            bool tryReadWhileHeld = rw.TryEnterReadLock(0);
            if (tryReadWhileHeld)
            {
                rw.ExitReadLock();
            }

            bool tryWriteWhileHeld = rw.TryEnterWriteLock(0);
            if (tryWriteWhileHeld)
            {
                rw.ExitWriteLock();
            }

            lock (gate)
            {
                state = 2;
                Monitor.Pulse(gate);
            }

            worker.Join();

            bool tryAfterRelease = rw.TryEnterWriteLock(0);
            int observedVal;
            if (tryAfterRelease)
            {
                try
                {
                    observedVal = storedVal;
                }
                finally
                {
                    rw.ExitWriteLock();
                }
            }
            else
            {
                observedVal = -1;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(tryReadWhileHeld);
                w.WriteBool(tryWriteWhileHeld);
                w.WriteBool(tryAfterRelease);
                w.WriteI32(observedVal);
            });
        });
    }

    private static RpcOutcome HandleRwLockSameThreadTryLocks(BinaryPayloadReader reader)
    {
        bool holdWrite = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rw = new ReaderWriterLockSlim(LockRecursionPolicy.NoRecursion);
            if (holdWrite)
            {
                rw.EnterWriteLock();
                try
                {
                    bool gotRead = rw.TryEnterReadLock(0);
                    if (gotRead)
                    {
                        rw.ExitReadLock();
                    }
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteBool(!gotRead);
                        w.WriteI32(10);
                    });
                }
                finally
                {
                    rw.ExitWriteLock();
                }
            }
            else
            {
                rw.EnterReadLock();
                try
                {
                    bool gotWrite = rw.TryEnterWriteLock(0);
                    if (gotWrite)
                    {
                        rw.ExitWriteLock();
                    }
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteBool(!gotWrite);
                        w.WriteI32(99);
                    });
                }
                finally
                {
                    rw.ExitReadLock();
                }
            }
        });
    }

    private static RpcOutcome HandleOnceLockConcurrentGetOrInit(BinaryPayloadReader reader)
    {
        uint threadCount = reader.ReadU32();
        int baseVal = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int target = 0;
            bool initialized = false;
            object? syncLock = null;
            int initCount = 0;
            object startGate = new();
            bool go = false;
            var observed = new int[threadCount];
            var threads = new List<Thread>((int)threadCount);

            for (uint i = 0; i < threadCount; i++)
            {
                uint idx = i;
                var t = new Thread(() =>
                {
                    lock (startGate)
                    {
                        while (!go)
                        {
                            Monitor.Wait(startGate);
                        }
                    }

                    int val = LazyInitializer.EnsureInitialized(ref target, ref initialized, ref syncLock, () =>
                    {
                        Interlocked.Increment(ref initCount);
                        Thread.Sleep(10);
                        return baseVal + 7;
                    });
                    observed[idx] = val;
                });
                t.Start();
                threads.Add(t);
            }

            lock (startGate)
            {
                go = true;
                Monitor.PulseAll(startGate);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            int expected = baseVal + 7;
            bool allSame = true;
            for (int i = 0; i < observed.Length; i++)
            {
                if (observed[i] != expected)
                {
                    allSame = false;
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteI32(initCount);
                w.WriteBool(allSame);
                w.WriteI32(expected);
            });
        });
    }

    private static RpcOutcome HandleOnceLockGetOrTryInitRetry(BinaryPayloadReader reader)
    {
        uint failAttempts = reader.ReadU32();
        int successVal = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int target = 0;
            bool initialized = false;
            object? syncLock = null;
            uint failureCount = 0;

            for (uint i = 0; i < failAttempts; i++)
            {
                try
                {
                    _ = LazyInitializer.EnsureInitialized(ref target, ref initialized, ref syncLock, () =>
                    {
                        throw new InvalidOperationException("temporary failure");
                    });
                }
                catch (InvalidOperationException)
                {
                    failureCount++;
                }
            }

            int finalVal = LazyInitializer.EnsureInitialized(ref target, ref initialized, ref syncLock, () => successVal);
            int cachedVal = LazyInitializer.EnsureInitialized(ref target, ref initialized, ref syncLock, () => successVal + 999);

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(failureCount);
                w.WriteI32(finalVal);
                w.WriteI32(cachedVal);
            });
        });
    }

    private static RpcOutcome HandleOnceLockConcurrentGetOrTryInit(BinaryPayloadReader reader)
    {
        uint threadCount = reader.ReadU32();
        int successVal = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int target = 0;
            bool initialized = false;
            object? syncLock = null;
            int closureCalls = 0;
            int failCount = 0;
            int okCount = 0;
            object startGate = new();
            bool go = false;
            var threads = new List<Thread>((int)threadCount);

            for (uint i = 0; i < threadCount; i++)
            {
                var t = new Thread(() =>
                {
                    lock (startGate)
                    {
                        while (!go)
                        {
                            Monitor.Wait(startGate);
                        }
                    }

                    try
                    {
                        int v = LazyInitializer.EnsureInitialized(ref target, ref initialized, ref syncLock, () =>
                        {
                            int callIdx = Interlocked.Increment(ref closureCalls) - 1;
                            if (callIdx == 0)
                            {
                                Thread.Sleep(10);
                                throw new InvalidOperationException("first attempt fails");
                            }
                            return successVal;
                        });
                        if (v == successVal)
                        {
                            Interlocked.Increment(ref okCount);
                        }
                    }
                    catch (InvalidOperationException)
                    {
                        Interlocked.Increment(ref failCount);
                    }
                });
                t.Start();
                threads.Add(t);
            }

            lock (startGate)
            {
                go = true;
                Monitor.PulseAll(startGate);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            int finalVal = LazyInitializer.EnsureInitialized(ref target, ref initialized, ref syncLock, () => -1);

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32((uint)failCount);
                w.WriteU32((uint)okCount);
                w.WriteI32(finalVal);
            });
        });
    }

    private static RpcOutcome HandleLazyLockDeferredAndSingleInit(BinaryPayloadReader reader)
    {
        int baseVal = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int evalCount = 0;
            var lazy = new Lazy<int>(() =>
            {
                Interlocked.Increment(ref evalCount);
                return baseVal * 2;
            }, LazyThreadSafetyMode.ExecutionAndPublication);

            int beforeCount = Volatile.Read(ref evalCount);
            bool isCreatedBefore = lazy.IsValueCreated;

            int v1 = lazy.Value;
            int after1Count = Volatile.Read(ref evalCount);
            bool isCreatedAfter = lazy.IsValueCreated;

            int v2 = lazy.Value;
            int after2Count = Volatile.Read(ref evalCount);

            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(beforeCount);
                w.WriteBool(isCreatedBefore);
                w.WriteI32(v1);
                w.WriteI32(after1Count);
                w.WriteBool(isCreatedAfter);
                w.WriteI32(v2);
                w.WriteI32(after2Count);
            });
        });
    }

    private static RpcOutcome HandleLazyLockConcurrentDerefAndForce(BinaryPayloadReader reader)
    {
        uint threadCount = reader.ReadU32();
        string prefix = reader.ReadString();
        int num = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int evalCount = 0;
            var lazy = new Lazy<string>(() =>
            {
                Interlocked.Increment(ref evalCount);
                Thread.Sleep(10);
                return $"{prefix}:{num}";
            }, LazyThreadSafetyMode.ExecutionAndPublication);

            object startGate = new();
            bool go = false;
            var observed = new string[threadCount];
            var threads = new List<Thread>((int)threadCount);

            for (uint i = 0; i < threadCount; i++)
            {
                uint idx = i;
                var t = new Thread(() =>
                {
                    lock (startGate)
                    {
                        while (!go)
                        {
                            Monitor.Wait(startGate);
                        }
                    }

                    observed[idx] = lazy.Value;
                });
                t.Start();
                threads.Add(t);
            }

            lock (startGate)
            {
                go = true;
                Monitor.PulseAll(startGate);
            }

            foreach (Thread t in threads)
            {
                t.Join();
            }

            string expected = $"{prefix}:{num}";
            bool allMatched = true;
            for (int i = 0; i < observed.Length; i++)
            {
                if (!string.Equals(observed[i], expected, StringComparison.Ordinal))
                {
                    allMatched = false;
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteI32(evalCount);
                w.WriteBool(allMatched);
                w.WriteString(lazy.Value);
            });
        });
    }
}
