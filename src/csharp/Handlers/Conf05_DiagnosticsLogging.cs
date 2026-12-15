using System.Diagnostics;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-05（System.Diagnostics）の .NET 11 (Original) 側ハンドラです。
/// </summary>
public sealed partial class Conf05_DiagnosticsLogging : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Diagnostics.Stopwatch.ConstantsAndInit", HandleStopwatchConstantsAndInit);
        registry.Register("System.Diagnostics.Stopwatch.Lifecycle", HandleStopwatchLifecycle);
        registry.Register("System.Diagnostics.Stopwatch.StartNewAndMeasure", HandleStopwatchStartNewAndMeasure);
        registry.Register("System.Diagnostics.Stopwatch.TimestampAndElapsed", HandleStopwatchTimestampAndElapsed);
        registry.Register("System.Diagnostics.Stopwatch.GetElapsedTimeBetween", HandleStopwatchGetElapsedTimeBetween);

        registry.Register("System.Diagnostics.Process.RunExitCode", HandleProcessRunExitCode);
        registry.Register("System.Diagnostics.Process.RunNotFound", HandleProcessRunNotFound);
        registry.Register("System.Diagnostics.Process.OutputCapture", HandleProcessOutputCapture);
        registry.Register("System.Diagnostics.Process.WorkingDirAndEnv", HandleProcessWorkingDirAndEnv);
        registry.Register("System.Diagnostics.Process.StdioPipesAndChildStreamsSync", HandleProcessStdioPipesSync);
        registry.Register("System.Diagnostics.Process.ControlWaitKillTimeout", HandleProcessControlWaitKillTimeout);
        registry.Register("System.Diagnostics.Process.ResourceUsageAndIsRunning", HandleProcessResourceUsageAndIsRunning);
        registry.Register("System.Diagnostics.ProcessEncoding.EncodeDecode", HandleProcessEncodingEncodeDecode);
    }

    private static RpcOutcome HandleStopwatchConstantsAndInit(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var sw = new Stopwatch();
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(Stopwatch.Frequency);
                w.WriteBool(sw.IsRunning);
                w.WriteI64(sw.ElapsedTicks);
                w.WriteI64(sw.ElapsedMilliseconds);
                w.WriteI128((Int128)sw.Elapsed.Ticks * 100);
            });
        });
    }

    private static RpcOutcome HandleStopwatchLifecycle(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var sw = new Stopwatch();
            bool r0 = sw.IsRunning;
            sw.Start();
            bool r1 = sw.IsRunning;
            sw.Start(); // べき等
            bool r2 = sw.IsRunning;
            sw.Stop();
            bool r3 = sw.IsRunning;
            sw.Stop(); // べき等
            bool r4 = sw.IsRunning;
            sw.Restart();
            bool r5 = sw.IsRunning;
            sw.Reset();
            bool r6 = sw.IsRunning;
            long ticksAfterReset = sw.ElapsedTicks;
            long msAfterReset = sw.ElapsedMilliseconds;

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(r0);
                w.WriteBool(r1);
                w.WriteBool(r2);
                w.WriteBool(r3);
                w.WriteBool(r4);
                w.WriteBool(r5);
                w.WriteBool(r6);
                w.WriteI64(ticksAfterReset);
                w.WriteI64(msAfterReset);
            });
        });
    }

    private static RpcOutcome HandleStopwatchStartNewAndMeasure(BinaryPayloadReader reader)
    {
        int sleepMs = reader.ReadI32();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var sw = Stopwatch.StartNew();
            bool runningStart = sw.IsRunning;
            Thread.Sleep(sleepMs);
            sw.Stop();
            bool runningAfterStop = sw.IsRunning;
            long frozenMs1 = sw.ElapsedMilliseconds;
            long frozenTicks1 = sw.ElapsedTicks;
            Thread.Sleep(5);
            long frozenMs2 = sw.ElapsedMilliseconds;
            long frozenTicks2 = sw.ElapsedTicks;

            sw.Start();
            Thread.Sleep(sleepMs);
            sw.Stop();
            long resumedTicks = sw.ElapsedTicks;

            sw.Restart();
            bool runningRestart = sw.IsRunning;
            sw.Stop();

            sw.Reset();
            bool runningReset = sw.IsRunning;
            long resetTicks = sw.ElapsedTicks;

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(runningStart);
                w.WriteBool(runningAfterStop);
                w.WriteBool(frozenTicks1 > 0);
                w.WriteBool(frozenTicks2 == frozenTicks1);
                w.WriteBool(frozenMs2 == frozenMs1);
                w.WriteBool(resumedTicks >= frozenTicks1);
                w.WriteBool(runningRestart);
                w.WriteBool(runningReset);
                w.WriteI64(resetTicks);
                w.WriteI64(sw.ElapsedMilliseconds);
                w.WriteI64(frozenMs1);
            });
        });
    }

    private static RpcOutcome HandleStopwatchTimestampAndElapsed(BinaryPayloadReader reader)
    {
        int sleepMs = reader.ReadI32();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            long t1 = Stopwatch.GetTimestamp();
            Thread.Sleep(sleepMs);
            long t2 = Stopwatch.GetTimestamp();
            TimeSpan elapsed = Stopwatch.GetElapsedTime(t1);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(t1);
                w.WriteI64(t2);
                w.WriteI128((Int128)elapsed.Ticks * 100);
            });
        });
    }

    private static RpcOutcome HandleStopwatchGetElapsedTimeBetween(BinaryPayloadReader reader)
    {
        long startNanos = reader.ReadI64();
        long endNanos = reader.ReadI64();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            // .NET では Frequency 基準ティックに変換して GetElapsedTime(start, end) を計算する
            long startTicks = (long)((Int128)startNanos * Stopwatch.Frequency / 1_000_000_000);
            long endTicks = (long)((Int128)endNanos * Stopwatch.Frequency / 1_000_000_000);
            TimeSpan diff = Stopwatch.GetElapsedTime(startTicks, endTicks);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64((long)diff.TotalMilliseconds);
                w.WriteI128((Int128)diff.Ticks * 100);
                w.WriteBool(diff < TimeSpan.Zero);
            });
        });
    }

    private static ProcessStartInfo CreateShellCommand(string commandLine)
    {
        var psi = new ProcessStartInfo
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        if (OperatingSystem.IsWindows())
        {
            psi.FileName = "cmd.exe";
            psi.ArgumentList.Add("/c");
            psi.ArgumentList.Add(commandLine);
        }
        else
        {
            psi.FileName = "sh";
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add(commandLine);
        }
        return psi;
    }

    private static RpcOutcome HandleProcessRunExitCode(BinaryPayloadReader reader)
    {
        int code = reader.ReadI32();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            ProcessStartInfo psi = CreateShellCommand($"exit {code}");
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null");
            proc.StandardInput.Close();
            proc.WaitForExit();
            int actualCode = proc.ExitCode;
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(actualCode == 0);
                w.WriteI32(actualCode);
            });
        });
    }

    private static RpcOutcome HandleProcessRunNotFound(BinaryPayloadReader reader)
    {
        string program = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var psi = new ProcessStartInfo(program)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null");
            proc.WaitForExit();
            return RpcOutcome.Ok(w => w.WriteI32(proc.ExitCode));
        });
    }

    private static RpcOutcome HandleProcessOutputCapture(BinaryPayloadReader reader)
    {
        string outText = reader.ReadString();
        string errText = reader.ReadString();
        bool trimOutput = reader.ReadBool();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            string cmd = OperatingSystem.IsWindows()
                ? $"echo {outText}& echo {errText}>&2"
                : $"printf '%s\\n' '{outText}'; printf '%s\\n' '{errText}' >&2";
            ProcessStartInfo psi = CreateShellCommand(cmd);
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null");
            proc.StandardInput.Close();
            Task<string> outTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> errTask = proc.StandardError.ReadToEndAsync();
            proc.WaitForExit();
            string stdout = outTask.GetAwaiter().GetResult();
            string stderr = errTask.GetAwaiter().GetResult();
            if (trimOutput)
            {
                stdout = stdout.TrimEnd('\r', '\n');
                stderr = stderr.TrimEnd('\r', '\n');
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(proc.ExitCode == 0);
                w.WriteI32(proc.ExitCode);
                w.WriteString(stdout);
                w.WriteString(stderr);
            });
        });
    }

    private static string? FindSafeProbeEnvKey()
    {
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is not string key || string.IsNullOrEmpty(key))
            {
                continue;
            }
            if (!IsValidAsciiEnvKey(key) || IsSystemAutoEnvKey(key))
            {
                continue;
            }
            return key;
        }
        return null;
    }

    private static bool IsValidAsciiEnvKey(string key)
    {
        char first = key[0];
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_'))
        {
            return false;
        }
        for (int i = 1; i < key.Length; i++)
        {
            char c = key[i];
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
            if (!ok)
            {
                return false;
            }
        }
        return true;
    }

    private static bool IsSystemAutoEnvKey(string key)
    {
        return key.ToUpperInvariant() switch
        {
            "PATH" or "PWD" or "SHLVL" or "IFS" or "OPTIND" or "PPID"
            or "PS1" or "PS2" or "PS4" or "LINENO" or "OLDPWD" or "_"
            or "SHELL" or "RANDOM" or "SECONDS" or "MAILCHECK" or "UID" or "EUID"
            or "COMSPEC" or "SYSTEMROOT" or "WINDIR" or "PATHEXT" or "PROMPT"
            or "OS" or "NUMBER_OF_PROCESSORS" or "PROCESSOR_ARCHITECTURE" => true,
            _ => false,
        };
    }

    private static RpcOutcome HandleProcessWorkingDirAndEnv(BinaryPayloadReader reader)
    {
        string mode = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            DirectoryInfo tempDir = Directory.CreateTempSubdirectory("conf05_");
            try
            {
                ProcessStartInfo psi;
                if (mode == "workdir")
                {
                    psi = CreateShellCommand(OperatingSystem.IsWindows() ? "cd" : "pwd");
                    psi.WorkingDirectory = tempDir.FullName;
                }
                else if (mode == "env_merge_remove")
                {
                    psi = new ProcessStartInfo
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    };
                    if (OperatingSystem.IsWindows())
                    {
                        psi.FileName = "cmd.exe";
                        psi.ArgumentList.Add("/V:ON");
                        psi.ArgumentList.Add("/c");
                        psi.ArgumentList.Add("if defined CONF05_B (echo BAD) else (echo [!CONF05_A!]:[])");
                    }
                    else
                    {
                        psi.FileName = "sh";
                        psi.ArgumentList.Add("-c");
                        psi.ArgumentList.Add("printf '[%s]:[%s]' \"${CONF05_A:-}\" \"${CONF05_B:-}\"");
                    }
                    psi.Environment["CONF05_A"] = "first";
                    psi.Environment["conf05_a"] = "overwritten";
                    psi.Environment["CONF05_B"] = "temp";
                    psi.Environment.Remove("conf05_b");
                }
                else if (mode == "env_clear")
                {
                    string probeKey = FindSafeProbeEnvKey() ?? "CONF05_FALLBACK_PROBE";
                    psi = new ProcessStartInfo
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    };
                    if (OperatingSystem.IsWindows())
                    {
                        string comSpec = Environment.GetEnvironmentVariable("ComSpec")
                            ?? Path.Combine(Environment.SystemDirectory, "cmd.exe");
                        psi.FileName = comSpec;
                        psi.ArgumentList.Add("/V:ON");
                        psi.ArgumentList.Add("/c");
                        psi.ArgumentList.Add($"if defined {probeKey} (echo LEAK) else (if defined CONF05_PRE_CLEAR (echo LEAK2) else (echo [!ONLY_VAR!]))");
                    }
                    else
                    {
                        psi.FileName = "/bin/sh";
                        psi.ArgumentList.Add("-c");
                        psi.ArgumentList.Add($"if [ -n \"${{{probeKey}+x}}\" ]; then printf LEAK; elif [ -n \"${{CONF05_PRE_CLEAR+x}}\" ]; then printf LEAK2; else printf '[%s]' \"$ONLY_VAR\"; fi");
                    }
                    psi.Environment["CONF05_PRE_CLEAR"] = "stale";
                    psi.Environment.Clear();
                    psi.Environment["ONLY_VAR"] = "clean_ok";
                }
                else
                {
                    throw new ArgumentException($"未知の mode です: {mode}");
                }

                psi.RedirectStandardInput = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.StandardOutputEncoding = Encoding.UTF8;

                using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null");
                proc.StandardInput.Close();
                string stdout = proc.StandardOutput.ReadToEnd().TrimEnd('\r', '\n');
                proc.WaitForExit();

                if (mode == "workdir")
                {
                    string expected = Path.TrimEndingDirectorySeparator(Path.GetFullPath(tempDir.FullName));
                    string actual = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stdout));
                    bool matched = OperatingSystem.IsWindows()
                        ? string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase)
                        : string.Equals(actual, expected, StringComparison.Ordinal);
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteBool(proc.ExitCode == 0);
                        w.WriteBool(matched);
                    });
                }

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(proc.ExitCode == 0);
                    w.WriteString(stdout);
                });
            }
            finally
            {
                try { tempDir.Delete(recursive: true); } catch { }
            }
        });
    }

    private static RpcOutcome HandleProcessStdioPipesSync(BinaryPayloadReader reader)
    {
        string inputText = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var psi = new ProcessStartInfo
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            if (OperatingSystem.IsWindows())
            {
                psi.FileName = "find";
                psi.ArgumentList.Add("/v");
                psi.ArgumentList.Add("");
            }
            else
            {
                psi.FileName = "cat";
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null");
            proc.StandardInput.Write(inputText);
            proc.StandardInput.Flush();
            proc.StandardInput.Close();

            string stdout = proc.StandardOutput.ReadToEnd().Replace("\r\n", "\n");
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(proc.ExitCode == 0);
                w.WriteString(stdout);
                w.WriteString(stderr);
            });
        });
    }

    private static RpcOutcome HandleProcessControlWaitKillTimeout(BinaryPayloadReader reader)
    {
        int timeoutMs = reader.ReadI32();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var psi = new ProcessStartInfo
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            if (OperatingSystem.IsWindows())
            {
                psi.FileName = "find";
                psi.ArgumentList.Add("/v");
                psi.ArgumentList.Add("");
            }
            else
            {
                psi.FileName = "cat";
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null");
            try
            {
                int pid = proc.Id;
                bool runningBefore = !proc.HasExited;
                bool timedOut = !proc.WaitForExit(timeoutMs);
                bool stillRunningAfterTimeout = !proc.HasExited;
                proc.Kill(entireProcessTree: false);
                proc.WaitForExit();
                bool exitedAfterKill = proc.HasExited;

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBool(pid > 0);
                    w.WriteBool(runningBefore);
                    w.WriteBool(timedOut);
                    w.WriteBool(stillRunningAfterTimeout);
                    w.WriteBool(exitedAfterKill);
                });
            }
            finally
            {
                if (!proc.HasExited)
                {
                    try { proc.Kill(); proc.WaitForExit(); } catch { }
                }
            }
        });
    }

    private static RpcOutcome HandleProcessResourceUsageAndIsRunning(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using Process current = Process.GetCurrentProcess();
            int pid = current.Id;
            long ws = current.WorkingSet64;
            long peakWs = current.PeakWorkingSet64;
            TimeSpan userCpu = current.UserProcessorTime;
            TimeSpan sysCpu = current.PrivilegedProcessorTime;
            TimeSpan totalCpu = current.TotalProcessorTime;

            bool selfRunning = pid == Environment.ProcessId;
            bool invalidZeroThrows = false;
            try
            {
                using Process _ = Process.GetProcessById(0);
            }
            catch
            {
                invalidZeroThrows = true;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(selfRunning);
                w.WriteBool(ws > 0);
                w.WriteBool(peakWs >= ws);
                w.WriteBool(userCpu >= TimeSpan.Zero && sysCpu >= TimeSpan.Zero && totalCpu >= TimeSpan.Zero);
                w.WriteBool(invalidZeroThrows);
            });
        });
    }

    private static Encoding ResolveStrictEncoding(int codePage)
    {
        return codePage switch
        {
            65001 => new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true),
            1200 => new UnicodeEncoding(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true),
            1201 => new UnicodeEncoding(bigEndian: true, byteOrderMark: false, throwOnInvalidBytes: true),
            _ => Encoding.GetEncoding(
                codePage,
                EncoderFallback.ExceptionFallback,
                DecoderFallback.ExceptionFallback),
        };
    }

    private static RpcOutcome HandleProcessEncodingEncodeDecode(BinaryPayloadReader reader)
    {
        int codePage = reader.ReadI32();
        bool isEncode = reader.ReadBool();
        string textInput = reader.ReadString();
        byte[] bytesInput = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveStrictEncoding(codePage);
            if (isEncode)
            {
                byte[] encoded = enc.GetBytes(textInput);
                return RpcOutcome.Ok(w => w.WriteBytes(encoded));
            }
            else
            {
                string decoded = enc.GetString(bytesInput);
                return RpcOutcome.Ok(w => w.WriteString(decoded));
            }
        });
    }
}
