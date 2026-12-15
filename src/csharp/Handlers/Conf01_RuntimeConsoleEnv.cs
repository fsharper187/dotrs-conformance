using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-01（runtime ＆ System 基盤・識別子・乱数・変換）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf01_RuntimeConsoleEnv : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public void Register(HandlerRegistry registry)
    {
        // runtime 名前空間（子プロセス終了テスト用）
        registry.Register("runtime._ChildExit", HandleChildExit);

        // System.Console
        registry.Register("System.Console.IsTerminal", HandleConsoleIsTerminal);

        // System.Environment
        registry.Register("System.Environment.NewLine", HandleEnvNewLine);
        registry.Register("System.Environment.PlatformInfo", HandleEnvPlatformInfo);
        registry.Register("System.Environment.SystemPathsAndCmd", HandleEnvSystemPathsAndCmd);
        registry.Register("System._ChildEnvExpand", HandleChildEnvExpand);
        registry.Register("System.Environment.ExpandVars", HandleEnvExpandVars);
        registry.Register("System._ChildEnvAndCwd", HandleChildEnvAndCwd);
        registry.Register("System.Environment.ChildEnvAndCwd", HandleEnvChildEnvAndCwd);
        registry.Register("System.Environment.ExitChild", HandleEnvExitChild);

        // System.Guid
        registry.Register("System.Guid.Empty", HandleGuidEmpty);
        registry.Register("System.Guid.ParseAndFormat", HandleGuidParseAndFormat);
        registry.Register("System.Guid.BytesEndianness", HandleGuidBytesEndianness);
        registry.Register("System.Guid.CreateV4", HandleGuidCreateV4);
        registry.Register("System.Guid.CreateV7WithTimestamp", HandleGuidCreateV7WithTimestamp);

        // System.Random
        registry.Register("System.Random.NextI32Range", HandleRandomNextI32Range);
        registry.Register("System.Random.NextI64Range", HandleRandomNextI64Range);
        registry.Register("System.Random.GetString", HandleRandomGetString);
        registry.Register("System.Random.FillSecure", HandleRandomFillSecure);

        // System.Convert
        registry.Register("System.Convert.ToBase64", HandleConvertToBase64);
        registry.Register("System.Convert.FromBase64", HandleConvertFromBase64);
        registry.Register("System.Convert.ToBase64Url", HandleConvertToBase64Url);
        registry.Register("System.Convert.FromBase64Url", HandleConvertFromBase64Url);
        registry.Register("System.Convert.ToHex", HandleConvertToHex);
        registry.Register("System.Convert.FromHex", HandleConvertFromHex);
    }

    private static byte[] BuildRequestFrame(uint reqId, string apiId, byte[] args)
    {
        byte[] apiBytes = StrictUtf8.GetBytes(apiId);
        uint bodyLen = checked(4u + 2u + (uint)apiBytes.Length + (uint)args.Length);
        var frame = new byte[checked(4 + (int)bodyLen)];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), bodyLen);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4, 4), reqId);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(8, 2), checked((ushort)apiBytes.Length));
        apiBytes.CopyTo(frame.AsSpan(10));
        args.CopyTo(frame.AsSpan(10 + apiBytes.Length));
        return frame;
    }

    private static ProcessStartInfo CreateSelfStartInfo()
    {
        string exePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("ProcessPath が取得できませんでした");
        string entryAsm = typeof(Conf01_RuntimeConsoleEnv).Assembly.Location;

        var psi = new ProcessStartInfo
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };

        string exeName = Path.GetFileNameWithoutExtension(exePath);
        if (string.Equals(exeName, "dotnet", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(entryAsm))
        {
            psi.FileName = exePath;
            psi.ArgumentList.Add("exec");
            psi.ArgumentList.Add(entryAsm);
        }
        else
        {
            psi.FileName = exePath;
        }

        return psi;
    }

    private static (int ExitCode, byte[] Stdout, byte[] Stderr) RunSelfWithFrame(
        string apiId,
        byte[] args,
        IReadOnlyDictionary<string, string>? envOverrides = null)
    {
        ProcessStartInfo psi = CreateSelfStartInfo();
        if (envOverrides is not null)
        {
            foreach (KeyValuePair<string, string> kv in envOverrides)
            {
                psi.Environment[kv.Key] = kv.Value;
            }
        }

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException("子プロセスの起動に失敗しました");

        byte[] frame = BuildRequestFrame(1u, apiId, args);
        proc.StandardInput.BaseStream.Write(frame, 0, frame.Length);
        proc.StandardInput.BaseStream.Flush();
        proc.StandardInput.Close();

        using var outMs = new MemoryStream();
        using var errMs = new MemoryStream();
        Task copyOut = proc.StandardOutput.BaseStream.CopyToAsync(outMs);
        Task copyErr = proc.StandardError.BaseStream.CopyToAsync(errMs);

        if (!proc.WaitForExit(15_000))
        {
            try
            {
                proc.Kill(entireProcessTree: true);
            }
            catch
            {
                // 既に終了している場合は無視します
            }
            throw new TimeoutException("子プロセスの完了待機がタイムアウトしました");
        }

        Task.WaitAll(copyOut, copyErr);
        return (proc.ExitCode, outMs.ToArray(), errMs.ToArray());
    }

    private static (RpcStatus Status, byte[] Payload) ParseSingleResponseFrame(byte[] stdoutBytes)
    {
        using var ms = new MemoryStream(stdoutBytes);
        byte[] body = RpcFrame.ReadFrameBody(ms)
            ?? throw new InvalidDataException("子プロセスから応答フレームが返却されませんでした");
        if (body.Length < 5)
        {
            throw new InvalidDataException("子プロセスの応答フレーム長が不正です");
        }

        byte rawStatus = body[4];
        RpcStatus status = rawStatus switch
        {
            0 => RpcStatus.Ok,
            1 => RpcStatus.ExpectedError,
            2 => RpcStatus.Fatal,
            _ => throw new InvalidDataException($"未知のステータスです: {rawStatus}")
        };
        byte[] payload = body.AsSpan(5).ToArray();
        return (status, payload);
    }

    private static RpcOutcome HandleChildExit(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        int code = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode == 2)
            {
                Console.Error.WriteLine("Error: 入力不正テスト");
                Console.Error.Flush();
                Environment.Exit(1);
            }
            else if (mode <= 1)
            {
                Environment.Exit(code);
            }

            return RpcOutcome.Fatal($"不正な mode です: {mode}");
        });
    }

    private static RpcOutcome HandleConsoleIsTerminal(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            bool stdinTty = !Console.IsInputRedirected;
            bool stdoutTty = !Console.IsOutputRedirected;
            bool stderrTty = !Console.IsErrorRedirected;
            bool bothTty = stdinTty && stdoutTty;
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(stdinTty);
                w.WriteBool(stdoutTty);
                w.WriteBool(stderrTty);
                w.WriteBool(bothTty);
            });
        });
    }

    private static RpcOutcome HandleEnvNewLine(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() => RpcOutcome.Ok(w =>
        {
            w.WriteString(Environment.NewLine);
            w.WriteString(Environment.NewLine);
        }));
    }

    private static RpcOutcome HandleEnvPlatformInfo(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            string osName = OperatingSystem.IsWindows() ? "windows" : (OperatingSystem.IsLinux() ? "linux" : "other");
            string archName = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture switch
            {
                System.Runtime.InteropServices.Architecture.X64 => "x86_64",
                System.Runtime.InteropServices.Architecture.Arm64 => "aarch64",
                System.Runtime.InteropServices.Architecture.X86 => "x86",
                System.Runtime.InteropServices.Architecture.Arm => "arm",
                _ => "unknown"
            };
            bool isWin = OperatingSystem.IsWindows();
            bool isLin = OperatingSystem.IsLinux();
            uint procCount = checked((uint)Environment.ProcessorCount);
            uint pid = checked((uint)Environment.ProcessId);
            bool privileged = Environment.IsPrivilegedProcess;
            ulong tickMs = checked((ulong)Environment.TickCount64);
            Int128 uptimeNanos = (Int128)Environment.TickCount64 * 1_000_000;

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(osName);
                w.WriteString(archName);
                w.WriteBool(isWin);
                w.WriteBool(isLin);
                w.WriteU32(procCount);
                w.WriteU32(pid);
                w.WriteBool(privileged);
                w.WriteU64(tickMs);
                w.WriteI128(uptimeNanos);
            });
        });
    }

    private static RpcOutcome HandleEnvSystemPathsAndCmd(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            string machine = Environment.MachineName;
            string cwd = Environment.CurrentDirectory;
            string exe = Environment.ProcessPath ?? string.Empty;
            string cmdLine = Environment.CommandLine;
            string[] args = Environment.GetCommandLineArgs();
            string? home = NonEmptyOrNull(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            string? config = NonEmptyOrNull(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            string? data = NonEmptyOrNull(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            string? cache = NonEmptyOrNull(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(machine);
                w.WriteString(cwd);
                w.WriteString(exe);
                w.WriteString(cmdLine);
                w.WriteU32(checked((uint)args.Length));
                w.WriteString(args.Length > 0 ? args[0] : string.Empty);
                w.WriteOptionClass(home, static (pw, s) => pw.WriteString(s));
                w.WriteOptionClass(config, static (pw, s) => pw.WriteString(s));
                w.WriteOptionClass(data, static (pw, s) => pw.WriteString(s));
                w.WriteOptionClass(cache, static (pw, s) => pw.WriteString(s));
            });
        });
    }

    private static string? NonEmptyOrNull(string value)
    {
        return string.IsNullOrEmpty(value) ? null : value;
    }

    private static RpcOutcome HandleChildEnvExpand(BinaryPayloadReader reader)
    {
        string template = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            string expanded = Environment.ExpandEnvironmentVariables(template);
            return RpcOutcome.Ok(w => w.WriteString(expanded));
        });
    }

    private static RpcOutcome HandleEnvExpandVars(BinaryPayloadReader reader)
    {
        string template = reader.ReadString();
        bool useChildEnv = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!useChildEnv)
            {
                string expanded = Environment.ExpandEnvironmentVariables(template);
                return RpcOutcome.Ok(w => w.WriteString(expanded));
            }

            var argWriter = new BinaryPayloadWriter();
            argWriter.WriteString(template);
            var env = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["CONF01_X"] = "alpha",
                ["CONF01_JP"] = "東京",
                ["CONF01_EMPTY"] = string.Empty,
            };
            (int exitCode, byte[] stdoutBytes, _) = RunSelfWithFrame("System._ChildEnvExpand", argWriter.ToArray(), env);
            if (exitCode != 0)
            {
                throw new InvalidOperationException($"子プロセス異常終了: {exitCode}");
            }

            (RpcStatus status, byte[] payload) = ParseSingleResponseFrame(stdoutBytes);
            if (status != RpcStatus.Ok)
            {
                return new RpcOutcome(status, payload);
            }
            return RpcOutcome.Ok(payload);
        });
    }

    private static RpcOutcome HandleChildEnvAndCwd(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            string? inherited = Environment.GetEnvironmentVariable("CONF01_INHERITED");
            Environment.SetEnvironmentVariable("CONF01_ADDED", "val_123");
            string? added = Environment.GetEnvironmentVariable("CONF01_ADDED");
            bool foundInVars = false;
            foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            {
                if (entry.Key is string k && k == "CONF01_ADDED")
                {
                    foundInVars = true;
                    break;
                }
            }
            Environment.SetEnvironmentVariable("CONF01_ADDED", null);
            string? afterRemove = Environment.GetEnvironmentVariable("CONF01_ADDED");

            string originalCwd = Environment.CurrentDirectory;
            DirectoryInfo tempDir = Directory.CreateTempSubdirectory("conf01_cwd_");
            bool cwdMatched;
            try
            {
                Environment.CurrentDirectory = tempDir.FullName;
                string actual = Path.GetFullPath(Environment.CurrentDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string expected = Path.GetFullPath(tempDir.FullName).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                cwdMatched = string.Equals(actual, expected, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
            }
            finally
            {
                Environment.CurrentDirectory = originalCwd;
                tempDir.Delete(recursive: true);
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteOptionClass(inherited, static (pw, s) => pw.WriteString(s));
                w.WriteOptionClass(added, static (pw, s) => pw.WriteString(s));
                w.WriteBool(foundInVars);
                w.WriteOptionClass(afterRemove, static (pw, s) => pw.WriteString(s));
                w.WriteBool(cwdMatched);
            });
        });
    }

    private static RpcOutcome HandleEnvChildEnvAndCwd(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            var env = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["CONF01_INHERITED"] = "hello_日本語",
            };
            (int exitCode, byte[] stdoutBytes, _) = RunSelfWithFrame("System._ChildEnvAndCwd", [], env);
            if (exitCode != 0)
            {
                throw new InvalidOperationException($"子プロセス異常終了: {exitCode}");
            }

            (RpcStatus status, byte[] payload) = ParseSingleResponseFrame(stdoutBytes);
            return new RpcOutcome(status, payload);
        });
    }

    private static RpcOutcome HandleEnvExitChild(BinaryPayloadReader reader)
    {
        int code = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var argWriter = new BinaryPayloadWriter();
            argWriter.WriteU8(1);
            argWriter.WriteI32(code);
            (int exitCode, _, _) = RunSelfWithFrame("runtime._ChildExit", argWriter.ToArray());
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(exitCode);
                w.WriteU32(unchecked((uint)exitCode));
                w.WriteBool(exitCode == 0);
            });
        });
    }

    private static RpcOutcome HandleGuidEmpty(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            Guid empty = Guid.Empty;
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(empty.ToString("D"));
                w.WriteString(empty.ToString("N"));
                w.WriteString(empty.ToString("B"));
                w.WriteBool(empty == Guid.Empty);
                w.WriteU8(checked((byte)empty.Version));
                w.WriteBytes(empty.ToByteArray(bigEndian: true));
            });
        });
    }

    private static RpcOutcome HandleGuidParseAndFormat(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!Guid.TryParse(text, out Guid parsed))
            {
                throw new FormatException("GUID 文字列の形式が不正です");
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(parsed.ToString("D"));
                w.WriteString(parsed.ToString("N"));
                w.WriteString(parsed.ToString("B"));
            });
        });
    }

    private static RpcOutcome HandleGuidBytesEndianness(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        bool bigEndianMode = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Guid g = Guid.Parse(text);
            byte[] bytes = bigEndianMode ? g.ToByteArray(bigEndian: true) : g.ToByteArray();
            Guid roundtrip = bigEndianMode ? new Guid(bytes, bigEndian: true) : new Guid(bytes);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(bytes);
                w.WriteString(roundtrip.ToString("D"));
            });
        });
    }

    private static RpcOutcome HandleGuidCreateV4(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            Guid g1 = Guid.NewGuid();
            Guid g2 = Guid.NewGuid();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(g1.ToByteArray(bigEndian: true));
                w.WriteBytes(g2.ToByteArray(bigEndian: true));
                w.WriteU8(checked((byte)g1.Version));
                w.WriteU8(checked((byte)g2.Version));
                w.WriteBool(g1 == Guid.Empty);
                w.WriteBool(g1 != g2);
            });
        });
    }

    private static RpcOutcome HandleGuidCreateV7WithTimestamp(BinaryPayloadReader reader)
    {
        long unixMillis = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            DateTimeOffset dto = DateTimeOffset.FromUnixTimeMilliseconds(unixMillis);
            Guid g = Guid.CreateVersion7(dto);
            byte[] be = g.ToByteArray(bigEndian: true);
            ulong extractedMs =
                ((ulong)be[0] << 40)
                | ((ulong)be[1] << 32)
                | ((ulong)be[2] << 24)
                | ((ulong)be[3] << 16)
                | ((ulong)be[4] << 8)
                | be[5];

            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(checked((byte)g.Version));
                w.WriteU8((byte)(be[8] >> 6));
                w.WriteU64(extractedMs);
            });
        });
    }

    private static RpcOutcome HandleRandomNextI32Range(BinaryPayloadReader reader)
    {
        int min = reader.ReadI32();
        int max = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var rng = new Random(123);
            int value = rng.Next(min, max);
            return RpcOutcome.Ok(w => w.WriteI32(value));
        });
    }

    private static RpcOutcome HandleRandomNextI64Range(BinaryPayloadReader reader)
    {
        long min = reader.ReadI64();
        long max = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var rng = new Random(123);
            long value = rng.NextInt64(min, max);
            return RpcOutcome.Ok(w => w.WriteI64(value));
        });
    }

    private static RpcOutcome HandleRandomGetString(BinaryPayloadReader reader)
    {
        string choices = reader.ReadString();
        int length = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Rune[] runes = choices.EnumerateRunes().ToArray();
            if (runes.Length == 0 || length < 0)
            {
                string fallback = Random.Shared.GetString(choices.AsSpan(), length);
                return RpcOutcome.Ok(w => w.WriteOptionClass(fallback, static (pw, val) => pw.WriteString(val)));
            }

            var sb = new StringBuilder(length * 2);
            for (int i = 0; i < length; i++)
            {
                sb.Append(runes[Random.Shared.Next(runes.Length)].ToString());
            }
            string s = sb.ToString();
            return RpcOutcome.Ok(w => w.WriteOptionClass(s, static (pw, val) => pw.WriteString(val)));
        });
    }

    private static RpcOutcome HandleRandomFillSecure(BinaryPayloadReader reader)
    {
        uint byteLen = reader.ReadU32();
        uint hexLen = reader.ReadU32();
        bool lowercase = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] buf = new byte[byteLen];
            RandomNumberGenerator.Fill(buf);
            string hex = RandomNumberGenerator.GetHexString(checked((int)hexLen), lowercase);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytes(buf);
                w.WriteString(hex);
            });
        });
    }

    private static RpcOutcome HandleConvertToBase64(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() => RpcOutcome.Ok(w => w.WriteString(Convert.ToBase64String(data))));
    }

    private static RpcOutcome HandleConvertFromBase64(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() => RpcOutcome.Ok(w => w.WriteBytes(Convert.FromBase64String(text))));
    }

    private static RpcOutcome HandleConvertToBase64Url(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() => RpcOutcome.Ok(w => w.WriteString(Base64Url.EncodeToString(data))));
    }

    private static RpcOutcome HandleConvertFromBase64Url(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() => RpcOutcome.Ok(w => w.WriteBytes(Base64Url.DecodeFromChars(text.AsSpan()))));
    }

    private static RpcOutcome HandleConvertToHex(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        bool lowercase = reader.ReadBool();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            string hex = lowercase ? Convert.ToHexStringLower(data) : Convert.ToHexString(data);
            return RpcOutcome.Ok(w => w.WriteString(hex));
        });
    }

    private static RpcOutcome HandleConvertFromHex(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() => RpcOutcome.Ok(w => w.WriteBytes(Convert.FromHexString(text))));
    }
}
