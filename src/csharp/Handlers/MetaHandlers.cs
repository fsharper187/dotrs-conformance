using System.Security.Cryptography;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ステップ 3 の基盤スモークテスト用ハンドラ（_Meta.*）です。
/// </summary>
public sealed class MetaHandlers : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("_Meta.ServerInfo", HandleServerInfo);
        registry.Register("_Meta.EchoRawBytes", HandleEchoRawBytes);
        registry.Register("_Meta.EchoPrimitives", HandleEchoPrimitives);
        registry.Register("_Meta.ParallelStress", HandleParallelStress);
    }

    private static RpcOutcome HandleServerInfo(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        string osName = OperatingSystem.IsWindows() ? "windows" : (OperatingSystem.IsLinux() ? "linux" : "other");
        return RpcOutcome.Ok(w =>
        {
            w.WriteString("csharp");
            w.WriteString(osName);
            w.WriteU32(1);
        });
    }

    private static RpcOutcome HandleEchoRawBytes(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.Ok(w => w.WriteBytes(data));
    }

    private static RpcOutcome HandleEchoPrimitives(BinaryPayloadReader reader)
    {
        bool b = reader.ReadBool();
        byte u8Val = reader.ReadU8();
        int i32Val = reader.ReadI32();
        uint u32Val = reader.ReadU32();
        long i64Val = reader.ReadI64();
        ulong u64Val = reader.ReadU64();
        Int128 i128Val = reader.ReadI128();
        double f64Val = reader.ReadF64();
        string text = reader.ReadString();
        int[] arr = reader.ReadI32Array();
        reader.EnsureExhausted();

        return RpcOutcome.Ok(w =>
        {
            w.WriteBool(b);
            w.WriteU8(u8Val);
            w.WriteI32(i32Val);
            w.WriteU32(u32Val);
            w.WriteI64(i64Val);
            w.WriteU64(u64Val);
            w.WriteI128(i128Val);
            w.WriteF64(f64Val);
            w.WriteString(text);
            w.WriteI32Array(arr);
        });
    }

    private static RpcOutcome HandleParallelStress(BinaryPayloadReader reader)
    {
        uint caseId = reader.ReadU32();
        byte[] payload = reader.ReadBytes();
        bool expectError = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (expectError)
            {
                throw new InvalidOperationException($"StressExpectedError:{caseId}");
            }

            byte[] hash = SHA256.HashData(payload);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(caseId);
                w.WriteU32((uint)payload.Length);
                w.WriteBytes(hash);
            });
        });
    }
}
