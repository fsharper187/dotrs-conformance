using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 00 (_Meta): 通信基盤疎通・ペイロード往復・16 並列多重化負荷用ハンドラです。
/// </summary>
public sealed class Suite00_Meta : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Compression._Meta.EchoRawBytes", HandleEchoRawBytes);
        registry.Register("Compression._Meta.EchoPrimitives", HandleEchoPrimitives);
        registry.Register("Compression._Meta.ParallelStress", HandleParallelStress);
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

            ulong hash = Fnv1a64(payload);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(caseId);
                w.WriteU32(checked((uint)payload.Length));
                w.WriteU64(hash);
            });
        });
    }

    internal static ulong Fnv1a64(ReadOnlySpan<byte> data)
    {
        ulong hash = 14695981039346656037UL;
        for (int i = 0; i < data.Length; i++)
        {
            hash ^= data[i];
            hash *= 1099511628211UL;
        }
        return hash;
    }
}
