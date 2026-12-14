using System.Buffers.Binary;
using System.Text;

namespace DotrsConformanceOriginal.Protocol;

/// <summary>
/// RPC レスポンスのステータス種別です。
/// </summary>
public enum RpcStatus : byte
{
    Ok = 0,
    ExpectedError = 1,
    Fatal = 2,
}

/// <summary>
/// ハンドラ実行結果を表します。
/// </summary>
public readonly record struct RpcOutcome(RpcStatus Status, byte[] Payload)
{
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    public static RpcOutcome Ok(byte[] payload) => new(RpcStatus.Ok, payload);

    public static RpcOutcome Ok(Action<BinaryPayloadWriter> build)
    {
        var writer = new BinaryPayloadWriter();
        build(writer);
        return new RpcOutcome(RpcStatus.Ok, writer.ToArray());
    }

    public static RpcOutcome ExpectedError(string detail) => new(RpcStatus.ExpectedError, Utf8.GetBytes(detail));

    public static RpcOutcome Fatal(string detail) => new(RpcStatus.Fatal, Utf8.GetBytes(detail));
}

/// <summary>
/// バイナリ RPC フレームの読み書きユーティリティです。
/// </summary>
public static class RpcFrame
{
    public const int MaxBodyLen = 64 * 1024 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// ストリームから 1 フレーム分のボディ（[ReqId: u32 LE]...）を読み取ります。EOF 時は null を返します。
    /// </summary>
    public static byte[]? ReadFrameBody(Stream stream)
    {
        Span<byte> lenBuf = stackalloc byte[4];
        int first = ReadExactOrEof(stream, lenBuf);
        if (first == 0)
        {
            return null;
        }

        uint bodyLen = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf);
        if (bodyLen < 4 || bodyLen > MaxBodyLen)
        {
            throw new RpcProtocolException($"不正なフレーム長です: {bodyLen}");
        }

        var body = new byte[bodyLen];
        int read = ReadExactOrEof(stream, body);
        if (read == 0)
        {
            throw new RpcProtocolException("フレーム本文の途中で EOF に到達しました");
        }

        return body;
    }

    /// <summary>
    /// 受信したフレームボディを ReqId / ApiId / ArgsPayload へ分解します。
    /// </summary>
    public static (uint ReqId, string ApiId, ReadOnlyMemory<byte> Args) ParseRequestBody(byte[] body)
    {
        if (body.Length < 6)
        {
            throw new RpcProtocolException($"リクエストボディが短すぎます: {body.Length} バイト");
        }

        uint reqId = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(0, 4));
        ushort apiIdLen = BinaryPrimitives.ReadUInt16LittleEndian(body.AsSpan(4, 2));
        if (6 + apiIdLen > body.Length)
        {
            throw new RpcProtocolException($"ApiId 長がフレームサイズを超過しています: apiIdLen={apiIdLen}, bodyLen={body.Length}");
        }

        string apiId;
        try
        {
            apiId = StrictUtf8.GetString(body.AsSpan(6, apiIdLen));
        }
        catch (DecoderFallbackException ex)
        {
            throw new RpcProtocolException($"ApiId の UTF-8 デコードに失敗しました: {ex.Message}");
        }

        ReadOnlyMemory<byte> args = body.AsMemory(6 + apiIdLen);
        return (reqId, apiId, args);
    }

    /// <summary>
    /// レスポンスフレーム全体（[BodyLen][ReqId][Status][Payload]）を単一バッファへ構築します。
    /// </summary>
    public static byte[] BuildResponseFrame(uint reqId, RpcOutcome outcome)
    {
        uint bodyLen = checked(4u + 1u + (uint)outcome.Payload.Length);
        var frame = new byte[checked(4 + (int)bodyLen)];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), bodyLen);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4, 4), reqId);
        frame[8] = (byte)outcome.Status;
        outcome.Payload.CopyTo(frame.AsSpan(9));
        return frame;
    }

    private static int ReadExactOrEof(Stream stream, Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = stream.Read(buffer.Slice(total));
            if (n == 0)
            {
                if (total == 0)
                {
                    return 0;
                }
                throw new RpcProtocolException("フレームヘッダの途中で EOF に到達しました");
            }
            total += n;
        }
        return total;
    }
}
