using System.Buffers.Binary;
using System.Text;

namespace DotrsConformanceOriginal.Protocol;

/// <summary>
/// プロトコル違反やペイロードデコード失敗（Status = 2 Fatal）を表す例外です。
/// </summary>
public sealed class RpcProtocolException : Exception
{
    public RpcProtocolException(string message) : base(message)
    {
    }
}

/// <summary>
/// Little-Endian 固定のバイナリ引数リーダーです。
/// </summary>
public sealed class BinaryPayloadReader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly ReadOnlyMemory<byte> _data;
    private int _offset;

    public BinaryPayloadReader(ReadOnlyMemory<byte> data)
    {
        _data = data;
        _offset = 0;
    }

    public int Remaining => _data.Length - _offset;

    private ReadOnlySpan<byte> ReadExactSpan(int count)
    {
        if (count < 0 || count > Remaining)
        {
            throw new RpcProtocolException($"ペイロード終端超過: 要求 {count} バイト / 残余 {Remaining} バイト");
        }

        ReadOnlySpan<byte> slice = _data.Span.Slice(_offset, count);
        _offset += count;
        return slice;
    }

    public bool ReadBool()
    {
        byte b = ReadU8();
        return b switch
        {
            0 => false,
            1 => true,
            _ => throw new RpcProtocolException($"bool 値が不正です: {b}")
        };
    }

    public byte ReadU8() => ReadExactSpan(1)[0];

    public ushort ReadU16() => BinaryPrimitives.ReadUInt16LittleEndian(ReadExactSpan(2));

    public int ReadI32() => BinaryPrimitives.ReadInt32LittleEndian(ReadExactSpan(4));

    public uint ReadU32() => BinaryPrimitives.ReadUInt32LittleEndian(ReadExactSpan(4));

    public long ReadI64() => BinaryPrimitives.ReadInt64LittleEndian(ReadExactSpan(8));

    public ulong ReadU64() => BinaryPrimitives.ReadUInt64LittleEndian(ReadExactSpan(8));

    public Int128 ReadI128() => BinaryPrimitives.ReadInt128LittleEndian(ReadExactSpan(16));

    public UInt128 ReadU128() => BinaryPrimitives.ReadUInt128LittleEndian(ReadExactSpan(16));

    public float ReadF32() => BinaryPrimitives.ReadSingleLittleEndian(ReadExactSpan(4));

    public double ReadF64() => BinaryPrimitives.ReadDoubleLittleEndian(ReadExactSpan(8));

    public byte[] ReadBytes()
    {
        uint len = ReadU32();
        if (len > (uint)Remaining)
        {
            throw new RpcProtocolException($"バイト列長が残余サイズを超過しています: len={len}, remaining={Remaining}");
        }

        return ReadExactSpan((int)len).ToArray();
    }

    public string ReadString()
    {
        uint len = ReadU32();
        if (len > (uint)Remaining)
        {
            throw new RpcProtocolException($"文字列バイト長が残余サイズを超過しています: len={len}, remaining={Remaining}");
        }

        ReadOnlySpan<byte> span = ReadExactSpan((int)len);
        try
        {
            return StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException ex)
        {
            throw new RpcProtocolException($"不正な UTF-8 文字列です: {ex.Message}");
        }
    }

    public T? ReadOption<T>(Func<BinaryPayloadReader, T> readSome) where T : struct
    {
        bool hasValue = ReadBool();
        return hasValue ? readSome(this) : null;
    }

    public T? ReadOptionClass<T>(Func<BinaryPayloadReader, T> readSome) where T : class
    {
        bool hasValue = ReadBool();
        return hasValue ? readSome(this) : null;
    }

    public T[] ReadArray<T>(Func<BinaryPayloadReader, T> readElem)
    {
        uint count = ReadU32();
        if (count > (uint)Remaining)
        {
            throw new RpcProtocolException($"配列要素数が残余バイト数を超過しています: count={count}, remaining={Remaining}");
        }

        var result = new T[count];
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = readElem(this);
        }
        return result;
    }

    public byte[][] ReadBytesArray() => ReadArray(static r => r.ReadBytes());

    public string[] ReadStringArray() => ReadArray(static r => r.ReadString());

    public int[] ReadI32Array()
    {
        uint count = ReadU32();
        if (count > (uint)(Remaining / 4))
        {
            throw new RpcProtocolException($"i32 配列要素数が残余サイズを超過しています: count={count}, remaining={Remaining}");
        }

        var result = new int[count];
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = ReadI32();
        }
        return result;
    }

    public void EnsureExhausted()
    {
        if (Remaining != 0)
        {
            throw new RpcProtocolException($"リクエスト末尾に未読の余剰バイトが {Remaining} バイト残っています");
        }
    }
}

/// <summary>
/// Little-Endian 固定のバイナリ応答ライターです。
/// </summary>
public sealed class BinaryPayloadWriter
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);
    private readonly MemoryStream _stream = new();

    public void WriteBool(bool value) => _stream.WriteByte(value ? (byte)1 : (byte)0);

    public void WriteU8(byte value) => _stream.WriteByte(value);

    public void WriteU16(ushort value)
    {
        Span<byte> buf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteI32(int value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteU32(uint value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteI64(long value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteU64(ulong value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteI128(Int128 value)
    {
        Span<byte> buf = stackalloc byte[16];
        BinaryPrimitives.WriteInt128LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteU128(UInt128 value)
    {
        Span<byte> buf = stackalloc byte[16];
        BinaryPrimitives.WriteUInt128LittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteF32(float value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteSingleLittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteF64(double value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteDoubleLittleEndian(buf, value);
        _stream.Write(buf);
    }

    public void WriteBytes(ReadOnlySpan<byte> bytes)
    {
        WriteU32(checked((uint)bytes.Length));
        _stream.Write(bytes);
    }

    public void WriteString(string value)
    {
        byte[] utf8 = StrictUtf8.GetBytes(value);
        WriteU32(checked((uint)utf8.Length));
        _stream.Write(utf8);
    }

    public void WriteOption<T>(T? value, Action<BinaryPayloadWriter, T> writeSome) where T : struct
    {
        if (value.HasValue)
        {
            WriteBool(true);
            writeSome(this, value.Value);
        }
        else
        {
            WriteBool(false);
        }
    }

    public void WriteOptionClass<T>(T? value, Action<BinaryPayloadWriter, T> writeSome) where T : class
    {
        if (value is not null)
        {
            WriteBool(true);
            writeSome(this, value);
        }
        else
        {
            WriteBool(false);
        }
    }

    public void WriteArray<T>(IReadOnlyList<T> items, Action<BinaryPayloadWriter, T> writeElem)
    {
        WriteU32(checked((uint)items.Count));
        for (int i = 0; i < items.Count; i++)
        {
            writeElem(this, items[i]);
        }
    }

    public void WriteBytesArray(IReadOnlyList<byte[]> items) => WriteArray(items, static (w, x) => w.WriteBytes(x));

    public void WriteStringArray(IReadOnlyList<string> items) => WriteArray(items, static (w, x) => w.WriteString(x));

    public void WriteI32Array(IReadOnlyList<int> items) => WriteArray(items, static (w, x) => w.WriteI32(x));

    public byte[] ToArray() => _stream.ToArray();
}
