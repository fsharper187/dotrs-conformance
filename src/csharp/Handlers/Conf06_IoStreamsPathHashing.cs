using System.Buffers.Binary;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-06（System.IO 前半：ストリーム・パス ＆ System.IO.Hashing）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf06_IoStreamsPathHashing : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public void Register(HandlerRegistry registry)
    {
        // Cursor (MemoryStream)
        registry.Register("System.IO.Cursor.WriteSeekOverwriteRead", HandleCursorWriteSeekOverwriteRead);
        registry.Register("System.IO.Cursor.WritePastEndZeroFill", HandleCursorWritePastEndZeroFill);
        registry.Register("System.IO.Cursor.SeekNegativeError", HandleCursorSeekNegativeError);
        registry.Register("System.IO.Cursor.ReadExactAndUtf8", HandleCursorReadExactAndUtf8);
        registry.Register("System.IO.Cursor.BufReadLines", HandleCursorBufReadLines);
        registry.Register("System.IO.Cursor.AsyncReadWrite", HandleCursorAsyncReadWrite);

        // SliceCursor (BinaryPrimitives)
        registry.Register("System.IO.SliceCursor.ReadPrimitivesLe", HandleSliceCursorReadPrimitivesLe);
        registry.Register("System.IO.SliceCursor.ReadPrimitivesBe", HandleSliceCursorReadPrimitivesBe);
        registry.Register("System.IO.SliceCursor.ShortReadError", HandleSliceCursorShortReadError);

        // BufReader (BufferedStream / StreamReader)
        registry.Register("System.IO.BufReader.ChunkedReadAndSeek", HandleBufReaderChunkedReadAndSeek);
        registry.Register("System.IO.BufReader.ZeroCapacityClamp", HandleBufReaderZeroCapacityClamp);
        registry.Register("System.IO.BufReader.SeekNegativeError", HandleBufReaderSeekNegativeError);
        registry.Register("System.IO.BufReader.ReadLinesAndInvalidUtf8", HandleBufReaderReadLinesAndInvalidUtf8);

        // BufWriter (BufferedStream)
        registry.Register("System.IO.BufWriter.BufferedWriteAndBypass", HandleBufWriterBufferedWriteAndBypass);
        registry.Register("System.IO.BufWriter.ZeroCapacityClamp", HandleBufWriterZeroCapacityClamp);

        // StreamCopy
        registry.Register("System.IO.StreamCopy.CopySync", HandleStreamCopySync);
        registry.Register("System.IO.StreamCopy.CopyAsync", HandleStreamCopyAsync);

        // Path / MAIN_SEPARATOR
        registry.Register("System.IO.Path.MainSeparator", HandlePathMainSeparator);
        registry.Register("System.IO.Path.FileNameExact", HandlePathFileName);
        registry.Register("System.IO.Path.FileNameTrailingSep", HandlePathFileName);
        registry.Register("System.IO.Path.StemAndExtension", HandlePathStemAndExtension);
        registry.Register("System.IO.Path.IsAbsolute", HandlePathIsAbsolute);
        registry.Register("System.IO.Path.StartsWithEndsWith", HandlePathStartsWithEndsWith);
        registry.Register("System.IO.Path.Join", HandlePathJoin);
        registry.Register("System.IO.Path.WithExtension", HandlePathWithExtension);
        registry.Register("System.IO.Path.RelativeTo", HandlePathRelativeTo);
        registry.Register("System.IO.Path.Normalize", HandlePathNormalize);
    }

    private static RpcOutcome HandleCursorWriteSeekOverwriteRead(BinaryPayloadReader reader)
    {
        byte[] initial = reader.ReadBytes();
        long startPos = checked((long)reader.ReadU64());
        byte[] patch1 = reader.ReadBytes();
        long endOffset = reader.ReadI64();
        byte[] patch2 = reader.ReadBytes();
        long curOffset = reader.ReadI64();
        byte[] patch3 = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            ms.Write(initial, 0, initial.Length);
            long p1 = ms.Seek(startPos, SeekOrigin.Begin);
            ms.Write(patch1, 0, patch1.Length);
            long p2 = ms.Seek(endOffset, SeekOrigin.End);
            ms.Write(patch2, 0, patch2.Length);
            long p3 = ms.Seek(curOffset, SeekOrigin.Current);
            ms.Write(patch3, 0, patch3.Length);
            ms.Flush();

            ms.Seek(0, SeekOrigin.Begin);
            byte[] full = new byte[ms.Length];
            ms.ReadExactly(full);

            return RpcOutcome.Ok(w =>
            {
                w.WriteU64(checked((ulong)p1));
                w.WriteU64(checked((ulong)p2));
                w.WriteU64(checked((ulong)p3));
                w.WriteBytes(full);
            });
        });
    }

    private static RpcOutcome HandleCursorWritePastEndZeroFill(BinaryPayloadReader reader)
    {
        byte[] initial = reader.ReadBytes();
        ulong gapPos = reader.ReadU64();
        byte[] tail = reader.ReadBytes();
        ulong readPos = reader.ReadU64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            ms.Write(initial, 0, initial.Length);
            ms.Position = checked((long)gapPos);
            ms.Write(tail, 0, tail.Length);

            ms.Position = checked((long)readPos);
            byte[] probe = new byte[8];
            int n = ms.Read(probe, 0, probe.Length);

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)n));
                w.WriteBytes(ms.ToArray());
            });
        });
    }

    private static RpcOutcome HandleCursorSeekNegativeError(BinaryPayloadReader reader)
    {
        byte[] initial = reader.ReadBytes();
        byte originKind = reader.ReadU8();
        long offset = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            ms.Write(initial, 0, initial.Length);
            SeekOrigin origin = originKind switch
            {
                0 => SeekOrigin.Begin,
                1 => SeekOrigin.Current,
                2 => SeekOrigin.End,
                _ => throw new ArgumentOutOfRangeException(nameof(originKind))
            };
            long pos = ms.Seek(offset, origin);
            return RpcOutcome.Ok(w => w.WriteU64(checked((ulong)pos)));
        });
    }

    private static RpcOutcome HandleCursorReadExactAndUtf8(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        uint exactLen = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            byte[] exactBuf = new byte[exactLen];
            ms.ReadExactly(exactBuf);

            using var sr = new StreamReader(ms, StrictUtf8, detectEncodingFromByteOrderMarks: false, bufferSize: 256, leaveOpen: true);
            string rest = sr.ReadToEnd();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(exactBuf);
                w.WriteString(rest);
            });
        });
    }

    private static RpcOutcome HandleCursorBufReadLines(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            using var sr = new StreamReader(ms, StrictUtf8, detectEncodingFromByteOrderMarks: false, bufferSize: 256, leaveOpen: true);
            var lines = new List<string>();
            while (sr.ReadLine() is { } line)
            {
                lines.Add(line);
            }

            return RpcOutcome.Ok(w => w.WriteStringArray(lines));
        });
    }

    private static RpcOutcome HandleCursorAsyncReadWrite(BinaryPayloadReader reader)
    {
        byte[] chunk1 = reader.ReadBytes();
        byte[] chunk2 = reader.ReadBytes();
        ulong seekPos = reader.ReadU64();
        byte[] patch = reader.ReadBytes();
        uint exactLen = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            ms.WriteAsync(chunk1).AsTask().GetAwaiter().GetResult();
            ms.WriteAsync(chunk2).AsTask().GetAwaiter().GetResult();
            ms.FlushAsync().GetAwaiter().GetResult();
            ms.Seek(checked((long)seekPos), SeekOrigin.Begin);
            ms.WriteAsync(patch).AsTask().GetAwaiter().GetResult();
            ms.Seek(0, SeekOrigin.Begin);

            byte[] head = new byte[exactLen];
            ms.ReadExactlyAsync(head).AsTask().GetAwaiter().GetResult();

            using var restMs = new MemoryStream();
            ms.CopyToAsync(restMs).GetAwaiter().GetResult();
            string restText = StrictUtf8.GetString(restMs.ToArray());

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(head);
                w.WriteString(restText);
            });
        });
    }

    private static RpcOutcome HandleSliceCursorReadPrimitivesLe(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            ReadOnlySpan<byte> span = data;
            int pos = 0;

            byte u8Val = ReadSpan(span, ref pos, 1)[0];
            sbyte i8Val = unchecked((sbyte)ReadSpan(span, ref pos, 1)[0]);
            ushort u16Val = BinaryPrimitives.ReadUInt16LittleEndian(ReadSpan(span, ref pos, 2));
            short i16Val = BinaryPrimitives.ReadInt16LittleEndian(ReadSpan(span, ref pos, 2));
            uint u32Val = BinaryPrimitives.ReadUInt32LittleEndian(ReadSpan(span, ref pos, 4));
            int i32Val = BinaryPrimitives.ReadInt32LittleEndian(ReadSpan(span, ref pos, 4));
            ulong u64Val = BinaryPrimitives.ReadUInt64LittleEndian(ReadSpan(span, ref pos, 8));
            long i64Val = BinaryPrimitives.ReadInt64LittleEndian(ReadSpan(span, ref pos, 8));
            UInt128 u128Val = BinaryPrimitives.ReadUInt128LittleEndian(ReadSpan(span, ref pos, 16));
            Int128 i128Val = BinaryPrimitives.ReadInt128LittleEndian(ReadSpan(span, ref pos, 16));
            float f32Val = BinaryPrimitives.ReadSingleLittleEndian(ReadSpan(span, ref pos, 4));
            double f64Val = BinaryPrimitives.ReadDoubleLittleEndian(ReadSpan(span, ref pos, 8));

            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(u8Val);
                w.WriteU8(unchecked((byte)i8Val));
                w.WriteU16(u16Val);
                w.WriteU16(unchecked((ushort)i16Val));
                w.WriteU32(u32Val);
                w.WriteI32(i32Val);
                w.WriteU64(u64Val);
                w.WriteI64(i64Val);
                w.WriteU128(u128Val);
                w.WriteI128(i128Val);
                w.WriteF32(f32Val);
                w.WriteF64(f64Val);
            });
        });
    }

    private static RpcOutcome HandleSliceCursorReadPrimitivesBe(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            ReadOnlySpan<byte> span = data;
            int pos = 0;

            ushort u16Val = BinaryPrimitives.ReadUInt16BigEndian(ReadSpan(span, ref pos, 2));
            short i16Val = BinaryPrimitives.ReadInt16BigEndian(ReadSpan(span, ref pos, 2));
            uint u32Val = BinaryPrimitives.ReadUInt32BigEndian(ReadSpan(span, ref pos, 4));
            int i32Val = BinaryPrimitives.ReadInt32BigEndian(ReadSpan(span, ref pos, 4));
            ulong u64Val = BinaryPrimitives.ReadUInt64BigEndian(ReadSpan(span, ref pos, 8));
            long i64Val = BinaryPrimitives.ReadInt64BigEndian(ReadSpan(span, ref pos, 8));
            UInt128 u128Val = BinaryPrimitives.ReadUInt128BigEndian(ReadSpan(span, ref pos, 16));
            Int128 i128Val = BinaryPrimitives.ReadInt128BigEndian(ReadSpan(span, ref pos, 16));
            float f32Val = BinaryPrimitives.ReadSingleBigEndian(ReadSpan(span, ref pos, 4));
            double f64Val = BinaryPrimitives.ReadDoubleBigEndian(ReadSpan(span, ref pos, 8));

            return RpcOutcome.Ok(w =>
            {
                w.WriteU16(u16Val);
                w.WriteU16(unchecked((ushort)i16Val));
                w.WriteU32(u32Val);
                w.WriteI32(i32Val);
                w.WriteU64(u64Val);
                w.WriteI64(i64Val);
                w.WriteU128(u128Val);
                w.WriteI128(i128Val);
                w.WriteF32(f32Val);
                w.WriteF64(f64Val);
            });
        });
    }

    private static RpcOutcome HandleSliceCursorShortReadError(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        uint requestBytes = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            byte[] buf = new byte[requestBytes];
            ms.ReadExactly(buf);
            return RpcOutcome.Ok(w => w.WriteBytes(buf));
        });
    }

    private static ReadOnlySpan<byte> ReadSpan(ReadOnlySpan<byte> span, ref int pos, int size)
    {
        if (pos + size > span.Length)
        {
            throw new EndOfStreamException("SliceCursor 読み取り中に終端へ到達しました");
        }
        ReadOnlySpan<byte> slice = span.Slice(pos, size);
        pos += size;
        return slice;
    }

    private static RpcOutcome HandleBufReaderChunkedReadAndSeek(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        uint bufCap = reader.ReadU32();
        uint firstReadLen = reader.ReadU32();
        long seekDelta = reader.ReadI64();
        uint secondReadLen = reader.ReadU32();
        long seekEndOffset = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            using var bs = new BufferedStream(ms, checked((int)bufCap));

            byte[] b1 = new byte[firstReadLen];
            bs.ReadExactly(b1);

            long p1 = bs.Seek(seekDelta, SeekOrigin.Current);

            byte[] b2 = new byte[secondReadLen];
            bs.ReadExactly(b2);

            long p2 = bs.Seek(seekEndOffset, SeekOrigin.End);

            using var tailMs = new MemoryStream();
            bs.CopyTo(tailMs);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(b1);
                w.WriteU64(checked((ulong)p1));
                w.WriteBytes(b2);
                w.WriteU64(checked((ulong)p2));
                w.WriteBytes(tailMs.ToArray());
            });
        });
    }

    private static RpcOutcome HandleBufReaderZeroCapacityClamp(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            using var bs = new BufferedStream(ms, 0);
            byte[] all = new byte[data.Length];
            bs.ReadExactly(all);
            return RpcOutcome.Ok(w => w.WriteBytes(all));
        });
    }

    private static RpcOutcome HandleBufReaderSeekNegativeError(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        uint bufCap = reader.ReadU32();
        long seekDelta = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            using var bs = new BufferedStream(ms, checked((int)bufCap));
            byte[] probe = new byte[Math.Min(2, data.Length)];
            _ = bs.Read(probe, 0, probe.Length);
            long pos = bs.Seek(seekDelta, SeekOrigin.Current);
            return RpcOutcome.Ok(w => w.WriteU64(checked((ulong)pos)));
        });
    }

    private static RpcOutcome HandleBufReaderReadLinesAndInvalidUtf8(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        uint bufCap = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(data, writable: false);
            using var bs = new BufferedStream(ms, checked((int)bufCap));
            using var sr = new StreamReader(bs, StrictUtf8, detectEncodingFromByteOrderMarks: false, bufferSize: checked((int)bufCap), leaveOpen: true);

            var lines = new List<string>();
            while (sr.ReadLine() is { } line)
            {
                lines.Add(line);
            }

            return RpcOutcome.Ok(w => w.WriteStringArray(lines));
        });
    }

    private static RpcOutcome HandleBufWriterBufferedWriteAndBypass(BinaryPayloadReader reader)
    {
        uint bufCap = reader.ReadU32();
        byte[][] chunks = reader.ReadBytesArray();
        ulong seekPos = reader.ReadU64();
        byte[] patch = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            using var bw = new BufferedStream(ms, checked((int)bufCap));

            for (int i = 0; i < chunks.Length; i++)
            {
                bw.Write(chunks[i], 0, chunks[i].Length);
            }

            bw.Seek(checked((long)seekPos), SeekOrigin.Begin);
            bw.Write(patch, 0, patch.Length);
            bw.Flush();

            return RpcOutcome.Ok(w => w.WriteBytes(ms.ToArray()));
        });
    }

    private static RpcOutcome HandleBufWriterZeroCapacityClamp(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            using var bw = new BufferedStream(ms, 0);
            bw.Write(data, 0, data.Length);
            bw.Flush();
            return RpcOutcome.Ok(w => w.WriteBytes(ms.ToArray()));
        });
    }

    private static RpcOutcome HandleStreamCopySync(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var src = new MemoryStream(data, writable: false);
            using var dst = new MemoryStream();
            src.CopyTo(dst);
            ulong copied = checked((ulong)src.Position);
            byte[] outBytes = dst.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU64(copied);
                w.WriteBytes(outBytes);
            });
        });
    }

    private static RpcOutcome HandleStreamCopyAsync(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var src = new MemoryStream(data, writable: false);
            using var dst = new MemoryStream();
            src.CopyToAsync(dst).GetAwaiter().GetResult();
            ulong copied = checked((ulong)src.Position);
            byte[] outBytes = dst.ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteU64(copied);
                w.WriteBytes(outBytes);
            });
        });
    }

    private static RpcOutcome HandlePathMainSeparator(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return RpcOutcome.Ok(w => w.WriteString(Path.DirectorySeparatorChar.ToString()));
    }

    private static RpcOutcome HandlePathFileName(BinaryPayloadReader reader)
    {
        string path = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string? name = Path.GetFileName(path);
            return RpcOutcome.Ok(w => w.WriteOptionClass(name, static (bw, s) => bw.WriteString(s)));
        });
    }

    private static RpcOutcome HandlePathStemAndExtension(BinaryPayloadReader reader)
    {
        string path = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string? stem = Path.GetFileNameWithoutExtension(path);
            string? ext = Path.GetExtension(path);
            return RpcOutcome.Ok(w =>
            {
                w.WriteOptionClass(stem, static (bw, s) => bw.WriteString(s));
                w.WriteOptionClass(ext, static (bw, s) => bw.WriteString(s));
            });
        });
    }

    private static RpcOutcome HandlePathIsAbsolute(BinaryPayloadReader reader)
    {
        string path = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            bool rooted = Path.IsPathRooted(path);
            bool qualified = Path.IsPathFullyQualified(path);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(rooted);
                w.WriteBool(qualified);
            });
        });
    }

    private static RpcOutcome HandlePathStartsWithEndsWith(BinaryPayloadReader reader)
    {
        string path = reader.ReadString();
        string basePath = reader.ReadString();
        string childPath = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            bool starts = path.StartsWith(basePath, StringComparison.Ordinal);
            bool ends = path.EndsWith(childPath, StringComparison.Ordinal);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(starts);
                w.WriteBool(ends);
            });
        });
    }

    private static RpcOutcome HandlePathJoin(BinaryPayloadReader reader)
    {
        string basePath = reader.ReadString();
        string childPath = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string combined = Path.Combine(basePath, childPath);
            return RpcOutcome.Ok(w => w.WriteString(combined));
        });
    }

    private static RpcOutcome HandlePathWithExtension(BinaryPayloadReader reader)
    {
        string path = reader.ReadString();
        string ext = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string changed = Path.ChangeExtension(path, ext) ?? string.Empty;
            return RpcOutcome.Ok(w => w.WriteString(changed));
        });
    }

    private static RpcOutcome HandlePathRelativeTo(BinaryPayloadReader reader)
    {
        string targetPath = reader.ReadString();
        string basePath = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string rel = Path.GetRelativePath(basePath, targetPath);
            return RpcOutcome.Ok(w => w.WriteOptionClass(rel, static (bw, s) => bw.WriteString(s)));
        });
    }

    private static RpcOutcome HandlePathNormalize(BinaryPayloadReader reader)
    {
        string path = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string full = Path.GetFullPath(path);
            return RpcOutcome.Ok(w => w.WriteString(full));
        });
    }
}
