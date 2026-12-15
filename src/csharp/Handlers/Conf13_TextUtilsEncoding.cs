using System.IO.Enumeration;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// conf-13: System.Text（GlobMatch / Encoding / EncodingReader / EncodingWriter）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf13_TextUtilsEncoding : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Text.GlobMatch.GlobMatch", HandleGlobMatch);
        registry.Register("System.Text.Encoding.Metadata", HandleEncodingMetadata);
        registry.Register("System.Text.Encoding.EncodeStrict", HandleEncodeStrict);
        registry.Register("System.Text.Encoding.DecodeStrict", HandleDecodeStrict);
        registry.Register("System.Text.Encoding.DecodeKeepBom", HandleDecodeKeepBom);
        registry.Register("System.Text.Encoding.EncodeLossy", HandleEncodeLossy);
        registry.Register("System.Text.Encoding.DecodeLossy", HandleDecodeLossy);
        registry.Register("System.Text.Encoding.EncodeReplace", HandleEncodeReplace);
        registry.Register("System.Text.Encoding.DecodeReplace", HandleDecodeReplace);
        registry.Register("System.Text.EncodingReader.ReadChunked", HandleReaderReadChunked);
        registry.Register("System.Text.EncodingWriter.WriteChunked", HandleWriterWriteChunked);
    }

    private static RpcOutcome HandleGlobMatch(BinaryPayloadReader reader)
    {
        bool ignoreCase = reader.ReadBool();
        string pattern = reader.ReadString();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            bool matched = FileSystemName.MatchesSimpleExpression(pattern.AsSpan(), text.AsSpan(), ignoreCase);
            return RpcOutcome.Ok(w => w.WriteBool(matched));
        });
    }

    private static RpcOutcome HandleEncodingMetadata(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: true);
            string webName = enc.WebName;
            uint codePage = checked((uint)enc.CodePage);
            byte[] preamble = enc.GetPreamble();
            bool isSingleByte = enc.IsSingleByte;
            bool isEbcdic = false;

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(webName);
                w.WriteOption<uint>(codePage, static (pw, v) => pw.WriteU32(v));
                w.WriteBytes(preamble);
                w.WriteBool(isSingleByte);
                w.WriteBool(isEbcdic);
            });
        });
    }

    private static RpcOutcome HandleEncodeStrict(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: true);
            byte[] bytes = enc.GetBytes(text);
            return RpcOutcome.Ok(w => w.WriteBytes(bytes));
        });
    }

    private static RpcOutcome HandleDecodeStrict(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: true);
            string text = enc.GetString(raw);
            return RpcOutcome.Ok(w => w.WriteString(text));
        });
    }

    private static RpcOutcome HandleDecodeKeepBom(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: true);
            string text = enc.GetString(raw);
            return RpcOutcome.Ok(w => w.WriteString(text));
        });
    }

    private static RpcOutcome HandleEncodeLossy(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: false);
            byte[] bytes = enc.GetBytes(text);
            return RpcOutcome.Ok(w => w.WriteBytes(bytes));
        });
    }

    private static RpcOutcome HandleDecodeLossy(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: false);
            string text = enc.GetString(raw);
            return RpcOutcome.Ok(w => w.WriteString(text));
        });
    }

    private static RpcOutcome HandleEncodeReplace(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        string text = reader.ReadString();
        string replacement = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncodingWithFallback(
                encId,
                new EncoderReplacementFallback(replacement),
                DecoderFallback.ExceptionFallback);
            byte[] bytes = enc.GetBytes(text);
            return RpcOutcome.Ok(w => w.WriteBytes(bytes));
        });
    }

    private static RpcOutcome HandleDecodeReplace(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        byte[] raw = reader.ReadBytes();
        string replacement = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncodingWithFallback(
                encId,
                EncoderFallback.ExceptionFallback,
                new DecoderReplacementFallback(replacement));
            string text = enc.GetString(raw);
            return RpcOutcome.Ok(w => w.WriteString(text));
        });
    }

    private static byte[] GetExpectedBom(byte encId) => encId switch
    {
        0 or 1 => [0xEF, 0xBB, 0xBF],
        2 => [0xFF, 0xFE],
        3 => [0xFE, 0xFF],
        4 => [0xFF, 0xFE, 0x00, 0x00],
        5 => [0x00, 0x00, 0xFE, 0xFF],
        _ => []
    };

    private static RpcOutcome HandleReaderReadChunked(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        byte chunkSize = reader.ReadU8();
        byte _readBufSize = reader.ReadU8();
        bool lossy = reader.ReadBool();
        bool stripBom = reader.ReadBool();
        byte _glyphStyle = reader.ReadU8();
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: !lossy);
            int step = chunkSize == 0 ? Math.Max(1, raw.Length) : chunkSize;
            using var stream = new ChunkedMemoryStream(raw, step);
            byte[] expectedBom = stripBom ? GetExpectedBom(encId) : [];
            Decoder decoder = enc.GetDecoder();

            var sb = new StringBuilder();
            byte[] inBuf = new byte[64];
            char[] charBuf = new char[enc.GetMaxCharCount(inBuf.Length + 8)];
            var bomBuf = new List<byte>(4);
            bool bomResolved = expectedBom.Length == 0;

            void DecodeSegment(byte[] src, int offset, int count, bool flush)
            {
                if (count == 0 && !flush)
                {
                    return;
                }
                int needed = decoder.GetCharCount(src, offset, count, flush);
                if (needed > charBuf.Length)
                {
                    charBuf = new char[needed];
                }
                int written = decoder.GetChars(src, offset, count, charBuf, 0, flush);
                if (written > 0)
                {
                    sb.Append(charBuf, 0, written);
                }
            }

            while (true)
            {
                int n = stream.Read(inBuf, 0, inBuf.Length);
                if (n == 0)
                {
                    break;
                }

                int idx = 0;
                while (!bomResolved && idx < n)
                {
                    byte b = inBuf[idx];
                    if (b == expectedBom[bomBuf.Count])
                    {
                        bomBuf.Add(b);
                        idx++;
                        if (bomBuf.Count == expectedBom.Length)
                        {
                            bomBuf.Clear();
                            bomResolved = true;
                        }
                    }
                    else
                    {
                        if (bomBuf.Count > 0)
                        {
                            byte[] pending = bomBuf.ToArray();
                            bomBuf.Clear();
                            DecodeSegment(pending, 0, pending.Length, flush: false);
                        }
                        bomResolved = true;
                    }
                }

                if (bomResolved && idx < n)
                {
                    DecodeSegment(inBuf, idx, n - idx, flush: false);
                }
            }

            if (!bomResolved && bomBuf.Count > 0)
            {
                byte[] pending = bomBuf.ToArray();
                bomBuf.Clear();
                DecodeSegment(pending, 0, pending.Length, flush: false);
            }
            DecodeSegment([], 0, 0, flush: true);

            string result = sb.ToString();
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(result);
                w.WriteU8(encId);
            });
        });
    }

    private static RpcOutcome HandleWriterWriteChunked(BinaryPayloadReader reader)
    {
        byte encId = reader.ReadU8();
        bool lossy = reader.ReadBool();
        bool _acceptCompat = reader.ReadBool();
        bool _useWriteStr = reader.ReadBool();
        bool flushShiftMid = reader.ReadBool();
        byte[][] chunks = reader.ReadBytesArray();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding enc = ResolveEncoding(encId, strict: !lossy);
            using var ms = new MemoryStream();
            using (var sw = new StreamWriter(ms, enc, bufferSize: 128, leaveOpen: true))
            {
                var utf8Decoder = lossy
                    ? new UTF8Encoding(false, false).GetDecoder()
                    : StrictUtf8.GetDecoder();
                char[] charBuf = new char[4096];

                for (int i = 0; i < chunks.Length; i++)
                {
                    byte[] chunk = chunks[i];
                    bool isLast = i == chunks.Length - 1;
                    int required = utf8Decoder.GetCharCount(chunk, 0, chunk.Length, flush: isLast);
                    if (required > charBuf.Length)
                    {
                        charBuf = new char[required];
                    }
                    int charsWritten = utf8Decoder.GetChars(chunk, 0, chunk.Length, charBuf, 0, flush: isLast);
                    if (charsWritten > 0)
                    {
                        sw.Write(charBuf, 0, charsWritten);
                    }
                    if (flushShiftMid && i == chunks.Length / 2)
                    {
                        sw.Flush();
                    }
                }
                sw.Flush();
            }

            byte[] output = ms.ToArray();
            return RpcOutcome.Ok(w => w.WriteBytes(output));
        });
    }

    private static Encoding ResolveEncoding(byte encId, bool strict)
    {
        EncoderFallback encFb = strict ? EncoderFallback.ExceptionFallback : new EncoderReplacementFallback("?");
        DecoderFallback decFb = strict ? DecoderFallback.ExceptionFallback : new DecoderReplacementFallback("\uFFFD");
        return ResolveEncodingWithFallback(encId, encFb, decFb);
    }

    private static Encoding ResolveEncodingWithFallback(byte encId, EncoderFallback encFb, DecoderFallback decFb)
    {
        Encoding CloneWithFallback(Encoding baseEnc)
        {
            var cloned = (Encoding)baseEnc.Clone();
            cloned.EncoderFallback = encFb;
            cloned.DecoderFallback = decFb;
            return cloned;
        }

        return encId switch
        {
            0 => CloneWithFallback(new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)),
            1 => CloneWithFallback(new UTF8Encoding(encoderShouldEmitUTF8Identifier: true)),
            2 => CloneWithFallback(new UnicodeEncoding(bigEndian: false, byteOrderMark: false)),
            3 => CloneWithFallback(new UnicodeEncoding(bigEndian: true, byteOrderMark: false)),
            4 => CloneWithFallback(new UTF32Encoding(bigEndian: false, byteOrderMark: false)),
            5 => CloneWithFallback(new UTF32Encoding(bigEndian: true, byteOrderMark: false)),
            6 => Encoding.GetEncoding(20127, encFb, decFb),
            7 => Encoding.GetEncoding(28591, encFb, decFb),
            8 => Encoding.GetEncoding(932, encFb, decFb),
            9 => Encoding.GetEncoding(51932, encFb, decFb),
            10 => Encoding.GetEncoding(50220, encFb, decFb),
            11 => GetEbcdicEncoding(50930, 930, encFb, decFb),
            12 => GetEbcdicEncoding(50939, 939, encFb, decFb),
            _ => throw new ArgumentOutOfRangeException(nameof(encId), $"未知の Encoding ID です: {encId}")
        };
    }

    private static Encoding GetEbcdicEncoding(int primaryCp, int fallbackCp, EncoderFallback encFb, DecoderFallback decFb)
    {
        try
        {
            return Encoding.GetEncoding(primaryCp, encFb, decFb);
        }
        catch (NotSupportedException)
        {
            return Encoding.GetEncoding(fallbackCp, encFb, decFb);
        }
    }

    private sealed class ChunkedMemoryStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _maxChunk;
        private int _pos;

        public ChunkedMemoryStream(byte[] data, int maxChunk)
        {
            _data = data;
            _maxChunk = Math.Max(1, maxChunk);
            _pos = 0;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position
        {
            get => _pos;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            if (_pos >= _data.Length || buffer.IsEmpty)
            {
                return 0;
            }

            int remaining = _data.Length - _pos;
            int n = Math.Min(buffer.Length, Math.Min(_maxChunk, remaining));
            _data.AsSpan(_pos, n).CopyTo(buffer);
            _pos += n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
