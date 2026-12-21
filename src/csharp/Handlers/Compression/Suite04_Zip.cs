using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 04 (Zip): ZipArchive / ZipFile / LegacyJapaneseDual 検証用ハンドラです。
/// </summary>
public sealed partial class Suite04_Zip : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly uint[] Crc32Table = BuildCrc32Table();

    public void Register(HandlerRegistry registry)
    {
        registry.Register("Compression.Zip.Create", HandleZipCreate);
        registry.Register("Compression.Zip.Inspect", HandleZipInspect);
        registry.Register("Compression.Zip.VerifyLegacyDual", HandleVerifyLegacyDual);
        registry.Register("Compression.Zip.DirectoryRoundTrip", HandleDirectoryRoundTrip);
        registry.Register("Compression.Zip.InspectDefaultEncoding", HandleInspectDefaultEncoding);
        registry.Register("Compression.Zip.ExtractToTemp", HandleExtractToTemp);
    }

    private static CompressionLevel DecodeLevel(byte tag) => tag switch
    {
        0 => CompressionLevel.NoCompression,
        1 => CompressionLevel.Fastest,
        2 => CompressionLevel.Optimal,
        3 => CompressionLevel.SmallestSize,
        _ => throw new RpcProtocolException($"未知の圧縮レベルタグです: {tag}"),
    };

    private static RpcOutcome HandleZipCreate(BinaryPayloadReader reader)
    {
        byte textEncMode = reader.ReadU8();
        string archiveComment = reader.ReadString();
        uint entryCount = reader.ReadU32();
        var specs = new List<(string Name, byte[] Data, byte Method, byte LevelTag, DateTimeOffset? Mtime, string Comment)>(checked((int)entryCount));
        for (uint i = 0; i < entryCount; i++)
        {
            string name = reader.ReadString();
            byte[] data = reader.ReadBytes();
            byte method = reader.ReadU8();
            byte levelTag = reader.ReadU8();
            DateTimeOffset? mtime = reader.ReadOption(r =>
            {
                long unixSecs = r.ReadI64();
                return DateTimeOffset.FromUnixTimeSeconds(unixSecs);
            });
            string comment = reader.ReadString();
            specs.Add((name, data, method, levelTag, mtime, comment));
        }
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding? entryNameEncoding = textEncMode switch
            {
                0 => null,
                1 => Encoding.GetEncoding(932),
                _ => throw new InvalidOperationException($"未対応の ZIP 文字コードモードです: {textEncMode}"),
            };

            using var output = new MemoryStream();
            using (var archive = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true, entryNameEncoding))
            {
                if (!string.IsNullOrEmpty(archiveComment))
                {
                    archive.Comment = archiveComment;
                }
                foreach (var spec in specs)
                {
                    if (spec.Name.EndsWith('/'))
                    {
                        ZipArchiveEntry dirEntry = archive.CreateEntry(spec.Name, CompressionLevel.NoCompression);
                        if (spec.Mtime.HasValue)
                        {
                            dirEntry.LastWriteTime = spec.Mtime.Value;
                        }
                        if (!string.IsNullOrEmpty(spec.Comment))
                        {
                            dirEntry.Comment = spec.Comment;
                        }
                        continue;
                    }

                    CompressionLevel level = spec.Method == 0 ? CompressionLevel.NoCompression : DecodeLevel(spec.LevelTag);
                    ZipArchiveEntry entry = archive.CreateEntry(spec.Name, level);
                    if (spec.Mtime.HasValue)
                    {
                        entry.LastWriteTime = spec.Mtime.Value;
                    }
                    if (!string.IsNullOrEmpty(spec.Comment))
                    {
                        entry.Comment = spec.Comment;
                    }
                    using Stream entryStream = entry.Open();
                    if (spec.Data.Length > 0)
                    {
                        entryStream.Write(spec.Data, 0, spec.Data.Length);
                    }
                }
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output.ToArray()));
        });
    }

    private static RpcOutcome HandleZipInspect(BinaryPayloadReader reader)
    {
        bool digestMode = reader.ReadBool();
        bool includeComment = reader.ReadBool();
        bool includeMtime = reader.ReadBool();
        byte[] zipBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(zipBytes, writable: false);
            using var archive = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);

            if (digestMode)
            {
                ulong nameHash = 14695981039346656037UL;
                ulong dataHash = 14695981039346656037UL;
                uint count = checked((uint)archive.Entries.Count);
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    byte[] nb = StrictUtf8.GetBytes(entry.FullName);
                    nameHash = MixFnv1a(nameHash, nb);
                    using Stream s = entry.Open();
                    byte[] content = Suite01_DeflateZLib.ReadAllChunked(s, 0);
                    dataHash = MixFnv1a(dataHash, content);
                }
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU32(count);
                    w.WriteU64(nameHash);
                    w.WriteU64(dataHash);
                });
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)archive.Entries.Count));
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    bool isDir = entry.FullName.EndsWith('/');
                    byte[] content;
                    using (Stream s = entry.Open())
                    {
                        content = Suite01_DeflateZLib.ReadAllChunked(s, 0);
                    }
                    uint crc = ComputeCrc32(content);
                    w.WriteString(entry.FullName);
                    w.WriteBool(isDir);
                    w.WriteU64(checked((ulong)content.Length));
                    w.WriteU32(crc);
                    if (includeMtime)
                    {
                        DateTime wall = entry.LastWriteTime.DateTime;
                        w.WriteI32(wall.Year);
                        w.WriteU8(checked((byte)wall.Month));
                        w.WriteU8(checked((byte)wall.Day));
                        w.WriteU8(checked((byte)wall.Hour));
                        w.WriteU8(checked((byte)wall.Minute));
                        w.WriteU8(checked((byte)wall.Second));
                    }
                    if (includeComment)
                    {
                        w.WriteString(entry.Comment);
                    }
                    w.WriteBytes(content);
                }
            });
        });
    }

    private static RpcOutcome HandleVerifyLegacyDual(BinaryPayloadReader reader)
    {
        byte[] zipBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Encoding cp932 = Encoding.GetEncoding(932);
            var cp932Names = new List<string>();
            var contents = new List<byte[]>();

            using (var input = new MemoryStream(zipBytes, writable: false))
            using (var archive = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true, cp932))
            {
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    cp932Names.Add(entry.FullName);
                    using Stream s = entry.Open();
                    contents.Add(Suite01_DeflateZLib.ReadAllChunked(s, 0));
                }
            }

            (bool allBit11Off, bool allX7075Valid, List<string> x7075Names) = InspectCentralDirUnicodeFields(zipBytes);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(allBit11Off);
                w.WriteBool(allX7075Valid);
                w.WriteStringArray(x7075Names);
                w.WriteStringArray(cp932Names);
                w.WriteBytesArray(contents);
            });
        });
    }

    private static (bool AllBit11Off, bool AllX7075Valid, List<string> Utf8Names) InspectCentralDirUnicodeFields(byte[] zipBytes)
    {
        int eocdPos = FindEocdOffset(zipBytes);
        if (eocdPos < 0 || eocdPos + 22 > zipBytes.Length)
        {
            throw new InvalidDataException("EOCD が見つかりません");
        }

        ushort totalEntries = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(eocdPos + 10, 2));
        uint cdOffset = BinaryPrimitives.ReadUInt32LittleEndian(zipBytes.AsSpan(eocdPos + 16, 4));
        int pos = checked((int)cdOffset);

        bool allBit11Off = true;
        bool allX7075Valid = true;
        var utf8Names = new List<string>(totalEntries);

        for (int i = 0; i < totalEntries; i++)
        {
            if (pos + 46 > zipBytes.Length || BinaryPrimitives.ReadUInt32LittleEndian(zipBytes.AsSpan(pos, 4)) != 0x02014B50u)
            {
                throw new InvalidDataException("Central Directory ヘッダが不正です");
            }

            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(pos + 8, 2));
            ushort nameLen = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(pos + 28, 2));
            ushort extraLen = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(pos + 30, 2));
            ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(pos + 32, 2));

            int nameStart = pos + 46;
            int extraStart = nameStart + nameLen;
            int nextPos = extraStart + extraLen + commentLen;
            if (nextPos > zipBytes.Length)
            {
                throw new InvalidDataException("Central Directory エントリがファイル終端を超過しています");
            }

            if ((flags & 0x0800) != 0)
            {
                allBit11Off = false;
            }

            ReadOnlySpan<byte> rawName = zipBytes.AsSpan(nameStart, nameLen);
            uint rawNameCrc = ComputeCrc32(rawName);
            ReadOnlySpan<byte> extra = zipBytes.AsSpan(extraStart, extraLen);
            string? foundUnicode = TryParseInfoZip7075(extra, rawNameCrc);
            if (foundUnicode is null)
            {
                allX7075Valid = false;
                utf8Names.Add(string.Empty);
            }
            else
            {
                utf8Names.Add(foundUnicode);
            }

            pos = nextPos;
        }

        return (allBit11Off, allX7075Valid, utf8Names);
    }

    private static string? TryParseInfoZip7075(ReadOnlySpan<byte> extra, uint expectedNameCrc)
    {
        int offset = 0;
        while (offset + 4 <= extra.Length)
        {
            ushort headerId = BinaryPrimitives.ReadUInt16LittleEndian(extra.Slice(offset, 2));
            ushort dataSize = BinaryPrimitives.ReadUInt16LittleEndian(extra.Slice(offset + 2, 2));
            int dataStart = offset + 4;
            if (dataStart + dataSize > extra.Length)
            {
                return null;
            }

            if (headerId == 0x7075 && dataSize >= 5)
            {
                ReadOnlySpan<byte> field = extra.Slice(dataStart, dataSize);
                byte version = field[0];
                uint recordedCrc = BinaryPrimitives.ReadUInt32LittleEndian(field.Slice(1, 4));
                if (version != 1 || recordedCrc != expectedNameCrc)
                {
                    return null;
                }
                return StrictUtf8.GetString(field.Slice(5));
            }
            offset = dataStart + dataSize;
        }
        return null;
    }

    private static int FindEocdOffset(byte[] data)
    {
        int minOffset = Math.Max(0, data.Length - 65557);
        for (int i = data.Length - 22; i >= minOffset; i--)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(i, 4)) == 0x06054B50u)
            {
                ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(i + 20, 2));
                if (i + 22 + commentLen == data.Length)
                {
                    return i;
                }
            }
        }
        return -1;
    }

    internal static uint ComputeCrc32(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFF_FFFFu;
        for (int i = 0; i < data.Length; i++)
        {
            crc = Crc32Table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        }
        return crc ^ 0xFFFF_FFFFu;
    }

    private static uint[] BuildCrc32Table()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int bit = 0; bit < 8; bit++)
            {
                c = (c & 1u) != 0 ? (0xEDB8_8320u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
        return table;
    }

    internal static ulong MixFnv1a(ulong hash, ReadOnlySpan<byte> data)
    {
        for (int i = 0; i < data.Length; i++)
        {
            hash ^= data[i];
            hash *= 1099511628211UL;
        }
        return hash;
    }
}
