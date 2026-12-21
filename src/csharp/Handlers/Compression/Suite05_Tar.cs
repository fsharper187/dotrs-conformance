using System.Formats.Tar;
using System.IO.Compression;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 05 (Tar): System.Formats.Tar による .tar / .tar.gz / .tar.zst 相互運用ハンドラです。
/// </summary>
public sealed class Suite05_Tar : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("Formats.Tar.Create", HandleTarCreate);
        registry.Register("Formats.Tar.Inspect", HandleTarInspect);
        registry.Register("Formats.Tar.DirectoryRoundTrip", HandleDirectoryRoundTrip);
        registry.Register("Formats.Tar.ExtractToTemp", HandleExtractToTemp);
    }

    private static RpcOutcome HandleTarCreate(BinaryPayloadReader reader)
    {
        byte formatTag = reader.ReadU8();
        byte wrapTag = reader.ReadU8();
        uint entryCount = reader.ReadU32();
        var specs = new List<(byte TypeTag, string Name, uint Mode, ulong Uid, ulong Gid, long MtimeSecs, uint MtimeNanos, string LinkName, byte[] Data)>(checked((int)entryCount));
        for (uint i = 0; i < entryCount; i++)
        {
            byte typeTag = reader.ReadU8();
            string name = reader.ReadString();
            uint mode = reader.ReadU32();
            ulong uid = reader.ReadU64();
            ulong gid = reader.ReadU64();
            long mtimeSecs = reader.ReadI64();
            uint mtimeNanos = reader.ReadU32();
            string linkName = reader.ReadString();
            byte[] data = reader.ReadBytes();
            specs.Add((typeTag, name, mode, uid, gid, mtimeSecs, mtimeNanos, linkName, data));
        }
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TarEntryFormat format = formatTag switch
            {
                0 => TarEntryFormat.Pax,
                1 => TarEntryFormat.Ustar,
                2 => TarEntryFormat.Gnu,
                _ => throw new InvalidOperationException($"未知の TAR 形式タグです: {formatTag}"),
            };

            using var output = new MemoryStream();
            using (Stream tarDest = WrapWriteStream(output, wrapTag))
            using (var writer = new TarWriter(tarDest, format, leaveOpen: true))
            {
                foreach (var spec in specs)
                {
                    TarEntryType entryType = DecodeEntryType(spec.TypeTag);
                    TarEntry entry = format switch
                    {
                        TarEntryFormat.Ustar => new UstarTarEntry(entryType, spec.Name),
                        TarEntryFormat.Gnu => new GnuTarEntry(entryType, spec.Name),
                        _ => new PaxTarEntry(entryType, spec.Name),
                    };

                    entry.Mode = (UnixFileMode)spec.Mode;
                    entry.Uid = checked((int)spec.Uid);
                    entry.Gid = checked((int)spec.Gid);
                    long ticks = checked(spec.MtimeNanos / 100u);
                    entry.ModificationTime = DateTimeOffset.FromUnixTimeSeconds(spec.MtimeSecs).AddTicks(ticks);

                    if (entryType is TarEntryType.SymbolicLink or TarEntryType.HardLink)
                    {
                        entry.LinkName = spec.LinkName;
                    }
                    else if (entryType == TarEntryType.RegularFile)
                    {
                        entry.DataStream = new MemoryStream(spec.Data, writable: false);
                    }

                    writer.WriteEntry(entry);
                }
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output.ToArray()));
        });
    }

    private static RpcOutcome HandleTarInspect(BinaryPayloadReader reader)
    {
        byte wrapTag = reader.ReadU8();
        bool includeSubsec = reader.ReadBool();
        byte[] archiveBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(archiveBytes, writable: false);
            using Stream tarSrc = WrapReadStream(input, wrapTag);
            using var tarReader = new TarReader(tarSrc, leaveOpen: true);

            var rows = new List<(string Name, byte TypeTag, ulong Length, uint Mode, ulong Uid, ulong Gid, long MtimeSecs, uint MtimeNanos, string LinkName, byte[] Data)>();
            while (tarReader.GetNextEntry(copyData: true) is { } entry)
            {
                byte[] data = Array.Empty<byte>();
                if (entry.EntryType == TarEntryType.RegularFile && entry.DataStream is not null)
                {
                    data = Suite01_DeflateZLib.ReadAllChunked(entry.DataStream, 0);
                }
                DateTimeOffset utc = entry.ModificationTime.ToUniversalTime();
                long mtimeSecs = utc.ToUnixTimeSeconds();
                long ticksInSec = utc.UtcTicks - DateTimeOffset.FromUnixTimeSeconds(mtimeSecs).UtcTicks;
                if (ticksInSec < 0)
                {
                    mtimeSecs--;
                    ticksInSec += TimeSpan.TicksPerSecond;
                }
                uint mtimeNanos = includeSubsec ? checked((uint)(ticksInSec * 100L)) : 0u;
                string normalizedName = entry.Name;
                rows.Add((
                    normalizedName,
                    EncodeEntryType(entry.EntryType),
                    checked((ulong)data.Length),
                    checked((uint)entry.Mode),
                    checked((ulong)Math.Max(0, entry.Uid)),
                    checked((ulong)Math.Max(0, entry.Gid)),
                    mtimeSecs,
                    mtimeNanos,
                    entry.LinkName ?? string.Empty,
                    data
                ));
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)rows.Count));
                foreach (var row in rows)
                {
                    w.WriteString(row.Name);
                    w.WriteU8(row.TypeTag);
                    w.WriteU64(row.Length);
                    w.WriteU32(row.Mode);
                    w.WriteU64(row.Uid);
                    w.WriteU64(row.Gid);
                    w.WriteI64(row.MtimeSecs);
                    w.WriteU32(row.MtimeNanos);
                    w.WriteString(row.LinkName);
                    w.WriteBytes(row.Data);
                }
            });
        });
    }

    private static RpcOutcome HandleDirectoryRoundTrip(BinaryPayloadReader reader)
    {
        byte wrapTag = reader.ReadU8();
        string[] relPaths = reader.ReadStringArray();
        byte[][] payloads = reader.ReadBytesArray();
        bool includeBaseDir = reader.ReadBool();
        reader.EnsureExhausted();

        if (relPaths.Length != payloads.Length)
        {
            return RpcOutcome.Fatal("relPaths と payloads の要素数が一致しません");
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string tempRoot = Directory.CreateTempSubdirectory("dotrs_comp_tar_").FullName;
            try
            {
                string srcDir = Path.Combine(tempRoot, "src_data");
                string dstDir = Path.Combine(tempRoot, "dst_data");
                Directory.CreateDirectory(srcDir);
                Directory.CreateDirectory(dstDir);

                for (int i = 0; i < relPaths.Length; i++)
                {
                    string target = Path.Combine(srcDir, relPaths[i].Replace('/', Path.DirectorySeparatorChar));
                    string? parent = Path.GetDirectoryName(target);
                    if (!string.IsNullOrEmpty(parent))
                    {
                        Directory.CreateDirectory(parent);
                    }
                    File.WriteAllBytes(target, payloads[i]);
                }

                byte[] archiveBytes;
                using (var mem = new MemoryStream())
                {
                    using (Stream wrapped = WrapWriteStream(mem, wrapTag))
                    {
                        TarFile.CreateFromDirectory(srcDir, wrapped, includeBaseDir);
                    }
                    archiveBytes = mem.ToArray();
                }

                using (var memIn = new MemoryStream(archiveBytes, writable: false))
                using (Stream wrappedIn = WrapReadStream(memIn, wrapTag))
                {
                    TarFile.ExtractToDirectory(wrappedIn, dstDir, overwriteFiles: true);
                }

                (List<string> outPaths, List<byte[]> outBytes) = Suite04_Zip.CollectDirectoryFilesSorted(dstDir);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteStringArray(outPaths);
                    w.WriteBytesArray(outBytes);
                });
            }
            finally
            {
                Suite04_Zip.TryDeleteDirectory(tempRoot);
            }
        });
    }

    private static RpcOutcome HandleExtractToTemp(BinaryPayloadReader reader)
    {
        byte[] tarBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string tempRoot = Directory.CreateTempSubdirectory("dotrs_comp_tsec_").FullName;
            try
            {
                string dstDir = Path.Combine(tempRoot, "out");
                Directory.CreateDirectory(dstDir);
                using var mem = new MemoryStream(tarBytes, writable: false);
                TarFile.ExtractToDirectory(mem, dstDir, overwriteFiles: true);
                (List<string> outPaths, List<byte[]> outBytes) = Suite04_Zip.CollectDirectoryFilesSorted(dstDir);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteStringArray(outPaths);
                    w.WriteBytesArray(outBytes);
                });
            }
            finally
            {
                Suite04_Zip.TryDeleteDirectory(tempRoot);
            }
        });
    }

    private static Stream WrapWriteStream(MemoryStream baseStream, byte wrapTag) => wrapTag switch
    {
        0 => new NonClosingStream(baseStream),
        1 => new GZipStream(baseStream, CompressionLevel.Optimal, leaveOpen: true),
        2 => new ZstandardStream(baseStream, new ZstandardCompressionOptions { Quality = 3, AppendChecksum = true }, leaveOpen: true),
        _ => throw new InvalidOperationException($"未知のラップ形式タグです: {wrapTag}"),
    };

    private static Stream WrapReadStream(MemoryStream baseStream, byte wrapTag) => wrapTag switch
    {
        0 => new NonClosingStream(baseStream),
        1 => new GZipStream(baseStream, CompressionMode.Decompress, leaveOpen: true),
        2 => new ZstandardStream(baseStream, CompressionMode.Decompress, leaveOpen: true),
        _ => throw new InvalidOperationException($"未知のラップ形式タグです: {wrapTag}"),
    };

    private static TarEntryType DecodeEntryType(byte tag) => tag switch
    {
        0 => TarEntryType.RegularFile,
        1 => TarEntryType.Directory,
        2 => TarEntryType.SymbolicLink,
        3 => TarEntryType.HardLink,
        4 => TarEntryType.Fifo,
        _ => throw new InvalidOperationException($"未知の TarEntryType タグです: {tag}"),
    };

    private static byte EncodeEntryType(TarEntryType type) => type switch
    {
        TarEntryType.RegularFile => 0,
        TarEntryType.Directory => 1,
        TarEntryType.SymbolicLink => 2,
        TarEntryType.HardLink => 3,
        TarEntryType.Fifo => 4,
        TarEntryType.CharacterDevice => 5,
        TarEntryType.BlockDevice => 6,
        _ => 255,
    };

    private sealed class NonClosingStream : Stream
    {
        private readonly Stream _inner;
        public NonClosingStream(Stream inner) => _inner = inner;
        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void SetLength(long value) => _inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        protected override void Dispose(bool disposing)
        {
            // ベースストリームを閉じない
        }
    }
}
