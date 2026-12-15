using System.Diagnostics;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// conf-07（System.IO 後半：ファイルシステム・監視）の .NET 11 側ハンドラ実装（パート 1：File 操作）です。
/// </summary>
public sealed partial class Conf07_IoFileSystemWatchers : IHandlerModule
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.IO.File.ReadWriteBytes", HandleFileReadWriteBytes);
        registry.Register("System.IO.File.ReadWriteText", HandleFileReadWriteText);
        registry.Register("System.IO.File.ReadTextInvalidUtf8Default", HandleFileReadTextInvalidUtf8Default);
        registry.Register("System.IO.File.ReadTextInvalidUtf8Strict", HandleFileReadTextInvalidUtf8Strict);
        registry.Register("System.IO.File.CreateNew", HandleFileCreateNew);
        registry.Register("System.IO.File.StreamReadWriteSeek", HandleFileStreamReadWriteSeek);
        registry.Register("System.IO.File.StreamNegativeSeekError", HandleFileStreamNegativeSeekError);
        registry.Register("System.IO.File.OpenNotFoundError", HandleFileOpenNotFoundError);
        registry.Register("System.IO.File.CreateTruncatesExisting", HandleFileCreateTruncatesExisting);
        registry.Register("System.IO.File.AppendBytesAndText", HandleFileAppendBytesAndText);
        registry.Register("System.IO.File.SetLen", HandleFileSetLen);
        registry.Register("System.IO.File.SetLenReadOnlyHandleError", HandleFileSetLenReadOnlyHandleError);
        registry.Register("System.IO.File.LinesRoundTrip", HandleFileLinesRoundTrip);
        registry.Register("System.IO.File.LinesInvalidUtf8Error", HandleFileLinesInvalidUtf8Error);
        registry.Register("System.IO.File.WriteAllLinesNewLine", HandleFileWriteAllLinesNewLine);
        registry.Register("System.IO.File.LockConflictComparison", HandleFileLockConflictComparison);
        registry.Register("System.IO.File.MetadataAndAttributes", HandleFileMetadataAndAttributes);
        registry.Register("System.IO.File.SetReadOnly", HandleFileSetReadOnly);
        registry.Register("System.IO.File.SetModified", HandleFileSetModified);
        registry.Register("System.IO.File.MetadataNotFoundError", HandleFileMetadataNotFoundError);
        registry.Register("System.IO.File.CopyRenameDelete", HandleFileCopyRenameDelete);
        registry.Register("System.IO.File.CopyRenameDeleteErrors", HandleFileCopyRenameDeleteErrors);
        registry.Register("System.IO.File.DeleteMissing", HandleFileDeleteMissing);

        RegisterPart2(registry);
    }

    private static RpcOutcome WithTempDir(Func<DirectoryInfo, RpcOutcome> body)
    {
        return HandlerRegistry.ExecuteDomain(() =>
        {
            DirectoryInfo tempDir = Directory.CreateTempSubdirectory("conf07_");
            try
            {
                return body(tempDir);
            }
            finally
            {
                SafeDeleteDirectory(tempDir);
            }
        });
    }

    private static void SafeDeleteDirectory(DirectoryInfo dir)
    {
        try
        {
            if (!dir.Exists)
            {
                return;
            }

            foreach (FileSystemInfo entry in dir.EnumerateFileSystemInfos("*", SearchOption.AllDirectories))
            {
                try
                {
                    if ((entry.Attributes & FileAttributes.ReadOnly) != 0)
                    {
                        entry.Attributes &= ~FileAttributes.ReadOnly;
                    }
                }
                catch
                {
                }
            }

            dir.Delete(recursive: true);
        }
        catch
        {
        }
    }

    private static byte GetFileTypeCode(FileSystemInfo info)
    {
        if (info.LinkTarget is not null || (info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            return 2;
        }
        return (info.Attributes & FileAttributes.Directory) != 0 ? (byte)1 : (byte)0;
    }

    private static RpcOutcome HandleFileReadWriteBytes(BinaryPayloadReader reader)
    {
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "data.bin");
            File.WriteAllBytes(path, data);
            bool exists = File.Exists(path);
            byte[] readBack = File.ReadAllBytes(path);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(exists);
                w.WriteBytes(readBack);
            });
        });
    }

    private static RpcOutcome HandleFileReadWriteText(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "text.txt");
            File.WriteAllText(path, text, Utf8NoBom);
            string readBack = File.ReadAllText(path, StrictUtf8);
            return RpcOutcome.Ok(w => w.WriteString(readBack));
        });
    }

    private static RpcOutcome HandleFileReadTextInvalidUtf8Default(BinaryPayloadReader reader)
    {
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "invalid_default.txt");
            File.WriteAllBytes(path, raw);
            string text = File.ReadAllText(path);
            return RpcOutcome.Ok(w => w.WriteString(text));
        });
    }

    private static RpcOutcome HandleFileReadTextInvalidUtf8Strict(BinaryPayloadReader reader)
    {
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "invalid_strict.txt");
            File.WriteAllBytes(path, raw);
            using var sr = new StreamReader(path, StrictUtf8, detectEncodingFromByteOrderMarks: false);
            string text = sr.ReadToEnd();
            return RpcOutcome.Ok(w => w.WriteString(text));
        });
    }

    private static RpcOutcome HandleFileCreateNew(BinaryPayloadReader reader)
    {
        bool createExistingFirst = reader.ReadBool();
        byte[] content = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "unique.dat");
            if (createExistingFirst)
            {
                File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            }

            using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
            {
                fs.Write(content);
                fs.Flush();
            }

            byte[] readBack = File.ReadAllBytes(path);
            return RpcOutcome.Ok(w => w.WriteBytes(readBack));
        });
    }

    private static RpcOutcome HandleFileStreamReadWriteSeek(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "stream.dat");
            long len;
            bool isEmpty;
            long pos1;
            byte[] tail1;
            long pos2;
            byte[] tail2 = new byte[4];
            long pos3;
            string fullText;

            using (var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite))
            {
                byte[] payload = Utf8NoBom.GetBytes("HELLO_WORLD");
                fs.Write(payload);
                fs.Flush();

                len = fs.Length;
                isEmpty = len == 0;

                pos1 = fs.Seek(6, SeekOrigin.Begin);
                using (var ms = new MemoryStream())
                {
                    fs.CopyTo(ms);
                    tail1 = ms.ToArray();
                }

                fs.Seek(-5, SeekOrigin.End);
                pos2 = fs.Seek(1, SeekOrigin.Current);
                fs.ReadExactly(tail2);

                pos3 = fs.Seek(0, SeekOrigin.Begin);
                using var sr = new StreamReader(fs, StrictUtf8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
                fullText = sr.ReadToEnd();
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteU64((ulong)len);
                w.WriteBool(isEmpty);
                w.WriteU64((ulong)pos1);
                w.WriteBytes(tail1);
                w.WriteU64((ulong)pos2);
                w.WriteBytes(tail2);
                w.WriteU64((ulong)pos3);
                w.WriteString(fullText);
            });
        });
    }

    private static RpcOutcome HandleFileStreamNegativeSeekError(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "neg_seek.dat");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            using var fs = File.OpenRead(path);
            _ = fs.Seek(-1, SeekOrigin.Current);
            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleFileOpenNotFoundError(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "missing.dat");
            using var fs = File.OpenRead(path);
            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleFileCreateTruncatesExisting(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "trunc.dat");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
            using var fs = File.Create(path);
            long len = fs.Length;
            return RpcOutcome.Ok(w =>
            {
                w.WriteU64((ulong)len);
                w.WriteBool(len == 0);
            });
        });
    }

    private static RpcOutcome HandleFileAppendBytesAndText(BinaryPayloadReader reader)
    {
        byte[] init = reader.ReadBytes();
        byte[] append1 = reader.ReadBytes();
        string append2 = reader.ReadString();
        byte[] append3 = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "append.dat");
            File.WriteAllBytes(path, init);
            File.AppendAllBytes(path, append1);
            File.AppendAllText(path, append2, Utf8NoBom);
            using (var fs = new FileStream(path, FileMode.Append, FileAccess.Write))
            {
                fs.Write(append3);
                fs.Flush();
            }

            byte[] finalBytes = File.ReadAllBytes(path);
            return RpcOutcome.Ok(w => w.WriteBytes(finalBytes));
        });
    }

    private static RpcOutcome HandleFileSetLen(BinaryPayloadReader reader)
    {
        byte[] init = reader.ReadBytes();
        ulong seekPos = reader.ReadU64();
        ulong shrinkLen = reader.ReadU64();
        ulong expandLen = reader.ReadU64();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "setlen.dat");
            File.WriteAllBytes(path, init);

            long posAfterShrink;
            long posAfterExpand;
            using (var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite))
            {
                fs.Seek(checked((long)seekPos), SeekOrigin.Begin);
                fs.SetLength(checked((long)shrinkLen));
                posAfterShrink = fs.Position;
                fs.SetLength(checked((long)expandLen));
                posAfterExpand = fs.Position;
            }

            byte[] finalBytes = File.ReadAllBytes(path);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU64((ulong)posAfterShrink);
                w.WriteU64((ulong)posAfterExpand);
                w.WriteBytes(finalBytes);
            });
        });
    }

    private static RpcOutcome HandleFileSetLenReadOnlyHandleError(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "ro_handle.dat");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4 });
            using var fs = File.OpenRead(path);
            fs.SetLength(1);
            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleFileLinesRoundTrip(BinaryPayloadReader reader)
    {
        string[] lines = reader.ReadStringArray();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "lines.txt");
            File.WriteAllLines(path, lines, Utf8NoBom);
            string[] allLines = File.ReadAllLines(path, StrictUtf8);
            string[] iterLines = File.ReadLines(path, StrictUtf8).ToArray();
            return RpcOutcome.Ok(w =>
            {
                w.WriteStringArray(allLines);
                w.WriteStringArray(iterLines);
            });
        });
    }

    private static RpcOutcome HandleFileLinesInvalidUtf8Error(BinaryPayloadReader reader)
    {
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "bad_lines.txt");
            File.WriteAllBytes(path, raw);
            using var sr = new StreamReader(path, StrictUtf8, detectEncodingFromByteOrderMarks: false);
            while (sr.ReadLine() is not null)
            {
            }
            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleFileWriteAllLinesNewLine(BinaryPayloadReader reader)
    {
        string[] lines = reader.ReadStringArray();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "newlines.txt");
            File.WriteAllLines(path, lines, Utf8NoBom);
            byte[] raw = File.ReadAllBytes(path);
            return RpcOutcome.Ok(w => w.WriteBytes(raw));
        });
    }

    private static RpcOutcome HandleFileLockConflictComparison(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "lock.dat");
            bool blocked = false;
            bool acquiredAfter = false;

            using (var fs1 = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                fs1.WriteByte(1);
                try
                {
                    using var fs2 = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
                }
                catch (IOException)
                {
                    blocked = true;
                }
            }

            using (var fs3 = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                acquiredAfter = fs3.CanWrite;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(blocked);
                w.WriteBool(acquiredAfter);
            });
        });
    }

    private static RpcOutcome HandleFileMetadataAndAttributes(BinaryPayloadReader reader)
    {
        byte[] content = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string filePath = Path.Combine(dir.FullName, "meta.bin");
            string subDirPath = Path.Combine(dir.FullName, "subdir");
            File.WriteAllBytes(filePath, content);
            DirectoryInfo subDir = Directory.CreateDirectory(subDirPath);
            var fi = new FileInfo(filePath);

            byte fType = GetFileTypeCode(fi);
            bool fIsFile = fType == 0;
            bool fIsDir = fType == 1;
            bool fIsSym = fType == 2;
            ulong fLen = checked((ulong)fi.Length);
            bool fIsEmpty = fLen == 0;
            bool fIsRo = fi.IsReadOnly;
            bool fHasMod = fi.LastWriteTimeUtc.Year >= 1970;

            subDir.Refresh();
            byte dType = GetFileTypeCode(subDir);
            bool dIsFile = dType == 0;
            bool dIsDir = dType == 1;
            bool dIsSym = dType == 2;
            bool dHasMod = subDir.LastWriteTimeUtc.Year >= 1970;

            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(fType);
                w.WriteBool(fIsFile);
                w.WriteBool(fIsDir);
                w.WriteBool(fIsSym);
                w.WriteU64(fLen);
                w.WriteBool(fIsEmpty);
                w.WriteBool(fIsRo);
                w.WriteBool(fHasMod);
                w.WriteU8(dType);
                w.WriteBool(dIsFile);
                w.WriteBool(dIsDir);
                w.WriteBool(dIsSym);
                w.WriteBool(dHasMod);
            });
        });
    }

    private static RpcOutcome HandleFileSetReadOnly(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "ro.txt");
            File.WriteAllText(path, "ro", Utf8NoBom);

            File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
            bool afterTrue = new FileInfo(path).IsReadOnly;

            File.SetAttributes(path, File.GetAttributes(path) & ~FileAttributes.ReadOnly);
            bool afterFalse = new FileInfo(path).IsReadOnly;

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(afterTrue);
                w.WriteBool(afterFalse);
            });
        });
    }

    private static RpcOutcome HandleFileSetModified(BinaryPayloadReader reader)
    {
        long unixSecs = reader.ReadI64();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "mtime.txt");
            File.WriteAllText(path, "time", Utf8NoBom);
            DateTime targetUtc = DateTimeOffset.FromUnixTimeSeconds(unixSecs).UtcDateTime;
            File.SetLastWriteTimeUtc(path, targetUtc);

            var fi = new FileInfo(path);
            long actualSecs = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeSeconds();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteI64(actualSecs);
            });
        });
    }

    private static RpcOutcome HandleFileMetadataNotFoundError(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string missing = Path.Combine(dir.FullName, "missing_meta.txt");
            switch (op)
            {
                case 0:
                    _ = File.GetAttributes(missing);
                    break;
                case 1:
                    File.SetAttributes(missing, FileAttributes.ReadOnly);
                    break;
                case 2:
                    File.SetLastWriteTimeUtc(missing, DateTime.UtcNow);
                    break;
                default:
                    throw new InvalidOperationException("不明な操作コードです");
            }

            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleFileCopyRenameDelete(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string src = Path.Combine(dir.FullName, "src.txt");
            string dst = Path.Combine(dir.FullName, "dst.txt");
            string moved = Path.Combine(dir.FullName, "moved.txt");

            File.WriteAllText(src, "V1", Utf8NoBom);
            File.WriteAllText(dst, "OLD", Utf8NoBom);

            bool overwriteFalseErrored = false;
            try
            {
                File.Copy(src, dst, overwrite: false);
            }
            catch (IOException)
            {
                overwriteFalseErrored = true;
            }

            File.WriteAllText(src, "V2_UTF8_日本語", Utf8NoBom);
            File.Copy(src, dst, overwrite: true);
            string copiedText = File.ReadAllText(dst, StrictUtf8);

            File.Move(dst, moved);
            bool dstExistsAfterRename = File.Exists(dst);
            bool movedExistsAfterRename = File.Exists(moved);
            string renamedText = File.ReadAllText(moved, StrictUtf8);

            File.Delete(moved);
            bool existsAfterDelete = File.Exists(moved);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(overwriteFalseErrored);
                w.WriteString(copiedText);
                w.WriteBool(dstExistsAfterRename);
                w.WriteBool(movedExistsAfterRename);
                w.WriteString(renamedText);
                w.WriteBool(existsAfterDelete);
            });
        });
    }

    private static RpcOutcome HandleFileCopyRenameDeleteErrors(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string missing = Path.Combine(dir.FullName, "nope.txt");
            string other = Path.Combine(dir.FullName, "other.txt");
            switch (op)
            {
                case 0:
                    File.Copy(missing, other, overwrite: true);
                    break;
                case 1:
                    File.Move(missing, other);
                    break;
                default:
                    throw new InvalidOperationException("不明な操作コードです");
            }

            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleFileDeleteMissing(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string missing = Path.Combine(dir.FullName, "nope_del.txt");
            File.Delete(missing);
            return RpcOutcome.Ok(w => w.WriteBool(true));
        });
    }
}
