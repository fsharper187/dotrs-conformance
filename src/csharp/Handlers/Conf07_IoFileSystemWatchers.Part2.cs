using System.Collections.Concurrent;
using System.Diagnostics;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf07_IoFileSystemWatchers
{
    private static void RegisterPart2(HandlerRegistry registry)
    {
        registry.Register("System.IO.File.SymlinkAndReadLink", HandleFileSymlinkAndReadLink);
        registry.Register("System.IO.File.AsyncAllOps", HandleFileAsyncAllOps);
        registry.Register("System.IO.File.AsyncReadTextInvalidUtf8Error", HandleFileAsyncReadTextInvalidUtf8Error);
        registry.Register("System.IO.Directory.CreateDeleteLifecycle", HandleDirectoryCreateDeleteLifecycle);
        registry.Register("System.IO.Directory.CreateSingleConstraints", HandleDirectoryCreateSingleConstraints);
        registry.Register("System.IO.Directory.ErrorCases", HandleDirectoryErrorCases);
        registry.Register("System.IO.Directory.ReadDirSorted", HandleDirectoryReadDirSorted);
        registry.Register("System.IO.Directory.WalkDir", HandleDirectoryWalkDir);
        registry.Register("System.IO.Directory.WalkSymlinkCycle", HandleDirectoryWalkSymlinkCycle);
        registry.Register("System.IO.Directory.SpaceInfo", HandleDirectorySpaceInfo);
        registry.Register("System.IO.Directory.SymlinkAndDeleteProtection", HandleDirectorySymlinkAndDeleteProtection);
        registry.Register("System.IO.FileSystemWatcher.WatchEvents", HandleFileSystemWatcherWatchEvents);
        registry.Register("System.IO.FileSystemWatcher.RecursiveDiff", HandleFileSystemWatcherRecursiveDiff);
        registry.Register("System.IO.FileSystemWatcher.CreateErrors", HandleFileSystemWatcherCreateErrors);
    }

    private static RpcOutcome HandleDirectoryCreateDeleteLifecycle(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string single = Path.Combine(dir.FullName, "single_dir");
            Directory.CreateDirectory(single);
            bool createdExists = Directory.Exists(single);
            bool fileExistsFalse = File.Exists(single);
            Directory.Delete(single, recursive: false);
            bool deletedExistsFalse = Directory.Exists(single);

            string nested = Path.Combine(dir.FullName, "a", "b", "c");
            Directory.CreateDirectory(nested);
            Directory.CreateDirectory(nested);
            bool idempotentCreateAll = Directory.Exists(nested);
            bool nestedExists = idempotentCreateAll;

            File.WriteAllText(Path.Combine(nested, "leaf.txt"), "leaf", Utf8NoBom);
            string topA = Path.Combine(dir.FullName, "a");
            Directory.Delete(topA, recursive: true);
            bool deletedAllExistsFalse = Directory.Exists(topA);

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(createdExists);
                w.WriteBool(fileExistsFalse);
                w.WriteBool(deletedExistsFalse);
                w.WriteBool(nestedExists);
                w.WriteBool(idempotentCreateAll);
                w.WriteBool(deletedAllExistsFalse);
            });
        });
    }

    private static RpcOutcome HandleDirectoryCreateSingleConstraints(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string missingParentChild = Path.Combine(dir.FullName, "no_parent", "child");
            bool missingParentErrored = false;
            try
            {
                Directory.CreateDirectory(missingParentChild);
            }
            catch
            {
                missingParentErrored = true;
            }

            string existing = Path.Combine(dir.FullName, "existing_dir");
            Directory.CreateDirectory(existing);
            bool existingErrored = false;
            try
            {
                Directory.CreateDirectory(existing);
            }
            catch
            {
                existingErrored = true;
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(missingParentErrored);
                w.WriteBool(existingErrored);
            });
        });
    }

    private static RpcOutcome HandleDirectoryErrorCases(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            switch (op)
            {
                case 0:
                {
                    // 非空ディレクトリ削除拒否
                    string nonEmpty = Path.Combine(dir.FullName, "non_empty");
                    Directory.CreateDirectory(nonEmpty);
                    File.WriteAllText(Path.Combine(nonEmpty, "item.txt"), "x", Utf8NoBom);
                    Directory.Delete(nonEmpty, recursive: false);
                    break;
                }
                case 1:
                {
                    // 不在ディレクトリ delete_all 拒否
                    string missing = Path.Combine(dir.FullName, "missing_all");
                    Directory.Delete(missing, recursive: true);
                    break;
                }
                case 2:
                {
                    // 不在ディレクトリ read_dir 拒否
                    string missing = Path.Combine(dir.FullName, "missing_read");
                    _ = Directory.GetFileSystemEntries(missing);
                    break;
                }
                case 3:
                {
                    // 通常ファイルに対する read_dir 拒否
                    string file = Path.Combine(dir.FullName, "plain.txt");
                    File.WriteAllText(file, "abc", Utf8NoBom);
                    _ = Directory.GetFileSystemEntries(file);
                    break;
                }
                case 4:
                {
                    // 不在ディレクトリ walk_dir 拒否
                    string missing = Path.Combine(dir.FullName, "missing_walk");
                    _ = Directory.GetFileSystemEntries(missing, "*", SearchOption.AllDirectories);
                    break;
                }
                case 5:
                {
                    // 通常ファイルへの create_all 拒否
                    string file = Path.Combine(dir.FullName, "blocking_file");
                    File.WriteAllText(file, "x", Utf8NoBom);
                    Directory.CreateDirectory(Path.Combine(file, "child"));
                    break;
                }
                case 6:
                {
                    // 親不在の space_info 拒否
                    string missingParent = Path.Combine(dir.FullName, "no_parent", "child.txt");
                    string checkDir = Path.GetDirectoryName(missingParent)!;
                    if (!Directory.Exists(checkDir))
                    {
                        throw new DirectoryNotFoundException("親ディレクトリが存在しません");
                    }
                    _ = new DriveInfo(Path.GetPathRoot(checkDir) ?? checkDir).TotalSize;
                    break;
                }
                default:
                    throw new InvalidOperationException("不明な操作コードです");
            }

            return RpcOutcome.Ok(_ => { });
        });
    }

    private static RpcOutcome HandleDirectoryReadDirSorted(BinaryPayloadReader reader)
    {
        bool emptyDir = reader.ReadBool();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            if (!emptyDir)
            {
                File.WriteAllText(Path.Combine(dir.FullName, "alpha.txt"), "a", Utf8NoBom);
                File.WriteAllText(Path.Combine(dir.FullName, "日本語.dat"), "jp", Utf8NoBom);
                Directory.CreateDirectory(Path.Combine(dir.FullName, "sub_dir"));
            }

            FileSystemInfo[] entries = dir.GetFileSystemInfos();
            Array.Sort(entries, static (a, b) => string.CompareOrdinal(a.Name, b.Name));

            return RpcOutcome.Ok(w =>
            {
                w.WriteArray(entries, static (pw, info) =>
                {
                    byte ft = GetFileTypeCode(info);
                    bool isSym = ft == 2;
                    bool isDir = ft == 1;
                    bool isFile = ft == 0;
                    pw.WriteString(info.Name);
                    pw.WriteBool(isFile);
                    pw.WriteBool(isDir);
                    pw.WriteBool(isSym);
                    pw.WriteU8(ft);
                });
            });
        });
    }

    private static RpcOutcome HandleDirectoryWalkDir(BinaryPayloadReader reader)
    {
        int maxDepth = reader.ReadI32();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string d1 = Path.Combine(dir.FullName, "d1");
            string d2 = Path.Combine(d1, "d2");
            Directory.CreateDirectory(d2);
            File.WriteAllText(Path.Combine(dir.FullName, "root_file.txt"), "r", Utf8NoBom);
            File.WriteAllText(Path.Combine(d1, "f1.txt"), "1", Utf8NoBom);
            File.WriteAllText(Path.Combine(d2, "f2.txt"), "2", Utf8NoBom);

            var collected = new List<(string RelPath, uint Depth, bool IsFile, bool IsDir)>();
            if (maxDepth != 0)
            {
                var stack = new Stack<(DirectoryInfo Dir, int Depth)>();
                stack.Push((dir, 0));
                while (stack.Count > 0)
                {
                    (DirectoryInfo curDir, int curDepth) = stack.Pop();
                    int nextDepth = curDepth + 1;
                    if (maxDepth > 0 && nextDepth > maxDepth)
                    {
                        continue;
                    }

                    foreach (FileSystemInfo entry in curDir.GetFileSystemInfos())
                    {
                        byte ft = GetFileTypeCode(entry);
                        bool isDir = ft == 1;
                        bool isFile = ft == 0;
                        string rel = Path.GetRelativePath(dir.FullName, entry.FullName).Replace('\\', '/');
                        collected.Add((rel, checked((uint)nextDepth), isFile, isDir));
                        if (isDir)
                        {
                            stack.Push(((DirectoryInfo)entry, nextDepth));
                        }
                    }
                }
            }

            collected.Sort(static (a, b) => string.CompareOrdinal(a.RelPath, b.RelPath));

            return RpcOutcome.Ok(w =>
            {
                w.WriteArray(collected, static (pw, item) =>
                {
                    pw.WriteString(item.RelPath);
                    pw.WriteU32(item.Depth);
                    pw.WriteBool(item.IsFile);
                    pw.WriteBool(item.IsDir);
                });
            });
        });
    }

    private static RpcOutcome HandleDirectoryWalkSymlinkCycle(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string d1 = Path.Combine(dir.FullName, "d1");
            string d2 = Path.Combine(d1, "d2");
            Directory.CreateDirectory(d2);
            File.WriteAllText(Path.Combine(d2, "item.txt"), "ok", Utf8NoBom);
            string loopLink = Path.Combine(d2, "loop");

            try
            {
                Directory.CreateSymbolicLink(loopLink, d1);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException)
            {
                return RpcOutcome.Ok(w =>
                {
                    w.WriteString("permission_denied");
                    w.WriteU32(0);
                });
            }

            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var stack = new Stack<(DirectoryInfo Dir, int Depth)>();
            visited.Add(Path.GetFullPath(dir.FullName));
            stack.Push((dir, 0));
            uint count = 0;

            while (stack.Count > 0)
            {
                (DirectoryInfo cur, int depth) = stack.Pop();
                if (depth >= 16)
                {
                    continue;
                }
                foreach (FileSystemInfo entry in cur.GetFileSystemInfos())
                {
                    count++;
                    bool isSymOrDir = (entry.Attributes & FileAttributes.Directory) != 0;
                    if (!isSymOrDir)
                    {
                        continue;
                    }
                    string? target = entry.LinkTarget is not null
                        ? entry.ResolveLinkTarget(returnFinalTarget: true)?.FullName
                        : entry.FullName;
                    if (target is not null && Directory.Exists(target))
                    {
                        string norm = Path.GetFullPath(target);
                        if (visited.Add(norm))
                        {
                            stack.Push((new DirectoryInfo(norm), depth + 1));
                        }
                    }
                }
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteString("ok");
                w.WriteU32(count);
            });
        });
    }

    private static RpcOutcome HandleDirectorySpaceInfo(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string root1 = Path.GetPathRoot(dir.FullName) ?? dir.FullName;
            var di1 = new DriveInfo(root1);
            ulong t1 = checked((ulong)di1.TotalSize);
            ulong f1 = checked((ulong)di1.TotalFreeSpace);
            ulong a1 = checked((ulong)di1.AvailableFreeSpace);

            string uncreated = Path.Combine(dir.FullName, "not_created.txt");
            string parentDir = Path.GetDirectoryName(uncreated)!;
            if (!Directory.Exists(parentDir))
            {
                throw new DirectoryNotFoundException("親ディレクトリが存在しません");
            }
            string root2 = Path.GetPathRoot(parentDir) ?? parentDir;
            var di2 = new DriveInfo(root2);
            ulong t2 = checked((ulong)di2.TotalSize);
            ulong f2 = checked((ulong)di2.TotalFreeSpace);
            ulong a2 = checked((ulong)di2.AvailableFreeSpace);

            return RpcOutcome.Ok(w =>
            {
                w.WriteU64(t1);
                w.WriteU64(f1);
                w.WriteU64(a1);
                w.WriteU64(t2);
                w.WriteU64(f2);
                w.WriteU64(a2);
            });
        });
    }

    private static RpcOutcome HandleDirectorySymlinkAndDeleteProtection(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string realDir = Path.Combine(dir.FullName, "real");
            string subContainer = Path.Combine(dir.FullName, "container");
            string linkDir = Path.Combine(subContainer, "alias");
            Directory.CreateDirectory(realDir);
            Directory.CreateDirectory(subContainer);
            string realFile = Path.Combine(realDir, "keep_me.txt");
            File.WriteAllText(realFile, "SAFE_DATA", Utf8NoBom);

            try
            {
                Directory.CreateSymbolicLink(linkDir, realDir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException)
            {
                return RpcOutcome.Ok(w =>
                {
                    w.WriteString("permission_denied");
                    w.WriteBool(false);
                    w.WriteBool(false);
                });
            }

            bool linkExistsBefore = Directory.Exists(linkDir) && File.Exists(Path.Combine(linkDir, "keep_me.txt"));
            Directory.Delete(subContainer, recursive: true);
            bool targetIntact = File.Exists(realFile) && File.ReadAllText(realFile, StrictUtf8) == "SAFE_DATA";

            return RpcOutcome.Ok(w =>
            {
                w.WriteString("ok");
                w.WriteBool(linkExistsBefore);
                w.WriteBool(targetIntact);
            });
        });
    }

    private static RpcOutcome HandleFileSystemWatcherWatchEvents(BinaryPayloadReader reader)
    {
        bool recursive = reader.ReadBool();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            using var events = new BlockingCollection<(string Kind, string FullPath, string? OldFullPath)>();
            using var fsw = new FileSystemWatcher(dir.FullName)
            {
                IncludeSubdirectories = recursive,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size
            };

            fsw.Created += (_, e) => events.Add(("created", e.FullPath, null));
            fsw.Changed += (_, e) => events.Add(("modified", e.FullPath, null));
            fsw.Deleted += (_, e) => events.Add(("removed", e.FullPath, null));
            fsw.Renamed += (_, e) => events.Add(("renamed", e.FullPath, e.OldFullPath));
            fsw.EnableRaisingEvents = true;

            Thread.Sleep(25);

            string fileA = Path.Combine(dir.FullName, "watch_a.txt");
            string fileB = Path.Combine(dir.FullName, "watch_b.txt");

            File.WriteAllText(fileA, "init", Utf8NoBom);
            bool createdSeen = WaitForEvent(events, dir.FullName, "created", "watch_a.txt", null, 2000);

            Thread.Sleep(20);
            File.AppendAllText(fileA, "_updated_content", Utf8NoBom);
            bool modifiedSeen = WaitForEvent(events, dir.FullName, "modified", "watch_a.txt", null, 2000);

            File.Move(fileA, fileB);
            bool renamedSeen = WaitForEvent(events, dir.FullName, "renamed", "watch_b.txt", "watch_a.txt", 2000);

            File.Delete(fileB);
            bool removedSeen = WaitForEvent(events, dir.FullName, "removed", "watch_b.txt", null, 2000);

            fsw.EnableRaisingEvents = false;

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(createdSeen);
                w.WriteBool(modifiedSeen);
                w.WriteBool(renamedSeen);
                w.WriteBool(removedSeen);
            });
        });
    }

    private static RpcOutcome HandleFileSystemWatcherRecursiveDiff(BinaryPayloadReader reader)
    {
        bool recursive = reader.ReadBool();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string sub = Path.Combine(dir.FullName, "sub");
            Directory.CreateDirectory(sub);

            using var events = new BlockingCollection<(string Kind, string FullPath, string? OldFullPath)>();
            using var fsw = new FileSystemWatcher(dir.FullName)
            {
                IncludeSubdirectories = recursive,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
            };

            fsw.Created += (_, e) => events.Add(("created", e.FullPath, null));
            fsw.EnableRaisingEvents = true;
            Thread.Sleep(25);

            string innerFile = Path.Combine(sub, "inner.txt");
            File.WriteAllText(innerFile, "nested", Utf8NoBom);

            int timeoutMs = recursive ? 2000 : 120;
            string expectedRel = Path.Combine("sub", "inner.txt").Replace('\\', '/');
            bool subCreatedSeen = WaitForEvent(events, dir.FullName, "created", expectedRel, null, timeoutMs);

            fsw.EnableRaisingEvents = false;
            return RpcOutcome.Ok(w => w.WriteBool(subCreatedSeen));
        });
    }

    private static RpcOutcome HandleFileSystemWatcherCreateErrors(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string target = op == 0
                ? Path.Combine(dir.FullName, "missing_watch_dir")
                : Path.Combine(dir.FullName, "not_a_dir.txt");

            if (op == 1)
            {
                File.WriteAllText(target, "x", Utf8NoBom);
            }
            else if (op != 0)
            {
                throw new InvalidOperationException("不明な操作コードです");
            }

            using var fsw = new FileSystemWatcher(target);
            return RpcOutcome.Ok(_ => { });
        });
    }

    private static bool WaitForEvent(
        BlockingCollection<(string Kind, string FullPath, string? OldFullPath)> events,
        string rootDir,
        string expectedKind,
        string expectedRelPath,
        string? expectedOldRelPath,
        int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            long remaining = timeoutMs - sw.ElapsedMilliseconds;
            if (remaining <= 0)
            {
                return false;
            }

            if (!events.TryTake(out (string Kind, string FullPath, string? OldFullPath) ev, (int)remaining))
            {
                return false;
            }

            if (!string.Equals(ev.Kind, expectedKind, StringComparison.Ordinal))
            {
                continue;
            }

            string rel = Path.GetRelativePath(rootDir, ev.FullPath).Replace('\\', '/');
            if (!string.Equals(rel, expectedRelPath, StringComparison.Ordinal))
            {
                continue;
            }

            if (expectedOldRelPath is not null)
            {
                if (ev.OldFullPath is null)
                {
                    continue;
                }
                string oldRel = Path.GetRelativePath(rootDir, ev.OldFullPath).Replace('\\', '/');
                if (!string.Equals(oldRel, expectedOldRelPath, StringComparison.Ordinal))
                {
                    continue;
                }
            }

            return true;
        }
    }

    private static RpcOutcome HandleFileSymlinkAndReadLink(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string target = Path.Combine(dir.FullName, "target.txt");
            string link = Path.Combine(dir.FullName, "sym.txt");
            string brokenLink = Path.Combine(dir.FullName, "broken.txt");
            string missingTarget = Path.Combine(dir.FullName, "missing_target.txt");
            File.WriteAllText(target, "SYM_BODY", Utf8NoBom);

            try
            {
                File.CreateSymbolicLink(link, target);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException)
            {
                return RpcOutcome.Ok(w =>
                {
                    w.WriteString("permission_denied");
                    w.WriteBool(false);
                    w.WriteBool(false);
                    w.WriteBool(false);
                    w.WriteU8(0);
                    w.WriteBool(false);
                    w.WriteBool(false);
                    w.WriteBool(false);
                    w.WriteBool(false);
                });
            }

            bool linkExists = File.Exists(link);
            FileSystemInfo? resolved = File.ResolveLinkTarget(link, returnFinalTarget: true);
            bool metaIsFile = resolved is not null && (resolved.Attributes & FileAttributes.Directory) == 0;
            bool metaIsSymlink = false;
            var linkInfo = new FileInfo(link);
            byte symFileType = GetFileTypeCode(linkInfo);
            bool symIsSymlink = linkInfo.LinkTarget is not null;
            bool readLinkMatches = string.Equals(linkInfo.LinkTarget, target, StringComparison.Ordinal);

            File.CreateSymbolicLink(brokenLink, missingTarget);
            var brokenInfo = new FileInfo(brokenLink);
            bool brokenSymOk = brokenInfo.LinkTarget == missingTarget && (brokenInfo.Attributes & FileAttributes.ReparsePoint) != 0;
            bool brokenMetaNotFound = !File.Exists(brokenLink);

            return RpcOutcome.Ok(w =>
            {
                w.WriteString("ok");
                w.WriteBool(linkExists);
                w.WriteBool(metaIsFile);
                w.WriteBool(metaIsSymlink);
                w.WriteU8(symFileType);
                w.WriteBool(symIsSymlink);
                w.WriteBool(readLinkMatches);
                w.WriteBool(brokenSymOk);
                w.WriteBool(brokenMetaNotFound);
            });
        });
    }

    private static RpcOutcome HandleFileAsyncAllOps(BinaryPayloadReader reader)
    {
        byte[] b1 = reader.ReadBytes();
        byte[] b2 = reader.ReadBytes();
        string t1 = reader.ReadString();
        string t2 = reader.ReadString();
        string[] lines = reader.ReadStringArray();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string bp = Path.Combine(dir.FullName, "async.bin");
            string tp = Path.Combine(dir.FullName, "async.txt");
            string lp = Path.Combine(dir.FullName, "async_lines.txt");

            return Task.Run(async () =>
            {
                await File.WriteAllBytesAsync(bp, b1);
                await File.AppendAllBytesAsync(bp, b2);
                byte[] bytesOut = await File.ReadAllBytesAsync(bp);

                await File.WriteAllTextAsync(tp, t1, Utf8NoBom);
                await File.AppendAllTextAsync(tp, t2, Utf8NoBom);
                string textOut = await File.ReadAllTextAsync(tp, StrictUtf8);

                await File.WriteAllLinesAsync(lp, lines, Utf8NoBom);
                string[] linesOut = await File.ReadAllLinesAsync(lp, StrictUtf8);

                return RpcOutcome.Ok(w =>
                {
                    w.WriteBytes(bytesOut);
                    w.WriteString(textOut);
                    w.WriteStringArray(linesOut);
                });
            }).GetAwaiter().GetResult();
        });
    }

    private static RpcOutcome HandleFileAsyncReadTextInvalidUtf8Error(BinaryPayloadReader reader)
    {
        byte[] raw = reader.ReadBytes();
        reader.EnsureExhausted();

        return WithTempDir(dir =>
        {
            string path = Path.Combine(dir.FullName, "async_bad.txt");
            File.WriteAllBytes(path, raw);
            using var sr = new StreamReader(path, StrictUtf8, detectEncodingFromByteOrderMarks: false);
            _ = sr.ReadToEndAsync().GetAwaiter().GetResult();
            return RpcOutcome.Ok(_ => { });
        });
    }
}
