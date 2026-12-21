using System.IO.Compression;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers.Compression;

/// <summary>
/// Suite 04 (Zip) 後半: ディレクトリ往復・既定文字コード読取・展開セキュリティ比較用ハンドラです。
/// </summary>
public sealed partial class Suite04_Zip
{
    private static RpcOutcome HandleDirectoryRoundTrip(BinaryPayloadReader reader)
    {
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
            string tempRoot = Directory.CreateTempSubdirectory("dotrs_comp_zip_").FullName;
            try
            {
                string srcDir = Path.Combine(tempRoot, "src_data");
                string zipPath = Path.Combine(tempRoot, "archive.zip");
                string dstDir = Path.Combine(tempRoot, "dst_data");
                Directory.CreateDirectory(srcDir);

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

                ZipFile.CreateFromDirectory(srcDir, zipPath, CompressionLevel.Optimal, includeBaseDir);
                ZipFile.ExtractToDirectory(zipPath, dstDir);

                (List<string> outPaths, List<byte[]> outBytes) = CollectDirectoryFilesSorted(dstDir);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteStringArray(outPaths);
                    w.WriteBytesArray(outBytes);
                });
            }
            finally
            {
                TryDeleteDirectory(tempRoot);
            }
        });
    }

    private static RpcOutcome HandleInspectDefaultEncoding(BinaryPayloadReader reader)
    {
        byte[] zipBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var input = new MemoryStream(zipBytes, writable: false);
            using var archive = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);

            var names = new List<string>(archive.Entries.Count);
            var contents = new List<byte[]>(archive.Entries.Count);
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                names.Add(entry.FullName);
                using Stream s = entry.Open();
                contents.Add(Suite01_DeflateZLib.ReadAllChunked(s, 0));
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteStringArray(names);
                w.WriteBytesArray(contents);
            });
        });
    }

    private static RpcOutcome HandleExtractToTemp(BinaryPayloadReader reader)
    {
        byte[] zipBytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string tempRoot = Directory.CreateTempSubdirectory("dotrs_comp_zsec_").FullName;
            try
            {
                string zipPath = Path.Combine(tempRoot, "input.zip");
                string dstDir = Path.Combine(tempRoot, "out");
                Directory.CreateDirectory(dstDir);
                File.WriteAllBytes(zipPath, zipBytes);

                ZipFile.ExtractToDirectory(zipPath, dstDir, overwriteFiles: true);
                (List<string> outPaths, List<byte[]> outBytes) = CollectDirectoryFilesSorted(dstDir);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteStringArray(outPaths);
                    w.WriteBytesArray(outBytes);
                });
            }
            finally
            {
                TryDeleteDirectory(tempRoot);
            }
        });
    }

    internal static (List<string> Paths, List<byte[]> Contents) CollectDirectoryFilesSorted(string rootDir)
    {
        var files = new List<(string Rel, byte[] Data)>();
        foreach (string fullPath in Directory.EnumerateFiles(rootDir, "*", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(rootDir, fullPath).Replace('\\', '/');
            files.Add((rel, File.ReadAllBytes(fullPath)));
        }
        files.Sort((a, b) => string.CompareOrdinal(a.Rel, b.Rel));

        var paths = new List<string>(files.Count);
        var contents = new List<byte[]>(files.Count);
        for (int i = 0; i < files.Count; i++)
        {
            paths.Add(files[i].Rel);
            contents.Add(files[i].Data);
        }
        return (paths, contents);
    }

    internal static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // クリーンアップ時の二次例外は抑制
        }
    }
}
