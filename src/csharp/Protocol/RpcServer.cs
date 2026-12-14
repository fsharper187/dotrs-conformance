using System.Buffers.Binary;
using System.Threading.Channels;
using DotrsConformanceOriginal.Handlers;

namespace DotrsConformanceOriginal.Protocol;

/// <summary>
/// 単一標準入出力パイプ上で ReqId 多重化並列処理を行うバイナリ RPC サーバーです。
/// </summary>
public sealed class RpcServer
{
    private readonly Stream _stdin;
    private readonly Stream _stdout;
    private readonly HandlerRegistry _registry;
    private readonly Lock _stdoutLock = new();

    public RpcServer(Stream stdin, Stream stdout, HandlerRegistry registry)
    {
        _stdin = stdin;
        _stdout = stdout;
        _registry = registry;
    }

    public void Run()
    {
        int workerCount = Math.Clamp(Environment.ProcessorCount * 2, 16, 64);
        var channel = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(workerCount * 8)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = false,
            SingleWriter = true,
        });

        var workers = new Task[workerCount];
        for (int i = 0; i < workerCount; i++)
        {
            workers[i] = Task.Run(() => WorkerLoopAsync(channel.Reader));
        }

        try
        {
            while (true)
            {
                byte[]? body = RpcFrame.ReadFrameBody(_stdin);
                if (body is null)
                {
                    break;
                }

                if (!channel.Writer.WaitToWriteAsync().AsTask().GetAwaiter().GetResult())
                {
                    break;
                }
                channel.Writer.TryWrite(body);
            }
        }
        finally
        {
            channel.Writer.TryComplete();
            Task.WaitAll(workers);
        }
    }

    private async Task WorkerLoopAsync(ChannelReader<byte[]> reader)
    {
        await foreach (byte[] body in reader.ReadAllAsync().ConfigureAwait(false))
        {
            uint reqId = body.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(0, 4)) : 0u;
            RpcOutcome outcome = Dispatch(body);
            byte[] frame = RpcFrame.BuildResponseFrame(reqId, outcome);
            WriteResponseFrame(frame);
        }
    }

    private RpcOutcome Dispatch(byte[] body)
    {
        string apiId;
        ReadOnlyMemory<byte> args;
        try
        {
            (_, apiId, args) = RpcFrame.ParseRequestBody(body);
        }
        catch (RpcProtocolException ex)
        {
            return RpcOutcome.Fatal($"プロトコル解析失敗: {ex.Message}");
        }

        if (!_registry.TryGet(apiId, out Func<BinaryPayloadReader, RpcOutcome>? handler) || handler is null)
        {
            return RpcOutcome.Fatal($"未登録の ApiId です: {apiId}");
        }

        try
        {
            var payloadReader = new BinaryPayloadReader(args);
            return handler(payloadReader);
        }
        catch (RpcProtocolException ex)
        {
            return RpcOutcome.Fatal($"引数デコード失敗 ({apiId}): {ex.Message}");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            return RpcOutcome.Fatal($"未捕捉例外 ({apiId}): {ex.GetType().Name}: {ex.Message}");
        }
    }

    private void WriteResponseFrame(byte[] frame)
    {
        lock (_stdoutLock)
        {
            _stdout.Write(frame, 0, frame.Length);
            _stdout.Flush();
        }
    }
}
