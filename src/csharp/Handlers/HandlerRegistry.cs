using System.Reflection;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 で各ユニット（ConfXX_*.cs）が独立してハンドラ登録を行うためのモジュール契約です。
/// </summary>
public interface IHandlerModule
{
    void Register(HandlerRegistry registry);
}

/// <summary>
/// ApiId とハンドラ関数の対応を保持するレジストリです。
/// </summary>
public sealed class HandlerRegistry
{
    private readonly Dictionary<string, Func<BinaryPayloadReader, RpcOutcome>> _handlers = new(StringComparer.Ordinal);

    public void Register(string apiId, Func<BinaryPayloadReader, RpcOutcome> handler)
    {
        if (!_handlers.TryAdd(apiId, handler))
        {
            throw new InvalidOperationException($"ApiId が重複登録されました: {apiId}");
        }
    }

    public bool TryGet(string apiId, out Func<BinaryPayloadReader, RpcOutcome>? handler)
    {
        return _handlers.TryGetValue(apiId, out handler);
    }

    /// <summary>
    /// 想定内のドメイン例外を捕捉して Status = 1 (ExpectedError) に変換する共通実行ラッパーです。
    /// RpcProtocolException（引数破損）および致死例外は Status = 2 (Fatal) 側へ通します。
    /// </summary>
    public static RpcOutcome ExecuteDomain(Func<RpcOutcome> action)
    {
        try
        {
            return action();
        }
        catch (RpcProtocolException)
        {
            throw;
        }
        catch (NotImplementedException)
        {
            throw;
        }
        catch (OutOfMemoryException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return RpcOutcome.ExpectedError(ex.GetType().Name);
        }
    }

    /// <summary>
    /// アセンブリ内のすべての IHandlerModule 実装を自動検出して登録済みレジストリを構築します。
    /// </summary>
    public static HandlerRegistry CreateDefault()
    {
        var registry = new HandlerRegistry();
        Type moduleInterface = typeof(IHandlerModule);
        IEnumerable<Type> moduleTypes = Assembly.GetExecutingAssembly()
            .GetTypes()
            .Where(t => t is { IsClass: true, IsAbstract: false } && moduleInterface.IsAssignableFrom(t))
            .OrderBy(t => t.FullName, StringComparer.Ordinal);

        foreach (Type type in moduleTypes)
        {
            if (Activator.CreateInstance(type) is IHandlerModule module)
            {
                module.Register(registry);
            }
        }

        return registry;
    }
}
