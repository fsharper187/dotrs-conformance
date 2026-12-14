using System.Text;
using DotrsConformanceOriginal.Handlers;
using DotrsConformanceOriginal.Protocol;

Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

using Stream rawStdin = Console.OpenStandardInput();
using Stream rawStdout = Console.OpenStandardOutput();
Console.SetOut(Console.Error);

HandlerRegistry registry = HandlerRegistry.CreateDefault();
var server = new RpcServer(rawStdin, rawStdout, registry);
server.Run();
