using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace NostrVpn.Windows.Services;

public sealed class SingleInstanceService : IDisposable
{
    private const string MutexName = @"Local\NostrVpn.Windows";
    private const int MaxPayloadBytes = 65_536;
    private static readonly string PipeName = BuildUserScopedPipeName();

    private readonly Mutex _mutex;
    private readonly CancellationTokenSource _shutdown = new();
    private Task? _listener;

    private SingleInstanceService(Mutex mutex)
    {
        _mutex = mutex;
    }

    private static string BuildUserScopedPipeName()
    {
        string userKey;
        try
        {
            userKey = WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName;
        }
        catch
        {
            userKey = Environment.UserName;
        }
        var sanitized = new string(userKey.Where(ch => char.IsLetterOrDigit(ch) || ch == '-' || ch == '_').ToArray());
        if (string.IsNullOrEmpty(sanitized))
        {
            sanitized = "user";
        }
        return $"NostrVpn.Windows.DeepLinks.{sanitized}";
    }

    public static SingleInstanceService? ClaimOrSignal(string[] args)
    {
        var mutex = new Mutex(initiallyOwned: true, MutexName, out var ownsMutex);
        if (ownsMutex)
        {
            return new SingleInstanceService(mutex);
        }

        mutex.Dispose();
        SignalPrimary(args);
        return null;
    }

    public void Start(Action<IReadOnlyList<string>> onLaunchArgs)
    {
        _listener = Task.Run(() => ListenAsync(onLaunchArgs, _shutdown.Token));
    }

    public void Dispose()
    {
        _shutdown.Cancel();
        try
        {
            _listener?.Wait(TimeSpan.FromMilliseconds(300));
        }
        catch
        {
            // Shutdown should not be blocked by a pipe cancellation race.
        }
        _shutdown.Dispose();
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }

    private static void SignalPrimary(string[] args)
    {
        for (var attempt = 0; attempt < 8; attempt++)
        {
            try
            {
                using var client = new NamedPipeClientStream(
                    ".",
                    PipeName,
                    PipeDirection.Out,
                    PipeOptions.CurrentUserOnly);
                client.Connect(300);
                using var writer = new StreamWriter(client, new UTF8Encoding(false));
                writer.Write(JsonSerializer.Serialize(args));
                return;
            }
            catch
            {
                Thread.Sleep(100);
            }
        }
    }

    private static async Task ListenAsync(Action<IReadOnlyList<string>> onLaunchArgs, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                using var server = new NamedPipeServerStream(
                    PipeName,
                    PipeDirection.In,
                    maxNumberOfServerInstances: 1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
                await server.WaitForConnectionAsync(token);
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                readCts.CancelAfter(TimeSpan.FromSeconds(2));
                var payload = await ReadBoundedUtf8Async(server, MaxPayloadBytes, readCts.Token);
                if (payload is null)
                {
                    continue;
                }
                var args = JsonSerializer.Deserialize<string[]>(payload) ?? [];
                onLaunchArgs(args);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                if (!token.IsCancellationRequested)
                {
                    await Task.Delay(200, token);
                }
            }
        }
    }

    private static async Task<string?> ReadBoundedUtf8Async(Stream stream, int maxBytes, CancellationToken token)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(chunk, token);
            if (read == 0)
            {
                break;
            }
            total += read;
            if (total > maxBytes)
            {
                return null;
            }
            buffer.Write(chunk, 0, read);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }
}
