using System.Collections.Concurrent;
using System.Net;

namespace DataCommand;

/// <summary>
/// Non-blocking reverse DNS cache for turning raw remote IPs into readable domain names.
/// </summary>
public sealed class DnsResolver
{
    private readonly ConcurrentDictionary<string, string> _cache = new();
    private readonly ConcurrentDictionary<string, byte> _inFlight = new();

    public string ResolveCached(string ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || ip == "0.0.0.0" || ip == "::")
            return "";

        if (_cache.TryGetValue(ip, out var host))
            return host;

        if (_cache.Count > 4096)
            _cache.Clear();

        if (_inFlight.TryAdd(ip, 1))
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    using var cts = new CancellationTokenSource(1500);
                    var entry = await Dns.GetHostEntryAsync(ip).WaitAsync(cts.Token);
                    _cache[ip] = entry.HostName;
                }
                catch
                {
                    _cache[ip] = "";
                }
                finally
                {
                    _inFlight.TryRemove(ip, out _);
                }
            });
        }

        return "";
    }
}
