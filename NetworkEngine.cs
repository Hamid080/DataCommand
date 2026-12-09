using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace DataCommand;

/// <summary>
/// Real-time WinDivert + iphlpapi network engine:
/// - Tracks flows (PID <-> LocalPort/RemotePort/Proto) via WINDIVERT_LAYER_FLOW + GetExtendedTcpTable/UdpTable
/// - Intercepts non-loopback non-LAN packets via WINDIVERT_LAYER_NETWORK
/// - Accounts exact wire bytes per app/service
/// - Enforces Quarantine (drop + TCP TCB kill), Token-Bucket KB/s Throttling, and Unknown-App Alerts
/// </summary>
public sealed class NetworkEngine : IDisposable
{
    private readonly record struct FlowTuple(byte Protocol, ushort LocalPort, ushort RemotePort);
    private readonly record struct PortKey(byte Protocol, ushort LocalPort);

    private sealed class DelayedPacket
    {
        public required byte[] Data;
        public required uint Length;
        public required WINDIVERT_ADDRESS Addr;
        public required long ReleaseTicks;
        public required string IdentityKey;
        public required bool Outbound;
        public required bool UseProxyHandle;
        public required bool CountIntoSession;
    }

    private sealed class AppAccumulator
    {
        public required string IdentityKey;
        public ProcessIdentity LatestIdentity = new() { IdentityKey = "", DisplayName = "" };
        public readonly ConcurrentDictionary<int, byte> Pids = new();
        public readonly ConcurrentDictionary<string, int> RemoteHits = new();
        public readonly object BucketLock = new();
        public readonly ConcurrentQueue<DelayedPacket> PacedQueue = new();

        public double DownTokens;
        public double UpTokens;
        public long LastDownRefillTicks = Stopwatch.GetTimestamp();
        public long LastUpRefillTicks = Stopwatch.GetTimestamp();
        public long NextAllowedDownTicks;
        public long NextAllowedUpTicks;

        public long TotalDownBytes;
        public long TotalUpBytes;
        public long BlockedPackets;
        public long BlockedBytes;

        // Per-second rate computation
        public long WindowDownBytes;
        public long WindowUpBytes;
        public double SmoothedDownBps;
        public double SmoothedUpBps;

        public DateTime LastSeenUtc = DateTime.UtcNow;
        public long LastSeverTicks;
        public long LastAlertTicks;
        public int ActiveTcpCount;
        public int ActiveUdpCount;
        public string TopRemoteEndpoint = "";
    }

    private readonly ProcessIdentityService _identityService;
    private readonly PolicyEngine _policyEngine;
    private readonly DnsResolver _dnsResolver;

    private readonly ConcurrentDictionary<FlowTuple, int> _flowPidMap = new();
    private readonly ConcurrentDictionary<PortKey, int> _portPidMap = new();
    private readonly ConcurrentDictionary<string, AppAccumulator> _apps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, byte> _frozenPids = new();
    private readonly ConcurrentQueue<AttemptEvent> _recentEvents = new();
    private readonly ConcurrentQueue<PendingAlert> _pendingAlerts = new();
    private readonly ConcurrentDictionary<string, byte> _seenUnknownInMode = new(StringComparer.OrdinalIgnoreCase);

    private IntPtr _flowHandle = WinDivertNative.InvalidHandle;
    private IntPtr _netHandle = WinDivertNative.InvalidHandle;
    private IntPtr _proxyHandle = WinDivertNative.InvalidHandle;
    private readonly object _proxyHandleLock = new();
    private volatile HashSet<uint> _tunIfIndices = [];
    private volatile HashSet<ushort> _proxyPorts = [];
    private string _activeProxyFilter = "";
    private volatile bool _running;
    private volatile bool _winDivertActive;
    private string _engineStatus = "Initializing...";

    private Thread? _flowThread;
    private Thread? _netThread;
    private Thread? _proxyThread;
    private Thread? _pacingThread;
    private Thread? _housekeepingThread;

    private long _lastTickTimestamp = Stopwatch.GetTimestamp();
    private long _sessionTotalDownBytes;
    private long _sessionTotalUpBytes;
    private long _sessionBlockedBytes;
    private long _sessionBlockedPackets;
    private double _totalDownBps;
    private double _totalUpBps;

    public bool IsWinDivertActive => _winDivertActive;
    public bool HasActiveVpnTunnel => _tunIfIndices.Count > 0 || _proxyPorts.Count > 0;
    public string VpnInspectSummary => _tunIfIndices.Count > 0 && _proxyPorts.Count > 0
        ? $"VPN Deep-Inspect: TUN ({_tunIfIndices.Count}) + Proxy ({string.Join(",", _proxyPorts)})"
        : _tunIfIndices.Count > 0
            ? $"VPN Deep-Inspect: TUN Adapter ({_tunIfIndices.Count} active)"
            : _proxyPorts.Count > 0
                ? $"VPN Deep-Inspect: Local Proxy Port(s) {string.Join(", ", _proxyPorts)}"
                : "Direct Hotspot / No Active Tunnel";
    public string EngineStatus => _engineStatus;
    public long SessionTotalBytes => Interlocked.Read(ref _sessionTotalDownBytes) + Interlocked.Read(ref _sessionTotalUpBytes);
    public long SessionDownBytes => Interlocked.Read(ref _sessionTotalDownBytes);
    public long SessionUpBytes => Interlocked.Read(ref _sessionTotalUpBytes);
    public long SessionBlockedBytes => Interlocked.Read(ref _sessionBlockedBytes);
    public long SessionBlockedPackets => Interlocked.Read(ref _sessionBlockedPackets);
    public double TotalDownBps => _totalDownBps;
    public double TotalUpBps => _totalUpBps;
    public bool AlertOnUnknownApp { get; set; } = true;

    public event Action<AttemptEvent>? OnAttemptEvent;
    public event Action<PendingAlert>? OnPendingAlert;

    public NetworkEngine(ProcessIdentityService identityService, PolicyEngine policyEngine, DnsResolver dnsResolver)
    {
        _identityService = identityService;
        _policyEngine = policyEngine;
        _dnsResolver = dnsResolver;
    }

    public void Start()
    {
        if (_running) return;
        _running = true;

        // Seed existing TCP/UDP sockets & VPN TUN/Proxy state immediately
        RefreshSocketTable();
        RefreshVpnTopology([]);

        bool loaded = WinDivertNative.EnsureLoaded(out var loadStatus);
        if (loaded)
        {
            try
            {
                _flowHandle = WinDivertNative.WinDivertOpen(
                    "true",
                    WinDivertLayer.Flow,
                    0,
                    WinDivertFlags.Sniff | WinDivertFlags.RecvOnly);

                _netHandle = WinDivertNative.WinDivertOpen(
                    "!loopback and (tcp or udp)",
                    WinDivertLayer.Network,
                    0,
                    WinDivertFlags.None);

                if (_flowHandle != WinDivertNative.InvalidHandle && _netHandle != WinDivertNative.InvalidHandle)
                {
                    _winDivertActive = true;
                    _engineStatus = "FULL ENGINE: WinDivert Packet Shaper + VPN Deep-Inspect + Firewall";
                    _flowThread = new Thread(FlowLoop) { IsBackground = true, Name = "DC-FlowLoop", Priority = ThreadPriority.AboveNormal };
                    _netThread = new Thread(NetworkLoop) { IsBackground = true, Name = "DC-NetLoop", Priority = ThreadPriority.Highest };
                    _pacingThread = new Thread(PacingLoop) { IsBackground = true, Name = "DC-PacingLoop", Priority = ThreadPriority.AboveNormal };
                    _flowThread.Start();
                    _netThread.Start();
                    _pacingThread.Start();
                    EnsureProxyLoopStartedIfNeeded();
                }
                else
                {
                    CloseWinDivertHandles();
                    _winDivertActive = false;
                    _engineStatus = "FALLBACK ENGINE: Socket Table + Firewall + Service Control (WinDivert handle failed)";
                }
            }
            catch (Exception ex)
            {
                CloseWinDivertHandles();
                _winDivertActive = false;
                _engineStatus = $"FALLBACK ENGINE: WinDivert error ({ex.Message})";
            }
        }
        else
        {
            _winDivertActive = false;
            _engineStatus = loadStatus;
        }

        _housekeepingThread = new Thread(HousekeepingLoop) { IsBackground = true, Name = "DC-Housekeeping" };
        _housekeepingThread.Start();
    }

    public void Stop()
    {
        _running = false;
        CloseWinDivertHandles();

        // Resume any processes we froze so nothing is left suspended on exit
        foreach (var pid in _frozenPids.Keys.ToArray())
        {
            ProcessControl.ResumeProcess(pid, out _);
        }
        _frozenPids.Clear();

        _flowThread?.Join(800);
        _netThread?.Join(800);
        _proxyThread?.Join(800);
        _pacingThread?.Join(800);
        _housekeepingThread?.Join(800);
    }

    public void Dispose() => Stop();

    private void CloseWinDivertHandles()
    {
        if (_flowHandle != WinDivertNative.InvalidHandle)
        {
            WinDivertNative.WinDivertShutdown(_flowHandle, WinDivertShutdownHow.Both);
            WinDivertNative.WinDivertClose(_flowHandle);
            _flowHandle = WinDivertNative.InvalidHandle;
        }
        if (_netHandle != WinDivertNative.InvalidHandle)
        {
            WinDivertNative.WinDivertShutdown(_netHandle, WinDivertShutdownHow.Both);
            WinDivertNative.WinDivertClose(_netHandle);
            _netHandle = WinDivertNative.InvalidHandle;
        }
        CloseProxyHandle();
    }

    private void CloseProxyHandle()
    {
        lock (_proxyHandleLock)
        {
            if (_proxyHandle != WinDivertNative.InvalidHandle)
            {
                WinDivertNative.WinDivertShutdown(_proxyHandle, WinDivertShutdownHow.Both);
                WinDivertNative.WinDivertClose(_proxyHandle);
                _proxyHandle = WinDivertNative.InvalidHandle;
            }
            _activeProxyFilter = "";
        }
    }

    public void ClearSessionCounters()
    {
        Interlocked.Exchange(ref _sessionTotalDownBytes, 0);
        Interlocked.Exchange(ref _sessionTotalUpBytes, 0);
        Interlocked.Exchange(ref _sessionBlockedBytes, 0);
        Interlocked.Exchange(ref _sessionBlockedPackets, 0);
        foreach (var acc in _apps.Values)
        {
            Interlocked.Exchange(ref acc.TotalDownBytes, 0);
            Interlocked.Exchange(ref acc.TotalUpBytes, 0);
            Interlocked.Exchange(ref acc.BlockedBytes, 0);
            Interlocked.Exchange(ref acc.BlockedPackets, 0);
        }
    }

    public void ResetAlertHistory() => _seenUnknownInMode.Clear();

    public void MarkPidFrozen(int pid, bool frozen)
    {
        if (frozen) _frozenPids[pid] = 1;
        else _frozenPids.TryRemove(pid, out _);
    }

    public bool IsIdentityFrozen(IReadOnlyCollection<int> pids)
        => pids.Any(p => _frozenPids.ContainsKey(p));

    public int EnforceQuarantineNow(string identityKey)
    {
        if (!_apps.TryGetValue(identityKey, out var acc)) return 0;
        var pids = acc.Pids.Keys.ToHashSet();
        int severed = SocketTableMonitor.SeverTcpConnections(pids);
        if (severed > 0)
        {
            EmitEvent(new AttemptEvent(
                DateTime.Now,
                identityKey,
                acc.LatestIdentity.DisplayName,
                pids.FirstOrDefault(),
                "TCP",
                "*",
                0,
                "",
                "SEVERED",
                $"Closed {severed} active TCP socket(s)"));
        }
        return severed;
    }

    public List<AppTrafficSnapshot> GetSnapshots()
    {
        var list = new List<AppTrafficSnapshot>(_apps.Count);
        foreach (var acc in _apps.Values)
        {
            var id = acc.LatestIdentity;
            if (string.IsNullOrEmpty(id.IdentityKey)) continue;

            var (action, downKbps, upKbps, _) = _policyEngine.Evaluate(id);
            var pids = acc.Pids.Keys.OrderBy(p => p).ToArray();
            bool frozen = pids.Any(p => _frozenPids.ContainsKey(p));

            list.Add(new AppTrafficSnapshot
            {
                IdentityKey = id.IdentityKey,
                DisplayName = id.DisplayName,
                ExecutableName = id.ExecutableName,
                ExecutablePath = id.ExecutablePath,
                CompanyName = id.CompanyName,
                ServiceNamesDisplay = id.ServiceDisplayName,
                ParentName = id.ParentName,
                Category = id.Category,
                HogReason = id.HogReason,
                IsSystemProtected = id.IsSystemProtected,
                IsVpnCarrier = id.IsVpnCarrier,
                IsSelf = id.IsSelf,
                IsServiceHost = id.IsServiceHost,
                Action = action,
                DownLimitKbps = downKbps,
                UpLimitKbps = upKbps,
                IsFrozen = frozen,
                Pids = pids,
                DownBytesPerSec = acc.SmoothedDownBps,
                UpBytesPerSec = acc.SmoothedUpBps,
                TotalDownBytes = Interlocked.Read(ref acc.TotalDownBytes),
                TotalUpBytes = Interlocked.Read(ref acc.TotalUpBytes),
                BlockedPackets = Interlocked.Read(ref acc.BlockedPackets),
                BlockedBytes = Interlocked.Read(ref acc.BlockedBytes),
                ActiveTcpCount = acc.ActiveTcpCount,
                ActiveUdpCount = acc.ActiveUdpCount,
                TopRemoteEndpoint = acc.TopRemoteEndpoint,
                LastSeenUtc = acc.LastSeenUtc
            });
        }
        return list;
    }

    public List<AttemptEvent> GetRecentEvents() => _recentEvents.ToArray().Reverse().ToList();

    public bool TryDequeuePendingAlert(out PendingAlert? alert) => _pendingAlerts.TryDequeue(out alert);

    public List<SocketConnectionInfo> GetSocketsForIdentity(string identityKey)
    {
        if (!_apps.TryGetValue(identityKey, out var acc)) return [];
        var pids = acc.Pids.Keys.ToHashSet();
        return SocketTableMonitor.GetAllSockets()
            .Where(s => pids.Contains(s.Pid))
            .ToList();
    }

    private void FlowLoop()
    {
        var addr = new WINDIVERT_ADDRESS();
        while (_running)
        {
            if (!WinDivertNative.WinDivertRecvNoPacket(_flowHandle, IntPtr.Zero, 0, IntPtr.Zero, ref addr))
            {
                if (!_running) break;
                Thread.Sleep(5);
                continue;
            }

            if (addr.Layer != WinDivertLayer.Flow) continue;
            int pid = (int)addr.Flow.ProcessId;
            if (pid <= 0) continue;

            byte proto = addr.Flow.Protocol;
            ushort lport = addr.Flow.LocalPort;
            ushort rport = addr.Flow.RemotePort;
            var tuple = new FlowTuple(proto, lport, rport);
            var portKey = new PortKey(proto, lport);

            if (addr.Event == WinDivertEvent.FlowEstablished)
            {
                _flowPidMap[tuple] = pid;
                _portPidMap[portKey] = pid;

                // Ensure the identity is registered immediately when a connection starts
                var id = _identityService.Resolve(pid);
                var acc = GetOrCreateAccumulator(id, pid);
                acc.LastSeenUtc = DateTime.UtcNow;

                // If it's a blocked/quarantined app, check if we should emit an event or alert
                var (action, _, _, _) = _policyEngine.Evaluate(id);
                if (action == AppRuleAction.Quarantine && !id.IsSystemProtected && !id.IsSelf)
                {
                    MaybeTriggerAlert(acc, id, "*", rport, proto == 6 ? "TCP" : "UDP");
                }
            }
            else if (addr.Event == WinDivertEvent.FlowDeleted)
            {
                _flowPidMap.TryRemove(tuple, out _);
            }
        }
    }

    private void NetworkLoop()
    {
        byte[] packet = new byte[65536];
        var addr = new WINDIVERT_ADDRESS();

        while (_running)
        {
            if (!WinDivertNative.WinDivertRecv(_netHandle, packet, (uint)packet.Length, out uint recvLen, ref addr))
            {
                if (!_running) break;
                Thread.Sleep(1);
                continue;
            }

            if (recvLen < 20)
            {
                WinDivertNative.WinDivertSend(_netHandle, packet, recvLen, out _, ref addr);
                continue;
            }

            if (!TryParsePacket(packet, (int)recvLen, addr.Outbound,
                    out byte proto, out ushort localPort, out ushort remotePort, out IPAddress? remoteIp))
            {
                WinDivertNative.WinDivertSend(_netHandle, packet, recvLen, out _, ref addr);
                continue;
            }

            // Never block or meter local LAN / phone hotspot gateway / loopback / multicast
            if (remoteIp != null && IsLocalOrMulticast(remoteIp))
            {
                WinDivertNative.WinDivertSend(_netHandle, packet, recvLen, out _, ref addr);
                continue;
            }

            int pid = ResolvePacketPid(proto, localPort, remotePort);
            var id = _identityService.Resolve(pid);
            var acc = GetOrCreateAccumulator(id, pid);
            acc.LastSeenUtc = DateTime.UtcNow;

            string remoteStr = remoteIp?.ToString() ?? "?";
            if (remoteIp != null && remotePort > 0)
            {
                string ep = $"{remoteStr}:{remotePort}";
                acc.RemoteHits.AddOrUpdate(ep, 1, (_, c) => c + 1);
                if (string.IsNullOrEmpty(acc.TopRemoteEndpoint))
                    acc.TopRemoteEndpoint = ep;
                _dnsResolver.ResolveCached(remoteStr);
            }

            var (action, downKbps, upKbps, isAuto) = _policyEngine.Evaluate(id);

            // Anti-double-count for VPN carriers: when a TUN adapter or local proxy is active,
            // real apps' inner packets are already counted/controlled on the TUN/proxy interface,
            // so the outer encrypted carrier flow on the physical NIC shouldn't double-count session total.
            bool isOuterCarrierEnvelope = id.IsVpnCarrier && HasActiveVpnTunnel && !_tunIfIndices.Contains(addr.Network.IfIdx);

            if (action == AppRuleAction.Quarantine)
            {
                // Drop packet!
                Interlocked.Add(ref acc.BlockedBytes, recvLen);
                Interlocked.Increment(ref acc.BlockedPackets);
                Interlocked.Add(ref _sessionBlockedBytes, recvLen);
                Interlocked.Increment(ref _sessionBlockedPackets);

                MaybeLogAndSeverQuarantined(acc, id, pid, proto, remoteStr, remotePort, isAuto);
                continue;
            }

            if (action == AppRuleAction.Throttle)
            {
                int limitKbps = addr.Outbound ? upKbps : downKbps;
                if (limitKbps > 0)
                {
                    HandleThrottledPacket(acc, id, packet, recvLen, addr, limitKbps,
                        addr.Outbound, useProxyHandle: false, countIntoSession: !isOuterCarrierEnvelope);
                    continue;
                }
            }

            // Allow: reinject immediately and account bytes
            if (WinDivertNative.WinDivertSend(_netHandle, packet, recvLen, out _, ref addr))
            {
                RecordPassedBytes(acc, addr.Outbound, recvLen, countIntoSession: !isOuterCarrierEnvelope);
            }
        }
    }

    private void ProxyLoop()
    {
        byte[] packet = new byte[65536];
        var addr = new WINDIVERT_ADDRESS();

        while (_running)
        {
            IntPtr h;
            lock (_proxyHandleLock) h = _proxyHandle;
            if (h == WinDivertNative.InvalidHandle)
            {
                Thread.Sleep(250);
                continue;
            }

            if (!WinDivertNative.WinDivertRecv(h, packet, (uint)packet.Length, out uint recvLen, ref addr))
            {
                if (!_running) break;
                Thread.Sleep(2);
                continue;
            }

            if (recvLen < 20 || !TryParseLoopbackTcpPorts(packet, (int)recvLen, out ushort srcPort, out ushort dstPort))
            {
                WinDivertNative.WinDivertSend(h, packet, recvLen, out _, ref addr);
                continue;
            }

            var proxyPorts = _proxyPorts;
            bool isFromProxyToClient = proxyPorts.Contains(srcPort);
            bool isFromClientToProxy = proxyPorts.Contains(dstPort);
            if (!isFromProxyToClient && !isFromClientToProxy)
            {
                WinDivertNative.WinDivertSend(h, packet, recvLen, out _, ref addr);
                continue;
            }

            // On loopback proxy connections:
            //   Client -> Proxy (Upload): srcPort = client's ephemeral port, dstPort = proxy port
            //   Proxy -> Client (Download): srcPort = proxy port, dstPort = client's ephemeral port
            bool isClientUpload = isFromClientToProxy && !isFromProxyToClient;
            ushort clientLocalPort = isClientUpload ? srcPort : dstPort;
            ushort proxyPort = isClientUpload ? dstPort : srcPort;

            int pid = ResolvePacketPid(6, clientLocalPort, proxyPort);
            if (pid <= 0)
            {
                WinDivertNative.WinDivertSend(h, packet, recvLen, out _, ref addr);
                continue;
            }

            var id = _identityService.Resolve(pid);
            if (id.IsVpnCarrier)
            {
                WinDivertNative.WinDivertSend(h, packet, recvLen, out _, ref addr);
                continue;
            }

            var acc = GetOrCreateAccumulator(id, pid);
            acc.LastSeenUtc = DateTime.UtcNow;
            string ep = $"127.0.0.1:{proxyPort} (VPN Proxy)";
            if (string.IsNullOrEmpty(acc.TopRemoteEndpoint))
                acc.TopRemoteEndpoint = ep;

            var (action, downKbps, upKbps, isAuto) = _policyEngine.Evaluate(id);
            if (action == AppRuleAction.Quarantine)
            {
                Interlocked.Add(ref acc.BlockedBytes, recvLen);
                Interlocked.Increment(ref acc.BlockedPackets);
                Interlocked.Add(ref _sessionBlockedBytes, recvLen);
                Interlocked.Increment(ref _sessionBlockedPackets);

                MaybeLogAndSeverQuarantined(acc, id, pid, 6, "127.0.0.1", proxyPort, isAuto);
                continue;
            }

            if (action == AppRuleAction.Throttle)
            {
                int limitKbps = isClientUpload ? upKbps : downKbps;
                if (limitKbps > 0)
                {
                    HandleThrottledPacket(acc, id, packet, recvLen, addr, limitKbps,
                        isClientUpload, useProxyHandle: true, countIntoSession: true);
                    continue;
                }
            }

            if (WinDivertNative.WinDivertSend(h, packet, recvLen, out _, ref addr))
            {
                RecordPassedBytes(acc, isClientUpload, recvLen, countIntoSession: true);
            }
        }
    }

    private void HandleThrottledPacket(
        AppAccumulator acc, ProcessIdentity id, byte[] packet, uint len, WINDIVERT_ADDRESS addr,
        int limitKbps, bool isOutboundDirection, bool useProxyHandle, bool countIntoSession)
    {
        double bytesPerSec = Math.Max(1024.0, limitKbps * 1024.0);
        double maxBurst = Math.Max(len * 2.0, bytesPerSec * 0.25);
        long nowTicks = Stopwatch.GetTimestamp();
        double freq = Stopwatch.Frequency;

        bool sendNow = false;
        long releaseTicks = nowTicks;

        lock (acc.BucketLock)
        {
            double tokens = isOutboundDirection ? acc.UpTokens : acc.DownTokens;
            long lastTicks = isOutboundDirection ? acc.LastUpRefillTicks : acc.LastDownRefillTicks;
            long nextAllowedTicks = isOutboundDirection ? acc.NextAllowedUpTicks : acc.NextAllowedDownTicks;

            double elapsedSec = Math.Max(0, (nowTicks - lastTicks) / freq);
            tokens = Math.Min(maxBurst, tokens + elapsedSec * bytesPerSec);
            lastTicks = nowTicks;

            if (tokens >= len && acc.PacedQueue.IsEmpty)
            {
                tokens -= len;
                sendNow = true;
            }
            else if (acc.PacedQueue.Count < 24)
            {
                double waitSec = len / bytesPerSec;
                long baseTicks = Math.Max(nowTicks, nextAllowedTicks);
                long maxAhead = (long)(0.16 * freq); // never build >160ms queue bloat
                if (baseTicks - nowTicks > maxAhead)
                {
                    // Tail-drop to force TCP congestion window backoff
                    if (isOutboundDirection) { acc.UpTokens = tokens; acc.LastUpRefillTicks = lastTicks; }
                    else { acc.DownTokens = tokens; acc.LastDownRefillTicks = lastTicks; }
                    Interlocked.Add(ref acc.BlockedBytes, len);
                    Interlocked.Increment(ref acc.BlockedPackets);
                    return;
                }
                releaseTicks = baseTicks + (long)(waitSec * freq);
                nextAllowedTicks = releaseTicks;
                tokens = Math.Max(0, tokens - len);
            }
            else
            {
                // Queue full: drop packet cleanly so TCP backs off
                if (isOutboundDirection) { acc.UpTokens = tokens; acc.LastUpRefillTicks = lastTicks; }
                else { acc.DownTokens = tokens; acc.LastDownRefillTicks = lastTicks; }
                Interlocked.Add(ref acc.BlockedBytes, len);
                Interlocked.Increment(ref acc.BlockedPackets);
                return;
            }

            if (isOutboundDirection)
            {
                acc.UpTokens = tokens;
                acc.LastUpRefillTicks = lastTicks;
                acc.NextAllowedUpTicks = nextAllowedTicks;
            }
            else
            {
                acc.DownTokens = tokens;
                acc.LastDownRefillTicks = lastTicks;
                acc.NextAllowedDownTicks = nextAllowedTicks;
            }
        }

        if (sendNow)
        {
            IntPtr h = useProxyHandle ? _proxyHandle : _netHandle;
            if (h != WinDivertNative.InvalidHandle && WinDivertNative.WinDivertSend(h, packet, len, out _, ref addr))
            {
                RecordPassedBytes(acc, isOutboundDirection, len, countIntoSession);
            }
        }
        else
        {
            byte[] copy = GC.AllocateUninitializedArray<byte>((int)len);
            Buffer.BlockCopy(packet, 0, copy, 0, (int)len);
            acc.PacedQueue.Enqueue(new DelayedPacket
            {
                Data = copy,
                Length = len,
                Addr = addr,
                ReleaseTicks = releaseTicks,
                IdentityKey = id.IdentityKey,
                Outbound = isOutboundDirection,
                UseProxyHandle = useProxyHandle,
                CountIntoSession = countIntoSession
            });
        }
    }

    private void PacingLoop()
    {
        while (_running)
        {
            long now = Stopwatch.GetTimestamp();
            bool sentAny = false;

            foreach (var acc in _apps.Values)
            {
                while (acc.PacedQueue.TryPeek(out var pkt))
                {
                    var (action, _, _, _) = _policyEngine.Evaluate(acc.LatestIdentity);
                    if (action == AppRuleAction.Quarantine)
                    {
                        acc.PacedQueue.TryDequeue(out _);
                        continue;
                    }
                    if (action == AppRuleAction.Allow || pkt.ReleaseTicks <= now)
                    {
                        if (acc.PacedQueue.TryDequeue(out pkt))
                        {
                            IntPtr sendHandle = pkt.UseProxyHandle ? _proxyHandle : _netHandle;
                            if (sendHandle != WinDivertNative.InvalidHandle &&
                                WinDivertNative.WinDivertSend(sendHandle, pkt.Data, pkt.Length, out _, ref pkt.Addr))
                            {
                                RecordPassedBytes(acc, pkt.Outbound, pkt.Length, pkt.CountIntoSession);
                            }
                            sentAny = true;
                        }
                    }
                    else
                    {
                        break;
                    }
                }
            }

            if (!sentAny)
                Thread.Sleep(4);
        }
    }

    private void HousekeepingLoop()
    {
        while (_running)
        {
            Thread.Sleep(1000);
            if (!_running) break;

            try
            {
                RefreshSocketTable();
                UpdateRates();
            }
            catch
            {
                // Keep background loop resilient
            }
        }
    }

    private void RefreshSocketTable()
    {
        var sockets = SocketTableMonitor.GetAllSockets();
        RefreshVpnTopology(sockets);
        var proxyPorts = _proxyPorts;

        var tcpCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var udpCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var alivePids = new HashSet<int>();

        foreach (var s in sockets)
        {
            if (s.Pid <= 0) continue;
            alivePids.Add(s.Pid);

            _portPidMap[new PortKey(s.Protocol, s.LocalPort)] = s.Pid;
            if (s.Protocol == 6 && s.RemotePort > 0)
                _flowPidMap[new FlowTuple(s.Protocol, s.LocalPort, s.RemotePort)] = s.Pid;

            bool isProxyLoopback = s.Protocol == 6 && s.RemotePort > 0 &&
                IPAddress.IsLoopback(s.RemoteAddress) && proxyPorts.Contains(s.RemotePort);

            // Skip LISTEN / unbound 0.0.0.0 / non-proxy LAN for UI active count & fallback quarantine check
            bool hasRemote = (s.RemotePort > 0 && !IsLocalOrMulticast(s.RemoteAddress)) || isProxyLoopback;
            if (!hasRemote && s.Protocol == 6) continue;

            var id = _identityService.Resolve(s.Pid);
            if (isProxyLoopback && id.IsVpnCarrier) continue;

            var acc = GetOrCreateAccumulator(id, s.Pid);

            if (s.Protocol == 6)
                tcpCounts[id.IdentityKey] = tcpCounts.GetValueOrDefault(id.IdentityKey) + 1;
            else
                udpCounts[id.IdentityKey] = udpCounts.GetValueOrDefault(id.IdentityKey) + 1;

            if (hasRemote)
            {
                string ep = isProxyLoopback
                    ? $"127.0.0.1:{s.RemotePort} (VPN Proxy)"
                    : $"{s.RemoteAddress}:{s.RemotePort}";
                if (string.IsNullOrEmpty(acc.TopRemoteEndpoint))
                    acc.TopRemoteEndpoint = ep;
                acc.LastSeenUtc = DateTime.UtcNow;

                // Enforce active TCP termination even in fallback mode or when newly switched to Quarantine
                var (action, _, _, isAuto) = _policyEngine.Evaluate(id);
                if (action == AppRuleAction.Quarantine && !id.IsSystemProtected && !id.IsSelf && s.Protocol == 6)
                {
                    MaybeLogAndSeverQuarantined(acc, id, s.Pid, 6, s.RemoteAddress.ToString(), s.RemotePort, isAuto);
                }
            }
        }

        foreach (var acc in _apps.Values)
        {
            acc.ActiveTcpCount = tcpCounts.GetValueOrDefault(acc.IdentityKey);
            acc.ActiveUdpCount = udpCounts.GetValueOrDefault(acc.IdentityKey);

            // Refresh top remote endpoint from hits
            if (!acc.RemoteHits.IsEmpty)
            {
                var top = acc.RemoteHits.OrderByDescending(kv => kv.Value).FirstOrDefault();
                if (!string.IsNullOrEmpty(top.Key))
                {
                    string ipOnly = ExtractIpFromEndpoint(top.Key);
                    string host = _dnsResolver.ResolveCached(ipOnly);
                    acc.TopRemoteEndpoint = string.IsNullOrEmpty(host) ? top.Key : $"{host} ({top.Key})";
                }
            }
        }

        _identityService.PruneDeadPids(alivePids);
    }

    private void UpdateRates()
    {
        long now = Stopwatch.GetTimestamp();
        double dt = Math.Max(0.25, (now - _lastTickTimestamp) / (double)Stopwatch.Frequency);
        _lastTickTimestamp = now;

        double totalDown = 0;
        double totalUp = 0;
        bool hasTunnel = HasActiveVpnTunnel;

        foreach (var acc in _apps.Values)
        {
            long d = Interlocked.Exchange(ref acc.WindowDownBytes, 0);
            long u = Interlocked.Exchange(ref acc.WindowUpBytes, 0);

            double instDown = d / dt;
            double instUp = u / dt;

            acc.SmoothedDownBps = instDown > 0 ? instDown : acc.SmoothedDownBps * 0.25;
            acc.SmoothedUpBps = instUp > 0 ? instUp : acc.SmoothedUpBps * 0.25;
            if (acc.SmoothedDownBps < 5) acc.SmoothedDownBps = 0;
            if (acc.SmoothedUpBps < 5) acc.SmoothedUpBps = 0;

            if (!(hasTunnel && acc.LatestIdentity.IsVpnCarrier))
            {
                totalDown += instDown;
                totalUp += instUp;
            }
        }

        _totalDownBps = totalDown;
        _totalUpBps = totalUp;
    }

    private void RecordPassedBytes(AppAccumulator acc, bool outbound, uint len, bool countIntoSession)
    {
        if (outbound)
        {
            Interlocked.Add(ref acc.TotalUpBytes, len);
            Interlocked.Add(ref acc.WindowUpBytes, len);
            if (countIntoSession)
                Interlocked.Add(ref _sessionTotalUpBytes, len);
        }
        else
        {
            Interlocked.Add(ref acc.TotalDownBytes, len);
            Interlocked.Add(ref acc.WindowDownBytes, len);
            if (countIntoSession)
                Interlocked.Add(ref _sessionTotalDownBytes, len);
        }
    }

    private void RefreshVpnTopology(List<SocketConnectionInfo> sockets)
    {
        // 1. Detect active TUN/Wintun/WireGuard/OpenVPN interface indices
        var tunIndices = new HashSet<uint>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                string desc = $"{nic.Name} {nic.Description}";
                bool isTun = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                    desc.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Mullvad", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("OpenVPN", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Sing-box", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Clash", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("CloudflareWARP", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("ProtonVPN", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Amnezia", StringComparison.OrdinalIgnoreCase);

                if (!isTun) continue;
                try
                {
                    var ipProps = nic.GetIPProperties();
                    if (nic.Supports(NetworkInterfaceComponent.IPv4))
                    {
                        int idx4 = ipProps.GetIPv4Properties().Index;
                        if (idx4 > 0) tunIndices.Add((uint)idx4);
                    }
                    if (nic.Supports(NetworkInterfaceComponent.IPv6))
                    {
                        int idx6 = ipProps.GetIPv6Properties().Index;
                        if (idx6 > 0) tunIndices.Add((uint)idx6);
                    }
                }
                catch { }
            }
        }
        catch { }
        _tunIfIndices = tunIndices;

        // 2. Detect local listening proxy ports owned by VPN/Proxy processes (v2ray/xray/clash/sing-box/nekobox/ss)
        var detectedPorts = new HashSet<ushort>();
        foreach (var s in sockets)
        {
            if (s.Protocol != 6 || s.StateName != "LISTEN" || s.LocalPort == 0) continue;
            if (!IPAddress.IsLoopback(s.LocalAddress) && !s.LocalAddress.Equals(IPAddress.Any) && !s.LocalAddress.Equals(IPAddress.IPv6Any))
                continue;

            var id = _identityService.Resolve(s.Pid);
            if (id.IsVpnCarrier)
            {
                detectedPorts.Add(s.LocalPort);
            }
        }
        _proxyPorts = detectedPorts;

        if (_winDivertActive)
            EnsureProxyLoopStartedIfNeeded();
    }

    private void EnsureProxyLoopStartedIfNeeded()
    {
        var ports = _proxyPorts;
        string desiredFilter = ports.Count == 0
            ? ""
            : $"loopback and tcp and ({string.Join(" or ", ports.OrderBy(p => p).Take(12).Select(p => $"tcp.DstPort == {p} or tcp.SrcPort == {p}"))})";

        if (desiredFilter == _activeProxyFilter) return;

        lock (_proxyHandleLock)
        {
            if (desiredFilter == _activeProxyFilter) return;

            if (_proxyHandle != WinDivertNative.InvalidHandle)
            {
                WinDivertNative.WinDivertShutdown(_proxyHandle, WinDivertShutdownHow.Both);
                WinDivertNative.WinDivertClose(_proxyHandle);
                _proxyHandle = WinDivertNative.InvalidHandle;
            }

            _activeProxyFilter = desiredFilter;
            if (!string.IsNullOrEmpty(desiredFilter))
            {
                _proxyHandle = WinDivertNative.WinDivertOpen(
                    desiredFilter,
                    WinDivertLayer.Network,
                    1,
                    WinDivertFlags.None);

                if (_proxyHandle != WinDivertNative.InvalidHandle && _proxyThread == null)
                {
                    _proxyThread = new Thread(ProxyLoop) { IsBackground = true, Name = "DC-ProxyLoop", Priority = ThreadPriority.AboveNormal };
                    _proxyThread.Start();
                }
            }
        }
    }

    private static bool TryParseLoopbackTcpPorts(byte[] buf, int len, out ushort srcPort, out ushort dstPort)
    {
        srcPort = 0;
        dstPort = 0;
        int version = (buf[0] >> 4) & 0x0F;
        if (version == 4)
        {
            int ihl = (buf[0] & 0x0F) * 4;
            if (ihl < 20 || len < ihl + 4 || buf[9] != 6) return false;
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(ihl, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(ihl + 2, 2));
            return true;
        }
        if (version == 6 && len >= 44 && buf[6] == 6)
        {
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(40, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(42, 2));
            return true;
        }
        return false;
    }

    private int ResolvePacketPid(byte proto, ushort localPort, ushort remotePort)
    {
        if (_flowPidMap.TryGetValue(new FlowTuple(proto, localPort, remotePort), out int pid))
            return pid;
        if (_portPidMap.TryGetValue(new PortKey(proto, localPort), out pid))
            return pid;
        return 0;
    }

    private AppAccumulator GetOrCreateAccumulator(ProcessIdentity id, int pid)
    {
        var acc = _apps.GetOrAdd(id.IdentityKey, key => new AppAccumulator
        {
            IdentityKey = key,
            LatestIdentity = id
        });
        acc.LatestIdentity = id;
        if (pid > 0) acc.Pids[pid] = 1;
        return acc;
    }

    private void MaybeLogAndSeverQuarantined(AppAccumulator acc, ProcessIdentity id, int pid, byte proto, string remoteIp, ushort remotePort, bool isAuto)
    {
        long now = Stopwatch.GetTimestamp();
        long prev = Interlocked.Read(ref acc.LastSeverTicks);
        if ((now - prev) > Stopwatch.Frequency * 2)
        {
            if (Interlocked.CompareExchange(ref acc.LastSeverTicks, now, prev) == prev)
            {
                if (proto == 6 && pid > 4)
                {
                    _ = Task.Run(() => SocketTableMonitor.SeverTcpConnections(new HashSet<int> { pid }));
                }
                string protoName = proto == 6 ? "TCP" : "UDP";
                string host = _dnsResolver.ResolveCached(remoteIp);
                EmitEvent(new AttemptEvent(
                    DateTime.Now,
                    id.IdentityKey,
                    id.DisplayName,
                    pid,
                    protoName,
                    remoteIp,
                    remotePort,
                    host,
                    isAuto ? "AUTO-BLOCKED" : "QUARANTINED",
                    !string.IsNullOrEmpty(id.HogReason) ? id.HogReason : $"Blocked under {_policyEngine.Mode} mode"));

                MaybeTriggerAlert(acc, id, remoteIp, remotePort, protoName);
            }
        }
    }

    private void MaybeTriggerAlert(AppAccumulator acc, ProcessIdentity id, string remoteIp, ushort remotePort, string protoName)
    {
        if (!AlertOnUnknownApp || id.IsSystemProtected || id.IsSelf) return;
        // Don't spam alerts for the exact same identity repeatedly in this mode
        if (!_seenUnknownInMode.TryAdd(id.IdentityKey, 1)) return;

        long now = Stopwatch.GetTimestamp();
        if (now - acc.LastAlertTicks < Stopwatch.Frequency * 5) return;
        acc.LastAlertTicks = now;

        string host = remoteIp != "*" ? _dnsResolver.ResolveCached(remoteIp) : "";
        string remoteDisp = string.IsNullOrEmpty(host) ? $"{remoteIp}:{remotePort} ({protoName})" : $"{host} ({remoteIp}:{remotePort})";

        var alert = new PendingAlert(
            id.IdentityKey,
            id.DisplayName,
            id.ExecutablePath,
            id.ServiceDisplayName,
            id.Pid,
            remoteDisp,
            id.Category,
            id.HogReason,
            DateTime.UtcNow);

        _pendingAlerts.Enqueue(alert);
        OnPendingAlert?.Invoke(alert);
    }

    private void EmitEvent(AttemptEvent ev)
    {
        _recentEvents.Enqueue(ev);
        while (_recentEvents.Count > 300)
            _recentEvents.TryDequeue(out _);
        OnAttemptEvent?.Invoke(ev);
    }

    private static string ExtractIpFromEndpoint(string endpoint)
    {
        int lastColon = endpoint.LastIndexOf(':');
        return lastColon > 0 ? endpoint[..lastColon] : endpoint;
    }

    private static bool TryParsePacket(
        byte[] buf, int len, bool outbound,
        out byte proto, out ushort localPort, out ushort remotePort, out IPAddress? remoteIp)
    {
        proto = 0;
        localPort = 0;
        remotePort = 0;
        remoteIp = null;

        int version = (buf[0] >> 4) & 0x0F;
        if (version == 4)
        {
            int ihl = (buf[0] & 0x0F) * 4;
            if (ihl < 20 || len < ihl + 4) return false;
            proto = buf[9];
            if (proto != 6 && proto != 17) return false;

            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(ihl, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(ihl + 2, 2));
            if (outbound)
            {
                localPort = srcPort;
                remotePort = dstPort;
                remoteIp = new IPAddress(buf.AsSpan(16, 4));
            }
            else
            {
                localPort = dstPort;
                remotePort = srcPort;
                remoteIp = new IPAddress(buf.AsSpan(12, 4));
            }
            return true;
        }

        if (version == 6 && len >= 44)
        {
            proto = buf[6];
            if (proto != 6 && proto != 17) return false;

            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(40, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(42, 2));
            if (outbound)
            {
                localPort = srcPort;
                remotePort = dstPort;
                remoteIp = new IPAddress(buf.AsSpan(24, 16));
            }
            else
            {
                localPort = dstPort;
                remotePort = srcPort;
                remoteIp = new IPAddress(buf.AsSpan(8, 16));
            }
            return true;
        }

        return false;
    }

    public static bool IsLocalOrMulticast(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!ip.TryWriteBytes(b, out _)) return false;
            if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] >= 224) return true; // Multicast / broadcast
            return false;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) return true;
            Span<byte> b = stackalloc byte[16];
            if (ip.TryWriteBytes(b, out _) && (b[0] & 0xFE) == 0xFC) return true; // fc00::/7 ULA
        }
        return false;
    }
}
