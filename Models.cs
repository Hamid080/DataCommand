using System.Net;

namespace DataCommand;

public enum ShieldMode
{
    MonitorOnly = 0,
    SmartHotspot = 1,
    Restricted = 2
}

public enum AppRuleAction
{
    Allow = 0,
    Throttle = 1,
    Quarantine = 2
}

public enum AppCategory
{
    Unknown = 0,
    Essential,
    VpnTunnel,
    Browser,
    WindowsUpdate,
    Telemetry,
    CloudSync,
    StoreAndTransfer,
    GameLauncher,
    AppUpdater,
    Messaging,
    Media
}

public sealed class AppRule
{
    public string IdentityKey { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string ExePath { get; set; } = "";
    public string ServiceName { get; set; } = "";
    public AppRuleAction Action { get; set; } = AppRuleAction.Allow;
    public int DownLimitKbps { get; set; } = 64;
    public int UpLimitKbps { get; set; } = 32;
    public bool IsUserDefined { get; set; } = true;
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;

    public AppRule Clone() => new()
    {
        IdentityKey = IdentityKey,
        DisplayName = DisplayName,
        ExePath = ExePath,
        ServiceName = ServiceName,
        Action = Action,
        DownLimitKbps = DownLimitKbps,
        UpLimitKbps = UpLimitKbps,
        IsUserDefined = IsUserDefined,
        UpdatedUtc = UpdatedUtc
    };
}

public sealed class ProcessIdentity
{
    public int Pid { get; init; }
    public string IdentityKey { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string ExecutableName { get; init; } = "";
    public string ExecutablePath { get; init; } = "";
    public string CompanyName { get; init; } = "";
    public string ParentName { get; init; } = "";
    public string[] ServiceNames { get; init; } = [];
    public string ServiceDisplayName { get; init; } = "";
    public AppCategory Category { get; init; } = AppCategory.Unknown;
    public string HogReason { get; init; } = "";
    public bool IsSystemProtected { get; init; }
    public bool IsVpnCarrier { get; init; }
    public bool IsSelf { get; init; }
    public bool IsServiceHost => ExecutableName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase);
}

public sealed record SocketConnectionInfo(
    int Pid,
    byte Protocol, // 6=TCP, 17=UDP
    IPAddress LocalAddress,
    ushort LocalPort,
    IPAddress RemoteAddress,
    ushort RemotePort,
    string StateName);

public sealed class AppTrafficSnapshot
{
    public required string IdentityKey { get; init; }
    public required string DisplayName { get; init; }
    public required string ExecutableName { get; init; }
    public required string ExecutablePath { get; init; }
    public required string CompanyName { get; init; }
    public required string ServiceNamesDisplay { get; init; }
    public required string ParentName { get; init; }
    public required AppCategory Category { get; init; }
    public required string HogReason { get; init; }
    public required bool IsSystemProtected { get; init; }
    public required bool IsVpnCarrier { get; init; }
    public required bool IsSelf { get; init; }
    public required bool IsServiceHost { get; init; }
    public required AppRuleAction Action { get; init; }
    public required int DownLimitKbps { get; init; }
    public required int UpLimitKbps { get; init; }
    public required bool IsFrozen { get; init; }
    public required int[] Pids { get; init; }
    public required double DownBytesPerSec { get; init; }
    public required double UpBytesPerSec { get; init; }
    public required long TotalDownBytes { get; init; }
    public required long TotalUpBytes { get; init; }
    public required long BlockedPackets { get; init; }
    public required long BlockedBytes { get; init; }
    public required int ActiveTcpCount { get; init; }
    public required int ActiveUdpCount { get; init; }
    public required string TopRemoteEndpoint { get; init; }
    public required DateTime LastSeenUtc { get; init; }

    public double TotalRateBps => DownBytesPerSec + UpBytesPerSec;
    public long TotalBytes => TotalDownBytes + TotalUpBytes;
}

public sealed record AttemptEvent(
    DateTime TimestampLocal,
    string IdentityKey,
    string DisplayName,
    int Pid,
    string Protocol,
    string RemoteIp,
    ushort RemotePort,
    string RemoteHost,
    string Outcome,
    string Reason);

public sealed record PendingAlert(
    string IdentityKey,
    string DisplayName,
    string ExePath,
    string ServiceInfo,
    int Pid,
    string RemoteDisplay,
    AppCategory Category,
    string HogReason,
    DateTime CreatedUtc);

public sealed class NetworkStatusInfo
{
    public string InterfaceName { get; init; } = "Disconnected";
    public string InterfaceType { get; init; } = "";
    public string SsidOrProfile { get; init; } = "";
    public string GatewayIp { get; init; } = "";
    public bool IsConnected { get; init; }
    public bool LooksLikeHotspot { get; init; }
    public string HotspotHint { get; init; } = "";
    public bool? IsWindowsMetered { get; init; } // true=Fixed/Metered, false=Unrestricted, null=Unknown
    public string MeterSource { get; init; } = "";
}
