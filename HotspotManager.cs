using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace DataCommand;

/// <summary>
/// Detects smartphone hotspots (Wi-Fi / iPhone / Android / USB RNDIS / Bluetooth),
/// checks whether Windows 11 considers the connection Unlimited vs Metered (Cost=Fixed),
/// forces Metered mode, and provides 1-click Windows background-hog service suppression.
/// </summary>
public static partial class HotspotManager
{
    private static readonly string[] HotspotKeywords =
    [
        "iphone", "android", "galaxy", "pixel", "xiaomi", "redmi", "poco",
        "oneplus", "hotspot", "tether", "rndis", "apple mobile device", "phone", "huawei", "oppo", "vivo", "realme"
    ];

    public static NetworkStatusInfo ProbeActiveLink()
    {
        try
        {
            NetworkInterface? physicalCandidate = null;
            NetworkInterface? fallbackCandidate = null;

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                var ipProps = nic.GetIPProperties();
                bool hasGateway = ipProps.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork);
                if (!hasGateway) continue;

                string combined = $"{nic.Name} {nic.Description}";
                bool looksTunnel = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                    combined.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("Mullvad", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("OpenVPN", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("Sing-box", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
                    combined.Contains("Virtual", StringComparison.OrdinalIgnoreCase);

                if (!looksTunnel && physicalCandidate == null)
                    physicalCandidate = nic;
                else if (fallbackCandidate == null)
                    fallbackCandidate = nic;
            }

            var active = physicalCandidate ?? fallbackCandidate;
            if (active == null)
            {
                return new NetworkStatusInfo { IsConnected = false, InterfaceName = "Offline / No Gateway" };
            }

            string gw = active.GetIPProperties().GatewayAddresses
                .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? "";

            string ssid = "";
            string wlanProfile = "";
            bool? metered = null;
            string meterSource = "";

            if (active.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
            {
                (ssid, wlanProfile) = QueryActiveWlanSsid();
                if (!string.IsNullOrEmpty(wlanProfile))
                {
                    metered = QueryWlanProfileMetered(wlanProfile);
                    meterSource = $"Wi-Fi profile '{wlanProfile}'";
                }
            }
            else
            {
                metered = QueryDefaultMediaCostMetered(active.NetworkInterfaceType);
                meterSource = "Windows DefaultMediaCost";
            }

            string hint = DetectHotspotHint(active, ssid, gw);

            return new NetworkStatusInfo
            {
                IsConnected = true,
                InterfaceName = active.Name,
                InterfaceType = active.NetworkInterfaceType.ToString(),
                SsidOrProfile = !string.IsNullOrEmpty(ssid) ? ssid : active.Description,
                GatewayIp = gw,
                LooksLikeHotspot = !string.IsNullOrEmpty(hint),
                HotspotHint = hint,
                IsWindowsMetered = metered,
                MeterSource = meterSource
            };
        }
        catch
        {
            return new NetworkStatusInfo { IsConnected = false, InterfaceName = "Probe Error" };
        }
    }

    public static bool ForceWindowsMetered(out string statusMessage)
    {
        var info = ProbeActiveLink();
        bool changedAny = false;
        var notes = new List<string>();

        if (!string.IsNullOrEmpty(info.SsidOrProfile) &&
            info.InterfaceType.Contains("Wireless", StringComparison.OrdinalIgnoreCase))
        {
            var (_, profile) = QueryActiveWlanSsid();
            string targetProfile = !string.IsNullOrEmpty(profile) ? profile : info.SsidOrProfile;
            if (RunCommand("netsh.exe", $"wlan set profileparameter name=\"{targetProfile}\" cost=Fixed", out var outText))
            {
                changedAny = true;
                notes.Add($"Set Wi-Fi '{targetProfile}' to Metered (cost=Fixed)");
            }
            else if (!string.IsNullOrWhiteSpace(outText))
            {
                notes.Add($"netsh: {outText}");
            }
        }

        // Also update DefaultMediaCost for Ethernet/USB tethering (value 2 = Fixed/Metered) if permitted
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\DefaultMediaCost", writable: true);
            if (key != null)
            {
                key.SetValue("WiFi", 2, RegistryValueKind.DWord);
                key.SetValue("Ethernet", 2, RegistryValueKind.DWord);
                changedAny = true;
                notes.Add("DefaultMediaCost WiFi/Ethernet = Metered (2)");
            }
        }
        catch
        {
            // DefaultMediaCost may be TrustedInstaller-owned on some Windows 11 builds; netsh profileparameter handles Wi-Fi cleanly.
        }

        // Disable Delivery Optimization P2P downloads/uploads via policy registry if accessible
        try
        {
            using var doKey = Registry.LocalMachine.CreateSubKey(
                @"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", writable: true);
            if (doKey != null)
            {
                doKey.SetValue("DODownloadMode", 0, RegistryValueKind.DWord);
                changedAny = true;
                notes.Add("Delivery Optimization P2P set to HTTP-only/Bypass (0)");
            }
        }
        catch { }

        statusMessage = notes.Count > 0 ? string.Join(" | ", notes) : "Could not change Windows metered state.";
        return changedAny;
    }

    public static (int StoppedServices, int SeveredSockets) SuppressKnownHogServices(
        ProcessIdentityService identityService,
        NetworkEngine networkEngine)
    {
        string[] hogServices = ["DoSvc", "wuauserv", "UsoSvc", "BITS", "DiagTrack", "InstallService"];
        int stopped = 0;
        foreach (var svc in hogServices)
        {
            if (ProcessControl.StopService(svc, out _))
                stopped++;
        }

        int severed = 0;
        foreach (var snap in networkEngine.GetSnapshots())
        {
            if (snap.IsSystemProtected || snap.IsVpnCarrier || snap.IsSelf) continue;
            if (snap.Category is AppCategory.WindowsUpdate or AppCategory.Telemetry or AppCategory.CloudSync
                or AppCategory.StoreAndTransfer or AppCategory.GameLauncher or AppCategory.AppUpdater)
            {
                severed += networkEngine.EnforceQuarantineNow(snap.IdentityKey);
            }
        }

        return (stopped, severed);
    }

    private static string DetectHotspotHint(NetworkInterface nic, string ssid, string gw)
    {
        string haystack = $"{nic.Name} {nic.Description} {ssid}".ToLowerInvariant();
        foreach (var kw in HotspotKeywords)
        {
            if (haystack.Contains(kw, StringComparison.Ordinal))
                return $"Hotspot detected ({kw})";
        }
        if (gw == "172.20.10.1") return "iPhone / iOS Hotspot gateway (172.20.10.1)";
        if (gw.StartsWith("192.168.43.", StringComparison.Ordinal)) return "Android Wi-Fi Hotspot gateway (192.168.43.x)";
        if (gw.StartsWith("192.168.42.", StringComparison.Ordinal)) return "Android USB Tether gateway (192.168.42.x)";
        if (gw.StartsWith("192.168.137.", StringComparison.Ordinal)) return "Mobile / ICS Hotspot subnet (192.168.137.x)";
        return "";
    }

    private static (string Ssid, string Profile) QueryActiveWlanSsid()
    {
        if (!RunCommand("netsh.exe", "wlan show interfaces", out var text))
            return ("", "");

        string ssid = "";
        string profile = "";
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("SSID", StringComparison.OrdinalIgnoreCase) && !line.StartsWith("BSSID", StringComparison.OrdinalIgnoreCase))
            {
                int idx = line.IndexOf(':');
                if (idx > 0) ssid = line[(idx + 1)..].Trim();
            }
            else if (line.StartsWith("Profile", StringComparison.OrdinalIgnoreCase))
            {
                int idx = line.IndexOf(':');
                if (idx > 0) profile = line[(idx + 1)..].Trim();
            }
        }
        return (ssid, profile);
    }

    private static bool? QueryWlanProfileMetered(string profileName)
    {
        if (!RunCommand("netsh.exe", $"wlan show profile name=\"{profileName}\"", out var text))
            return null;

        var m = CostRegex().Match(text);
        if (!m.Success) return null;
        string val = m.Groups[1].Value.Trim();
        if (val.Equals("Fixed", StringComparison.OrdinalIgnoreCase) || val.Equals("Variable", StringComparison.OrdinalIgnoreCase))
            return true;
        if (val.Equals("Unrestricted", StringComparison.OrdinalIgnoreCase))
            return false;
        return null;
    }

    private static bool? QueryDefaultMediaCostMetered(NetworkInterfaceType type)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\DefaultMediaCost", writable: false);
            if (key == null) return null;
            string name = type == NetworkInterfaceType.Wireless80211 ? "WiFi" : "Ethernet";
            object? val = key.GetValue(name);
            if (val is int cost) return cost == 2;
        }
        catch { }
        return null;
    }

    private static bool RunCommand(string file, string args, out string output)
    {
        output = "";
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (p == null) return false;
            output = (p.StandardOutput.ReadToEnd() + "\n" + p.StandardError.ReadToEnd()).Trim();
            p.WaitForExit(2500);
            return p.ExitCode == 0;
        }
        catch (Exception ex)
        {
            output = ex.Message;
            return false;
        }
    }

    [GeneratedRegex(@"Cost\s*:\s*([A-Za-z]+)", RegexOptions.IgnoreCase)]
    private static partial Regex CostRegex();
}
