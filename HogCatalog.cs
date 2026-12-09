namespace DataCommand;

public sealed record HogProfile(
    string Key,
    string FriendlyName,
    AppCategory Category,
    string Reason,
    AppRuleAction SmartHotspotDefaultAction,
    int DefaultThrottleDownKbps = 64,
    int DefaultThrottleUpKbps = 32,
    bool IsProtectedEssential = false);

/// <summary>
/// Built-in intelligence database for recognizing Windows background services, updaters,
/// telemetry, cloud sync tools, game launchers, and essential system processes.
/// </summary>
public static class HogCatalog
{
    private static readonly Dictionary<string, HogProfile> ServiceProfiles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["dosvc"] = new("svc:dosvc", "Delivery Optimization (Windows P2P Updates)", AppCategory.WindowsUpdate,
            "Downloads/uploads Windows & Store updates in the background; infamous for burning mobile hotspots.",
            AppRuleAction.Quarantine),
        ["wuauserv"] = new("svc:wuauserv", "Windows Update Service", AppCategory.WindowsUpdate,
            "Downloads OS feature and cumulative updates.",
            AppRuleAction.Quarantine),
        ["usosvc"] = new("svc:usosvc", "Update Orchestrator Service", AppCategory.WindowsUpdate,
            "Triggers Windows Update scans and background downloads.",
            AppRuleAction.Quarantine),
        ["waasmedicsvc"] = new("svc:waasmedicsvc", "Windows Update Medic Service", AppCategory.WindowsUpdate,
            "Repairs and restarts Windows Update components.",
            AppRuleAction.Quarantine),
        ["bits"] = new("svc:bits", "Background Intelligent Transfer (BITS)", AppCategory.StoreAndTransfer,
            "Transfers large background OS, Defender, and Microsoft Store payloads.",
            AppRuleAction.Quarantine),
        ["installservice"] = new("svc:installservice", "Microsoft Store Install Service", AppCategory.StoreAndTransfer,
            "Automatically downloads and updates UWP / Microsoft Store apps.",
            AppRuleAction.Quarantine),
        ["diagtrack"] = new("svc:diagtrack", "Windows Telemetry (DiagTrack)", AppCategory.Telemetry,
            "Uploads diagnostic & usage telemetry to Microsoft.",
            AppRuleAction.Quarantine),
        ["dmwappushservice"] = new("svc:dmwappushservice", "WAP Push Telemetry Routing", AppCategory.Telemetry,
            "Device management & telemetry push routing.",
            AppRuleAction.Quarantine),
        ["wlidsvc"] = new("svc:wlidsvc", "Microsoft Account Sign-in Assistant", AppCategory.StoreAndTransfer,
            "Background Microsoft account sync.",
            AppRuleAction.Allow),
        ["wpnservice"] = new("svc:wpnservice", "Windows Push Notifications", AppCategory.Messaging,
            "Cloud push channel for Windows notifications.",
            AppRuleAction.Allow),

        // Essential networking services — never auto-block
        ["dnscache"] = new("svc:dnscache", "DNS Client (System DNS Resolver)", AppCategory.Essential,
            "System DNS resolution cache — blocking this breaks domain lookups for all apps.",
            AppRuleAction.Allow, IsProtectedEssential: true),
        ["dhcp"] = new("svc:dhcp", "DHCP Client", AppCategory.Essential,
            "Maintains hotspot IP lease with your phone.",
            AppRuleAction.Allow, IsProtectedEssential: true),
        ["nlasvc"] = new("svc:nlasvc", "Network Location Awareness", AppCategory.Essential,
            "Detects active network/hotspot state.",
            AppRuleAction.Allow, IsProtectedEssential: true),
        ["nsi"] = new("svc:nsi", "Network Store Interface", AppCategory.Essential,
            "Core Windows networking stack coordination.",
            AppRuleAction.Allow, IsProtectedEssential: true),
        ["netprofm"] = new("svc:netprofm", "Network List Service", AppCategory.Essential,
            "Identifies Wi-Fi profiles and metered state.",
            AppRuleAction.Allow, IsProtectedEssential: true),
    };

    private static readonly Dictionary<string, HogProfile> ExeProfiles = new(StringComparer.OrdinalIgnoreCase)
    {
        // Windows Update / Store / Telemetry executables
        ["mousocoreworker.exe"] = new("mousocoreworker.exe", "Windows Update Core Worker", AppCategory.WindowsUpdate,
            "Actively fetches Windows Update packages.", AppRuleAction.Quarantine),
        ["tiworker.exe"] = new("tiworker.exe", "Windows Modules Installer Worker", AppCategory.WindowsUpdate,
            "Installs/downloads Windows Update components.", AppRuleAction.Quarantine),
        ["trustedinstaller.exe"] = new("trustedinstaller.exe", "Windows Modules Installer", AppCategory.WindowsUpdate,
            "System update servicing.", AppRuleAction.Quarantine),
        ["wuauclt.exe"] = new("wuauclt.exe", "Windows Update Agent", AppCategory.WindowsUpdate,
            "Legacy Windows Update downloader.", AppRuleAction.Quarantine),
        ["winstore.app.exe"] = new("winstore.app.exe", "Microsoft Store", AppCategory.StoreAndTransfer,
            "Auto-updates Microsoft Store apps.", AppRuleAction.Quarantine),
        ["storedesktopextension.exe"] = new("storedesktopextension.exe", "Microsoft Store Desktop Extension", AppCategory.StoreAndTransfer,
            "Background Store app update worker.", AppRuleAction.Quarantine),
        ["winget.exe"] = new("winget.exe", "Windows Package Manager", AppCategory.StoreAndTransfer,
            "Package downloads/metadata sync.", AppRuleAction.Allow),
        ["compattelrunner.exe"] = new("compattelrunner.exe", "Microsoft Compatibility Telemetry", AppCategory.Telemetry,
            "Scans and uploads system compatibility telemetry.", AppRuleAction.Quarantine),
        ["devicecensus.exe"] = new("devicecensus.exe", "Windows Device Census", AppCategory.Telemetry,
            "Uploads OS build telemetry.", AppRuleAction.Quarantine),
        ["werfault.exe"] = new("werfault.exe", "Windows Error Reporting", AppCategory.Telemetry,
            "Uploads crash dumps.", AppRuleAction.Quarantine),
        ["wermgr.exe"] = new("wermgr.exe", "Windows Error Reporting Manager", AppCategory.Telemetry,
            "Uploads queued crash reports.", AppRuleAction.Quarantine),
        ["searchhost.exe"] = new("searchhost.exe", "Windows Search / Bing", AppCategory.Telemetry,
            "Windows Start Menu web suggestions & telemetry.", AppRuleAction.Quarantine),
        ["widgets.exe"] = new("widgets.exe", "Windows 11 Widgets", AppCategory.Media,
            "Polls MSN news/weather feeds in background.", AppRuleAction.Quarantine),
        ["widgetservice.exe"] = new("widgetservice.exe", "Windows 11 Widget Service", AppCategory.Media,
            "Background MSN widget refresh.", AppRuleAction.Quarantine),

        // Cloud Sync
        ["onedrive.exe"] = new("onedrive.exe", "Microsoft OneDrive", AppCategory.CloudSync,
            "Continuously syncs Desktop/Documents/Photos over internet.", AppRuleAction.Quarantine),
        ["onedrivestandaloneupdater.exe"] = new("onedrivestandaloneupdater.exe", "OneDrive Updater", AppCategory.AppUpdater,
            "Background OneDrive self-updater.", AppRuleAction.Quarantine),
        ["dropbox.exe"] = new("dropbox.exe", "Dropbox Sync", AppCategory.CloudSync,
            "Background file sync.", AppRuleAction.Quarantine),
        ["googledrivefs.exe"] = new("googledrivefs.exe", "Google Drive", AppCategory.CloudSync,
            "Background Google Drive sync/streaming.", AppRuleAction.Quarantine),
        ["iclouddrive.exe"] = new("iclouddrive.exe", "iCloud Drive", AppCategory.CloudSync,
            "Background Apple iCloud file/photo sync.", AppRuleAction.Quarantine),
        ["icloudphotos.exe"] = new("icloudphotos.exe", "iCloud Photos", AppCategory.CloudSync,
            "Downloads/uploads high-res photos automatically.", AppRuleAction.Quarantine),

        // Game Launchers (huge unannounced patches)
        ["steam.exe"] = new("steam.exe", "Steam Client", AppCategory.GameLauncher,
            "Auto-downloads multi-GB game updates & shader caches.", AppRuleAction.Quarantine),
        ["steamwebhelper.exe"] = new("steamwebhelper.exe", "Steam Web Helper", AppCategory.GameLauncher,
            "Steam store media & trailers.", AppRuleAction.Quarantine),
        ["epicgameslauncher.exe"] = new("epicgameslauncher.exe", "Epic Games Launcher", AppCategory.GameLauncher,
            "Auto-updates games & Unreal assets.", AppRuleAction.Quarantine),
        ["epicwebhelper.exe"] = new("epicwebhelper.exe", "Epic Web Helper", AppCategory.GameLauncher,
            "Epic Store background content.", AppRuleAction.Quarantine),
        ["battle.net.exe"] = new("battle.net.exe", "Battle.net Launcher", AppCategory.GameLauncher,
            "Auto-downloads Blizzard game patches.", AppRuleAction.Quarantine),
        ["riotclientservices.exe"] = new("riotclientservices.exe", "Riot Client", AppCategory.GameLauncher,
            "Auto-updates Valorant/League patches.", AppRuleAction.Quarantine),
        ["eadownloader.exe"] = new("eadownloader.exe", "EA App", AppCategory.GameLauncher,
            "Game downloads & updates.", AppRuleAction.Quarantine),
        ["ubisoftconnect.exe"] = new("ubisoftconnect.exe", "Ubisoft Connect", AppCategory.GameLauncher,
            "Game patches & cloud saves.", AppRuleAction.Quarantine),

        // Silent App Updaters & Adobe/Bloat
        ["msedgeupdate.exe"] = new("msedgeupdate.exe", "Microsoft Edge Updater", AppCategory.AppUpdater,
            "Silently downloads Edge updates in the background.", AppRuleAction.Quarantine),
        ["googleupdate.exe"] = new("googleupdate.exe", "Google Chrome/Earth Updater", AppCategory.AppUpdater,
            "Silently downloads Chrome/Google updates.", AppRuleAction.Quarantine),
        ["creative cloud.exe"] = new("creative cloud.exe", "Adobe Creative Cloud", AppCategory.AppUpdater,
            "Background Adobe updates & font/library sync.", AppRuleAction.Quarantine),
        ["ccxprocess.exe"] = new("ccxprocess.exe", "Adobe CCX Process", AppCategory.AppUpdater,
            "Adobe background sync & home assets.", AppRuleAction.Quarantine),
        ["adobeipcbroker.exe"] = new("adobeipcbroker.exe", "Adobe IPC Broker", AppCategory.AppUpdater,
            "Adobe Creative Cloud background traffic.", AppRuleAction.Quarantine),
        ["updater.exe"] = new("updater.exe", "Generic App Updater", AppCategory.AppUpdater,
            "Background software updater.", AppRuleAction.Throttle, 64, 32),

        // Browsers (Allowed by default, can be throttled manually)
        ["chrome.exe"] = new("chrome.exe", "Google Chrome", AppCategory.Browser, "", AppRuleAction.Allow),
        ["msedge.exe"] = new("msedge.exe", "Microsoft Edge", AppCategory.Browser, "", AppRuleAction.Allow),
        ["firefox.exe"] = new("firefox.exe", "Mozilla Firefox", AppCategory.Browser, "", AppRuleAction.Allow),
        ["brave.exe"] = new("brave.exe", "Brave Browser", AppCategory.Browser, "", AppRuleAction.Allow),
        ["opera.exe"] = new("opera.exe", "Opera Browser", AppCategory.Browser, "", AppRuleAction.Allow),
        ["vivaldi.exe"] = new("vivaldi.exe", "Vivaldi Browser", AppCategory.Browser, "", AppRuleAction.Allow),

        // VPN / Tunnel / Proxy Carriers (essential when VPN is active; tracked separately to avoid double-counting)
        ["wireguard.exe"] = new("wireguard.exe", "WireGuard VPN Tunnel", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["mullvad-daemon.exe"] = new("mullvad-daemon.exe", "Mullvad VPN Daemon", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["openvpn.exe"] = new("openvpn.exe", "OpenVPN Tunnel", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["protonvpn.service.exe"] = new("protonvpn.service.exe", "Proton VPN Service", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["xray.exe"] = new("xray.exe", "Xray Core (VPN / Proxy)", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — apps behind it are tracked & controlled via TUN/local proxy inspection.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["v2ray.exe"] = new("v2ray.exe", "V2Ray Core (VPN / Proxy)", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — apps behind it are tracked & controlled via TUN/local proxy inspection.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["v2rayn.exe"] = new("v2rayn.exe", "v2rayN Client", AppCategory.VpnTunnel,
            "VPN/Proxy manager.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["sing-box.exe"] = new("sing-box.exe", "sing-box VPN Core", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["mihomo.exe"] = new("mihomo.exe", "Mihomo / Clash Meta Core", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["clash.exe"] = new("clash.exe", "Clash VPN Core", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["clash-win64.exe"] = new("clash-win64.exe", "Clash VPN Core", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["nekobox_core.exe"] = new("nekobox_core.exe", "NekoBox VPN Core", AppCategory.VpnTunnel,
            "VPN/Proxy carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["nekobox.exe"] = new("nekobox.exe", "NekoBox Client", AppCategory.VpnTunnel,
            "VPN/Proxy manager.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["tun2socks.exe"] = new("tun2socks.exe", "tun2socks VPN Bridge", AppCategory.VpnTunnel,
            "VPN TUN bridge.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["tailscaled.exe"] = new("tailscaled.exe", "Tailscale VPN", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["warp-svc.exe"] = new("warp-svc.exe", "Cloudflare WARP Service", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["amneziawg.exe"] = new("amneziawg.exe", "AmneziaWG VPN", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["nordvpn-service.exe"] = new("nordvpn-service.exe", "NordVPN Service", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["windscribeservice.exe"] = new("windscribeservice.exe", "Windscribe VPN Service", AppCategory.VpnTunnel,
            "VPN tunnel carrier — inner apps are tracked & controlled individually.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["hysteria.exe"] = new("hysteria.exe", "Hysteria VPN Core", AppCategory.VpnTunnel,
            "VPN/Proxy carrier.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["ss-local.exe"] = new("ss-local.exe", "Shadowsocks Local Proxy", AppCategory.VpnTunnel,
            "VPN/Proxy carrier.", AppRuleAction.Allow, IsProtectedEssential: true),

        // Essential System & Default Restricted-Mode Allowed Apps
        ["antigravity.exe"] = new("antigravity.exe", "AntiGravity", AppCategory.Unknown,
            "Explicitly allowed in default Restricted Mode allowlist.", AppRuleAction.Allow),
        ["system"] = new("system", "Windows Kernel (System)", AppCategory.Essential,
            "OS kernel networking — protected.", AppRuleAction.Allow, IsProtectedEssential: true),
        ["lsass.exe"] = new("lsass.exe", "Local Security Authority", AppCategory.Essential,
            "Windows auth/TLS certificates — protected.", AppRuleAction.Allow, IsProtectedEssential: true),
    };

    public static bool IsDefaultRestrictedAllowed(string identityKey, string exePath = "")
    {
        if (identityKey.Equals("firefox.exe", StringComparison.OrdinalIgnoreCase) ||
            identityKey.Equals("antigravity.exe", StringComparison.OrdinalIgnoreCase) ||
            identityKey.Equals("antigravity-helper", StringComparison.OrdinalIgnoreCase) ||
            identityKey.Equals("self:datacommand", StringComparison.OrdinalIgnoreCase))
            return true;

        if (!string.IsNullOrWhiteSpace(exePath))
        {
            if (exePath.Contains("\\Antigravity\\", StringComparison.OrdinalIgnoreCase) ||
                exePath.Contains("\\.antigravity\\", StringComparison.OrdinalIgnoreCase) ||
                exePath.Contains("\\Mozilla Firefox\\firefox.exe", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static HogProfile? MatchService(string serviceName)
        => ServiceProfiles.TryGetValue(serviceName, out var profile) ? profile : null;

    public static HogProfile? MatchExecutable(string exeName)
    {
        if (ExeProfiles.TryGetValue(exeName, out var profile))
            return profile;

        // Heuristic match for versioned/arch-suffixed VPN cores (e.g., mihomo-windows-amd64.exe, clash-verge-service.exe, sing-box-1.9.exe)
        if (exeName.StartsWith("mihomo", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("xray", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("v2ray", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("clash", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("wireguard", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("amnezia", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("hysteria", StringComparison.OrdinalIgnoreCase) ||
            exeName.StartsWith("tun2socks", StringComparison.OrdinalIgnoreCase))
        {
            return new HogProfile(exeName.ToLowerInvariant(), $"{exeName} (VPN Carrier)", AppCategory.VpnTunnel,
                "VPN/Proxy carrier — apps behind it are tracked & controlled individually.",
                AppRuleAction.Allow, IsProtectedEssential: true);
        }

        return null;
    }

    public static IEnumerable<HogProfile> AllKnownHogs()
        => ServiceProfiles.Values.Concat(ExeProfiles.Values)
            .Where(p => p.SmartHotspotDefaultAction != AppRuleAction.Allow);

    public static string CategoryTag(AppCategory cat) => cat switch
    {
        AppCategory.WindowsUpdate => "WIN UPDATE",
        AppCategory.Telemetry => "TELEMETRY",
        AppCategory.CloudSync => "CLOUD SYNC",
        AppCategory.StoreAndTransfer => "STORE/BITS",
        AppCategory.GameLauncher => "GAME/PATCH",
        AppCategory.AppUpdater => "UPDATER",
        AppCategory.Browser => "BROWSER",
        AppCategory.Essential => "ESSENTIAL",
        AppCategory.VpnTunnel => "VPN CARRIER",
        AppCategory.Messaging => "MESSAGING",
        AppCategory.Media => "MEDIA",
        _ => "APP"
    };
}
