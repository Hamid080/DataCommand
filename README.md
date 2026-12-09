# DataCommand

A native Windows 11 **Hotspot & VPN Per-App Internet Command Center** built in C# (.NET 8 + WinDivert 2.2 + Windows IP Helper & Service APIs).

Built to solve expensive mobile-hotspot drain on Windows 11 — including when a **VPN is active** (WireGuard, Mullvad, OpenVPN, v2ray/Xray, Clash, sing-box, etc.).

---

## Key Capabilities

### 1. Restricted Mode (Default-Deny Allowlist for Mobile Hotspots)
- **Blocks everything by default** (Windows Update, Delivery Optimization, Telemetry, Store, OneDrive, Steam/Epic, unknown background updaters) **except apps you explicitly allow**.
- **Pre-approved default allowlist**:
  - **Mozilla Firefox** (`firefox.exe`)
  - **AntiGravity** (`antigravity.exe` + AntiGravity helper runtimes)
  - Essential OS link plumbing (`System`, `DHCP`, `DNS Client`, active `VPN Carrier`)
- **Auto-detects smartphone hotspots** (iPhone `172.20.10.1`, Android `192.168.43.x`, USB RNDIS `192.168.42.x`, hotspot SSIDs) and can auto-enable Restricted Mode + force Windows to treat the Wi-Fi link as **Metered (`cost=Fixed`)**.
- Live alert bar pops up whenever a blocked app tries to reach the internet so you can **Allow**, **Throttle to 64 KB/s**, **Keep Blocked**, or **Kill** in one click.

### 2. Deep Inspection Behind Active VPNs (No Tunnel Blindness or Double-Counting)
When a VPN is running, normal tools only see the VPN binary consuming all your bandwidth. DataCommand handles **both** major Windows VPN architectures:
- **TUN / Wintun VPNs** (WireGuard, Mullvad, OpenVPN, ProtonVPN, Tailscale, Cloudflare WARP, Clash/sing-box TUN): Intercepts and controls each app's inner packets on the virtual TUN adapter *before* they are encrypted into the tunnel.
- **Local Proxy VPNs** (v2rayN, Xray, Clash, Mihomo, NekoBox, Shadowsocks): Auto-detects the proxy's listening loopback port(s), inspects/throttles/blocks real apps talking to the proxy, and severs blocked apps' loopback proxy sockets.
- **Anti-double-counting**: Marks the VPN client as `VPN CARRIER` so your session usage and speed meter reflect true app usage rather than counting encrypted tunnel packets twice.

### 3. True App & `svchost.exe` Service Recognition
- Resolves `svchost.exe` PIDs to their real hosted Windows services (`DoSvc` Delivery Optimization, `wuauserv`, `UsoSvc`, `BITS`, `DiagTrack`, `InstallService`).
- Resolves parent processes for helper runtimes (`msedgewebview2.exe`, `backgroundTaskHost.exe`, `RuntimeBroker.exe`) and performs async reverse-DNS on remote IPs.

### 4. Real-Time Enforcement & Thread Control
- **Quarantine**: Drops packets at kernel level via WinDivert, severs active TCP sockets immediately via `SetTcpEntry(DELETE_TCB)`, adds `DataCommand_Block_*` Windows Defender Firewall rules, and optionally stops known hog services.
- **Per-App KB/s Throttling**: Dual token-bucket rate limiter (separate Download & Upload `KB/s` caps) with a dedicated pacing loop so throttled apps never stall allowed apps.
- **Freeze / Resume Threads**: Suspends/resumes standalone app threads via `NtSuspendProcess` / `NtResumeProcess` without killing unsaved state.
- **Hotspot Data Budget**: Configurable session cap (`250 MB` – `5 GB`) with live burn bar and optional auto-lockdown to Restricted Mode at 100%.

---

## Building on Windows

### Prerequisites
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) on Windows 10/11 (`x64`)
- [WinDivert 2.2.2](https://github.com/basil00/Divert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip) (`x64/WinDivert.dll` and `x64/WinDivert64.sys` placed in `native/x64/` to embed inside the single-file `.exe`, or placed next to `DataCommand.exe`)

### Build Standalone `.exe`
```powershell
dotnet publish DataCommand.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:EnableCompressionInSingleFile=true -o out
```

### Automated Build via GitHub Actions
Push this repository to GitHub (or trigger **Actions -> Build & Release DataCommand -> Run workflow**) to automatically download WinDivert 2.2.2 and build both `DataCommand-Windows-Standalone.exe` and `DataCommand-Windows-Lite.exe`.

> **Note**: DataCommand requests Administrator privileges (`app.manifest`) for WinDivert packet interception, active TCP socket termination, Windows service suppression, and metered Wi-Fi profile updates.
