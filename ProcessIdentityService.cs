using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace DataCommand;

/// <summary>
/// Resolves PIDs to full executable paths, FileVersionInfo, parent process names,
/// hosted Windows Services (so svchost.exe PIDs reveal DoSvc, wuauserv, BITS, DiagTrack, etc.),
/// and matches against HogCatalog.
/// </summary>
public sealed class ProcessIdentityService
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const int SC_ENUM_PROCESS_INFO = 0;
    private const uint SERVICE_WIN32 = 0x00000030;
    private const uint SERVICE_ACTIVE = 0x00000001;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;

    private readonly int _selfPid = Environment.ProcessId;
    private readonly ConcurrentDictionary<int, ProcessIdentity> _pidCache = new();
    private readonly ConcurrentDictionary<string, (string Product, string Company, string Desc)> _versionCache = new(StringComparer.OrdinalIgnoreCase);

    private volatile Dictionary<int, List<(string Name, string Display)>> _servicePidMap = new();
    private volatile Dictionary<int, (int ParentPid, string ExeName)> _processTreeMap = new();
    private long _lastServiceRefreshTicks;
    private long _lastTreeRefreshTicks;
    private readonly object _refreshLock = new();

    public ProcessIdentity Resolve(int pid)
    {
        RefreshSnapshotsIfStale();

        if (pid <= 0)
        {
            return new ProcessIdentity
            {
                Pid = pid,
                IdentityKey = "system",
                DisplayName = "System Idle / Kernel",
                ExecutableName = "System",
                Category = AppCategory.Essential,
                IsSystemProtected = true
            };
        }

        if (pid == 4)
        {
            return new ProcessIdentity
            {
                Pid = 4,
                IdentityKey = "system",
                DisplayName = "Windows Kernel (System)",
                ExecutableName = "System",
                CompanyName = "Microsoft Corporation",
                Category = AppCategory.Essential,
                HogReason = "Windows OS kernel networking — protected.",
                IsSystemProtected = true
            };
        }

        if (_pidCache.TryGetValue(pid, out var cached))
        {
            // Re-evaluate if svchost later registered its services
            if (!cached.IsServiceHost || cached.ServiceNames.Length > 0)
                return cached;
        }

        var identity = BuildIdentity(pid);
        _pidCache[pid] = identity;
        return identity;
    }

    public void InvalidatePid(int pid) => _pidCache.TryRemove(pid, out _);

    public void PruneDeadPids(HashSet<int> aliveHint)
    {
        foreach (var pid in _pidCache.Keys)
        {
            if (pid > 4 && !aliveHint.Contains(pid) && !_processTreeMap.ContainsKey(pid))
            {
                _pidCache.TryRemove(pid, out _);
            }
        }
    }

    private void RefreshSnapshotsIfStale()
    {
        long now = Environment.TickCount64;
        if (now - Volatile.Read(ref _lastServiceRefreshTicks) < 2000 &&
            now - Volatile.Read(ref _lastTreeRefreshTicks) < 3000)
            return;

        if (!Monitor.TryEnter(_refreshLock)) return;
        try
        {
            now = Environment.TickCount64;
            if (now - _lastServiceRefreshTicks >= 2000)
            {
                _servicePidMap = QueryActiveServicePids();
                Volatile.Write(ref _lastServiceRefreshTicks, now);
            }
            if (now - _lastTreeRefreshTicks >= 3000)
            {
                _processTreeMap = QueryProcessTree();
                Volatile.Write(ref _lastTreeRefreshTicks, now);
            }
        }
        finally
        {
            Monitor.Exit(_refreshLock);
        }
    }

    private ProcessIdentity BuildIdentity(int pid)
    {
        string exePath = QueryProcessPath(pid);
        string exeName = string.IsNullOrEmpty(exePath)
            ? (_processTreeMap.TryGetValue(pid, out var treeInfo) ? treeInfo.ExeName : $"pid_{pid}")
            : Path.GetFileName(exePath);

        string parentName = "";
        if (_processTreeMap.TryGetValue(pid, out var selfTree) &&
            _processTreeMap.TryGetValue(selfTree.ParentPid, out var parentTree))
        {
            parentName = parentTree.ExeName;
        }

        var (product, company, desc) = GetFileMetadata(exePath);
        _servicePidMap.TryGetValue(pid, out var svcList);
        string[] serviceNames = svcList != null ? svcList.Select(s => s.Name).ToArray() : [];
        string serviceDisplay = svcList != null && svcList.Count > 0
            ? string.Join(", ", svcList.Select(s => string.IsNullOrWhiteSpace(s.Display) ? s.Name : $"{s.Name} ({s.Display})"))
            : "";

        bool isSelf = pid == _selfPid;

        // 1. Check Windows Service catalog first (especially for svchost.exe!)
        if (serviceNames.Length > 0)
        {
            HogProfile? matchedSvc = null;
            foreach (var svc in serviceNames)
            {
                var p = HogCatalog.MatchService(svc);
                if (p != null)
                {
                    matchedSvc = p;
                    break;
                }
            }

            string primarySvc = serviceNames[0];
            string primaryDisplay = svcList![0].Display;
            if (matchedSvc != null)
            {
                return new ProcessIdentity
                {
                    Pid = pid,
                    IdentityKey = serviceNames.Length == 1 ? matchedSvc.Key : $"svc:{primarySvc.ToLowerInvariant()}",
                    DisplayName = matchedSvc.FriendlyName,
                    ExecutableName = exeName,
                    ExecutablePath = exePath,
                    CompanyName = company,
                    ParentName = parentName,
                    ServiceNames = serviceNames,
                    ServiceDisplayName = serviceDisplay,
                    Category = matchedSvc.Category,
                    HogReason = matchedSvc.Reason,
                    IsSystemProtected = matchedSvc.IsProtectedEssential || isSelf,
                    IsVpnCarrier = matchedSvc.Category == AppCategory.VpnTunnel,
                    IsSelf = isSelf
                };
            }

            // Unknown or uncatalogued Windows service hosted in svchost or dedicated exe
            string svcFriendly = serviceNames.Length == 1
                ? $"{(string.IsNullOrWhiteSpace(primaryDisplay) ? primarySvc : primaryDisplay)} [{primarySvc}]"
                : $"{exeName} [{string.Join(", ", serviceNames)}]";

            return new ProcessIdentity
            {
                Pid = pid,
                IdentityKey = exeName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)
                    ? $"svc:{primarySvc.ToLowerInvariant()}"
                    : NormalizeExeKey(exePath, exeName),
                DisplayName = svcFriendly,
                ExecutableName = exeName,
                ExecutablePath = exePath,
                CompanyName = company,
                ParentName = parentName,
                ServiceNames = serviceNames,
                ServiceDisplayName = serviceDisplay,
                Category = AppCategory.Unknown,
                IsSystemProtected = isSelf,
                IsSelf = isSelf
            };
        }

        // 2. Check Executable HogCatalog
        var exeMatch = HogCatalog.MatchExecutable(exeName);
        if (exeMatch != null)
        {
            return new ProcessIdentity
            {
                Pid = pid,
                IdentityKey = exeMatch.Key,
                DisplayName = exeMatch.FriendlyName,
                ExecutableName = exeName,
                ExecutablePath = exePath,
                CompanyName = company,
                ParentName = parentName,
                ServiceNames = [],
                Category = exeMatch.Category,
                HogReason = exeMatch.Reason,
                IsSystemProtected = exeMatch.IsProtectedEssential || isSelf,
                IsVpnCarrier = exeMatch.Category == AppCategory.VpnTunnel,
                IsSelf = isSelf
            };
        }

        // 2b. AntiGravity IDE / CLI / child runtime detection by path or exe name
        if (exeName.StartsWith("antigravity", StringComparison.OrdinalIgnoreCase) ||
            exePath.Contains("\\Antigravity\\", StringComparison.OrdinalIgnoreCase) ||
            exePath.Contains("\\.antigravity\\", StringComparison.OrdinalIgnoreCase))
        {
            bool isMain = exeName.Equals("antigravity.exe", StringComparison.OrdinalIgnoreCase);
            return new ProcessIdentity
            {
                Pid = pid,
                IdentityKey = isMain ? "antigravity.exe" : "antigravity-helper",
                DisplayName = isMain ? "AntiGravity" : $"AntiGravity ({exeName})",
                ExecutableName = exeName,
                ExecutablePath = exePath,
                CompanyName = company,
                ParentName = parentName,
                ServiceNames = [],
                Category = AppCategory.Unknown,
                IsSystemProtected = false,
                IsSelf = false
            };
        }

        // 3. Generic app: build clean readable name from Product/Description + Parent hint for WebView2/helpers
        string baseTitle = !string.IsNullOrWhiteSpace(desc) ? desc
            : !string.IsNullOrWhiteSpace(product) ? product
            : Path.GetFileNameWithoutExtension(exeName);

        if (string.IsNullOrWhiteSpace(baseTitle))
            baseTitle = exeName;

        if (!string.IsNullOrWhiteSpace(parentName) &&
            (exeName.Equals("msedgewebview2.exe", StringComparison.OrdinalIgnoreCase) ||
             exeName.Equals("backgroundTaskHost.exe", StringComparison.OrdinalIgnoreCase) ||
             exeName.Equals("RuntimeBroker.exe", StringComparison.OrdinalIgnoreCase)))
        {
            baseTitle = $"{baseTitle} (via {parentName})";
        }

        bool protectedCore = isSelf ||
            exeName.Equals("csrss.exe", StringComparison.OrdinalIgnoreCase) ||
            exeName.Equals("services.exe", StringComparison.OrdinalIgnoreCase) ||
            exeName.Equals("wininit.exe", StringComparison.OrdinalIgnoreCase) ||
            exeName.Equals("smss.exe", StringComparison.OrdinalIgnoreCase);

        return new ProcessIdentity
        {
            Pid = pid,
            IdentityKey = isSelf ? "self:datacommand" : NormalizeExeKey(exePath, exeName),
            DisplayName = isSelf ? "DataCommand (This App)" : baseTitle,
            ExecutableName = exeName,
            ExecutablePath = exePath,
            CompanyName = company,
            ParentName = parentName,
            ServiceNames = [],
            Category = isSelf ? AppCategory.Essential : AppCategory.Unknown,
            IsSystemProtected = protectedCore,
            IsSelf = isSelf
        };
    }

    private static string NormalizeExeKey(string exePath, string exeName)
    {
        if (!string.IsNullOrWhiteSpace(exeName) && !exeName.StartsWith("pid_", StringComparison.Ordinal))
            return exeName.ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(exePath))
            return Path.GetFileName(exePath).ToLowerInvariant();
        return "unknown";
    }

    private (string Product, string Company, string Desc) GetFileMetadata(string exePath)
    {
        if (string.IsNullOrEmpty(exePath)) return ("", "", "");
        if (_versionCache.TryGetValue(exePath, out var cached)) return cached;

        try
        {
            if (File.Exists(exePath))
            {
                var info = FileVersionInfo.GetVersionInfo(exePath);
                var result = (
                    (info.ProductName ?? "").Trim(),
                    (info.CompanyName ?? "").Trim(),
                    (info.FileDescription ?? "").Trim()
                );
                _versionCache[exePath] = result;
                return result;
            }
        }
        catch
        {
            // Protected/inaccessible file
        }
        var empty = ("", "", "");
        _versionCache[exePath] = empty;
        return empty;
    }

    private static string QueryProcessPath(int pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return "";
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageNameW(hProc, 0, sb, ref size))
                return sb.ToString(0, size);
        }
        finally
        {
            CloseHandle(hProc);
        }
        return "";
    }

    private static Dictionary<int, List<(string Name, string Display)>> QueryActiveServicePids()
    {
        var map = new Dictionary<int, List<(string, string)>>();
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return map;

        try
        {
            int bytesNeeded = 0;
            int servicesReturned = 0;
            int resumeHandle = 0;

            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                IntPtr.Zero, 0, out bytesNeeded, out servicesReturned, ref resumeHandle, null);

            if (bytesNeeded <= 0) return map;
            IntPtr buf = Marshal.AllocHGlobal(bytesNeeded);
            try
            {
                resumeHandle = 0;
                if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                    buf, bytesNeeded, out _, out servicesReturned, ref resumeHandle, null))
                    return map;

                int structSize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESS>();
                IntPtr ptr = buf;
                for (int i = 0; i < servicesReturned; i++)
                {
                    var item = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(ptr);
                    ptr = IntPtr.Add(ptr, structSize);
                    int pid = (int)item.ServiceStatusProcess.dwProcessId;
                    if (pid <= 0) continue;

                    string svcName = Marshal.PtrToStringUni(item.lpServiceName) ?? "";
                    string dispName = Marshal.PtrToStringUni(item.lpDisplayName) ?? "";
                    if (string.IsNullOrEmpty(svcName)) continue;

                    if (!map.TryGetValue(pid, out var list))
                    {
                        list = [];
                        map[pid] = list;
                    }
                    list.Add((svcName, dispName));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
        return map;
    }

    private static Dictionary<int, (int ParentPid, string ExeName)> QueryProcessTree()
    {
        var map = new Dictionary<int, (int, string)>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;

        try
        {
            var entry = new PROCESSENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>()
            };
            if (Process32FirstW(snap, ref entry))
            {
                do
                {
                    map[(int)entry.th32ProcessID] = ((int)entry.th32ParentProcessID, entry.szExeFile ?? "");
                } while (Process32NextW(snap, ref entry));
            }
        }
        finally
        {
            CloseHandle(snap);
        }
        return map;
    }

    #region P/Invoke

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusExW(
        IntPtr hSCManager,
        int infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        IntPtr lpServices,
        int cbBufSize,
        out int pcbBytesNeeded,
        out int lpServicesReturned,
        ref int lpResumeHandle,
        string? pszGroupName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    #endregion
}
