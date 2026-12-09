using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace DataCommand;

/// <summary>
/// Controls running processes, threads (freeze/resume via NtSuspendProcess/NtResumeProcess),
/// and Windows services (stop/start Delivery Optimization, Windows Update, BITS, Telemetry, etc.).
/// </summary>
public static class ProcessControl
{
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtResumeProcess(IntPtr processHandle);

    public static bool FreezeProcess(int pid, out string error)
    {
        error = "";
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            error = "Cannot freeze protected system process.";
            return false;
        }
        IntPtr hProc = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (hProc == IntPtr.Zero)
        {
            error = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})";
            return false;
        }
        try
        {
            int status = NtSuspendProcess(hProc);
            if (status != 0)
            {
                error = $"NtSuspendProcess returned 0x{status:X8}";
                return false;
            }
            return true;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static bool ResumeProcess(int pid, out string error)
    {
        error = "";
        if (pid <= 4)
        {
            error = "Invalid PID.";
            return false;
        }
        IntPtr hProc = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (hProc == IntPtr.Zero)
        {
            error = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})";
            return false;
        }
        try
        {
            int status = NtResumeProcess(hProc);
            if (status != 0)
            {
                error = $"NtResumeProcess returned 0x{status:X8}";
                return false;
            }
            return true;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static bool KillProcess(int pid, out string error)
    {
        error = "";
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            error = "Cannot kill protected system process.";
            return false;
        }
        try
        {
            using var proc = Process.GetProcessById(pid);
            proc.Kill(entireProcessTree: true);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool StopService(string serviceName, out string error)
    {
        error = "";
        try
        {
            using var sc = new ServiceController(serviceName);
            if (sc.Status == ServiceControllerStatus.Stopped || sc.Status == ServiceControllerStatus.StopPending)
                return true;
            if (sc.CanStop)
            {
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(4));
                return true;
            }

            // Some Windows services (e.g. DoSvc / WaaSMedicSvc) reject ServiceController.Stop()
            // or need sc.exe stop fallback
            return RunHiddenSc($"stop \"{serviceName}\"", out error);
        }
        catch (Exception ex)
        {
            if (RunHiddenSc($"stop \"{serviceName}\"", out var scErr))
                return true;
            error = string.IsNullOrWhiteSpace(scErr) ? ex.Message : scErr;
            return false;
        }
    }

    private static bool RunHiddenSc(string args, out string output)
    {
        output = "";
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (p == null) return false;
            output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(3500);
            return p.ExitCode == 0;
        }
        catch (Exception ex)
        {
            output = ex.Message;
            return false;
        }
    }
}
