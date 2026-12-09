using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace DataCommand;

/// <summary>
/// Manages belt-and-suspenders Windows Defender Firewall rules (netsh advfirewall)
/// for quarantined executables and Windows services, cleanly prefixed with "DataCommand_Block_"
/// so all temporary rules can be audited or removed on exit.
/// </summary>
public static class FirewallControl
{
    private const string RulePrefix = "DataCommand_Block_";

    public static string BuildRuleName(string identityKey)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identityKey.ToLowerInvariant())))[..10];
        var safe = new string(identityKey.Where(c => char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_').Take(24).ToArray());
        return $"{RulePrefix}{safe}_{hash}";
    }

    public static bool BlockExecutableOrService(string identityKey, string exePath, string serviceName, out string detail)
    {
        detail = "";
        if (string.IsNullOrWhiteSpace(exePath) && string.IsNullOrWhiteSpace(serviceName))
        {
            detail = "No executable path or service name available for Windows Firewall rule.";
            return false;
        }

        string ruleName = BuildRuleName(identityKey);
        RemoveRule(identityKey);

        string targetArg = !string.IsNullOrWhiteSpace(serviceName)
            ? $"program=\"%SystemRoot%\\system32\\svchost.exe\" service=\"{serviceName}\""
            : $"program=\"{exePath}\"";

        bool okOut = RunNetsh($"advfirewall firewall add rule name=\"{ruleName}_OUT\" dir=out action=block {targetArg} enable=yes profile=any", out var outMsg);
        bool okIn = RunNetsh($"advfirewall firewall add rule name=\"{ruleName}_IN\" dir=in action=block {targetArg} enable=yes profile=any", out var inMsg);
        detail = (okOut || okIn) ? $"Firewall rule active ({ruleName})" : $"{outMsg} {inMsg}".Trim();
        return okOut || okIn;
    }

    public static void RemoveRule(string identityKey)
    {
        string ruleName = BuildRuleName(identityKey);
        RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}_OUT\"", out _);
        RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}_IN\"", out _);
    }

    public static void RemoveAllDataCommandRules()
    {
        try
        {
            // List all rules starting with DataCommand_Block_ and delete them cleanly
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -WindowStyle Hidden -Command \"Get-NetFirewallRule -DisplayName '{RulePrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            p?.WaitForExit(5000);
        }
        catch
        {
            // Ignore cleanup failure
        }
    }

    private static bool RunNetsh(string args, out string output)
    {
        output = "";
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (p == null) return false;
            output = (p.StandardOutput.ReadToEnd() + " " + p.StandardError.ReadToEnd()).Trim();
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
