using System.Text.Json;

namespace DataCommand;

public sealed class AppPrefsData
{
    public ShieldMode ShieldMode { get; set; } = ShieldMode.Restricted;
    public bool AutoForceMeteredOnHotspot { get; set; } = true;
    public bool AutoEnableRestrictedOnHotspot { get; set; } = true;
    public bool AlertOnUnknownApp { get; set; } = true;
    public bool QuarantineUnknownInLockdown { get; set; } = true;
    public bool AutoStopHogServices { get; set; } = true;
    public long SessionBudgetMb { get; set; } = 500;
    public bool AutoLockdownOnBudgetHit { get; set; } = true;
    public bool KeepRulesOnExit { get; set; } = false;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public List<AppRule> Rules { get; set; } = CreateDefaultRules();

    public static List<AppRule> CreateDefaultRules() =>
    [
        new AppRule
        {
            IdentityKey = "firefox.exe",
            DisplayName = "Mozilla Firefox",
            Action = AppRuleAction.Allow,
            IsUserDefined = true
        },
        new AppRule
        {
            IdentityKey = "antigravity.exe",
            DisplayName = "AntiGravity",
            Action = AppRuleAction.Allow,
            IsUserDefined = true
        },
        new AppRule
        {
            IdentityKey = "antigravity-helper",
            DisplayName = "AntiGravity (Helper / Agent Runtime)",
            Action = AppRuleAction.Allow,
            IsUserDefined = true
        }
    ];
}

public static class AppPrefs
{
    private static readonly string ConfigDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DataCommand");

    private static readonly string ConfigPath = Path.Combine(ConfigDir, "settings.json");

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true
    };

    public static AppPrefsData Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                var data = JsonSerializer.Deserialize<AppPrefsData>(json, JsonOpts);
                if (data != null) return data;
            }
        }
        catch
        {
            // Fall back to defaults on corrupt config
        }
        return new AppPrefsData();
    }

    public static void Save(AppPrefsData data)
    {
        try
        {
            Directory.CreateDirectory(ConfigDir);
            var json = JsonSerializer.Serialize(data, JsonOpts);
            File.WriteAllText(ConfigPath, json);
        }
        catch
        {
            // Ignore write errors
        }
    }
}
