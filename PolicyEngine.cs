using System.Collections.Concurrent;

namespace DataCommand;

/// <summary>
/// Evaluates effective network policy (Allow / Throttle / Quarantine) for any ProcessIdentity
/// given the active ShieldMode (MonitorOnly, SmartHotspot, Restricted) and user rules.
/// </summary>
public sealed class PolicyEngine
{
    private readonly ConcurrentDictionary<string, AppRule> _rules = new(StringComparer.OrdinalIgnoreCase);
    private volatile ShieldMode _mode = ShieldMode.Restricted;
    private volatile bool _budgetLocked;

    public ShieldMode Mode
    {
        get => _mode;
        set => _mode = value;
    }

    public bool BudgetLocked
    {
        get => _budgetLocked;
        set => _budgetLocked = value;
    }

    public void LoadRules(IEnumerable<AppRule> rules)
    {
        _rules.Clear();
        foreach (var r in rules)
        {
            if (!string.IsNullOrWhiteSpace(r.IdentityKey))
                _rules[r.IdentityKey] = r.Clone();
        }
    }

    public List<AppRule> ExportRules()
        => _rules.Values.Select(r => r.Clone()).OrderBy(r => r.DisplayName).ToList();

    public void SetRule(AppRule rule)
    {
        rule.UpdatedUtc = DateTime.UtcNow;
        _rules[rule.IdentityKey] = rule.Clone();
    }

    public bool TryGetRule(string identityKey, out AppRule? rule)
        => _rules.TryGetValue(identityKey, out rule);

    public bool RemoveRule(string identityKey)
        => _rules.TryRemove(identityKey, out _);

    public (AppRuleAction Action, int DownKbps, int UpKbps, bool IsAutoRule) Evaluate(ProcessIdentity id)
    {
        // Never block essential core networking or DataCommand itself
        if (id.IsSystemProtected || id.IsSelf)
            return (AppRuleAction.Allow, 0, 0, false);

        // Explicit user rule takes precedence
        if (_rules.TryGetValue(id.IdentityKey, out var userRule))
        {
            // If budget auto-lockdown hit, only explicitly allowed apps or throttled?
            // Wait: on budget 100% lockdown, force Restricted behavior unless user overrides
            return (userRule.Action, userRule.DownLimitKbps, userRule.UpLimitKbps, !userRule.IsUserDefined);
        }

        // Effective mode (budget lock promotes SmartHotspot/Monitor to Restricted)
        var effectiveMode = _budgetLocked ? ShieldMode.Restricted : _mode;

        if (effectiveMode == ShieldMode.Restricted)
        {
            // In Restricted Mode: only explicitly allowed apps (incl. Firefox & AntiGravity defaults) pass
            if (HogCatalog.IsDefaultRestrictedAllowed(id.IdentityKey, id.ExecutablePath))
                return (AppRuleAction.Allow, 0, 0, true);

            return (AppRuleAction.Quarantine, 0, 0, true);
        }

        if (effectiveMode == ShieldMode.SmartHotspot)
        {
            HogProfile? hog = null;
            if (id.ServiceNames.Length > 0)
            {
                foreach (var svc in id.ServiceNames)
                {
                    hog = HogCatalog.MatchService(svc);
                    if (hog != null) break;
                }
            }
            hog ??= HogCatalog.MatchExecutable(id.ExecutableName);

            if (hog != null && hog.SmartHotspotDefaultAction != AppRuleAction.Allow)
            {
                return (hog.SmartHotspotDefaultAction, hog.DefaultThrottleDownKbps, hog.DefaultThrottleUpKbps, true);
            }
        }

        return (AppRuleAction.Allow, 0, 0, true);
    }
}
