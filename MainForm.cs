using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;

namespace DataCommand;

public sealed class MainForm : Form
{
    private enum AppFilterTab
    {
        All,
        BurningNow,
        Allowed,
        Throttled,
        Quarantined,
        KnownHogs
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private readonly AppPrefsData _prefs;
    private readonly ProcessIdentityService _identityService = new();
    private readonly DnsResolver _dnsResolver = new();
    private readonly PolicyEngine _policyEngine = new();
    private readonly NetworkEngine _networkEngine;

    private readonly System.Windows.Forms.Timer _uiTimer = new() { Interval = 1000 };
    private readonly System.Windows.Forms.Timer _linkTimer = new() { Interval = 4500 };

    private static readonly Font FontCellBold82 = new("Segoe UI", 8.2f, FontStyle.Bold);
    private static readonly Font FontCellBold78 = new("Segoe UI", 7.8f, FontStyle.Bold);
    private static readonly Font FontMonoBold85 = new("Consolas", 8.5f, FontStyle.Bold);
    private static readonly Font FontMono83 = new("Consolas", 8.3f);

    private readonly NotifyIcon _trayIcon = new();
    private Icon? _currentTrayIcon;
    private bool _exitingCleanly;
    private bool _started;
    private bool _shutdownDone;
    private bool _suppressSelectionChange;

    // State
    private AppFilterTab _activeFilter = AppFilterTab.All;
    private string _selectedIdentityKey = "";
    private PendingAlert? _currentAlert;
    private NetworkStatusInfo _linkStatus = new();
    private bool _autoAppliedHotspotForCurrentLink;
    private List<AppTrafficSnapshot> _latestSnapshots = [];
    private readonly List<AttemptEvent> _logRows = [];

    // Header controls
    private Label _lblTitle = null!;
    private Label _lblEngineBadge = null!;
    private Label _lblVpnBadge = null!;
    private ModernButton _btnModeRestricted = null!;
    private ModernButton _btnModeSmart = null!;
    private ModernButton _btnModeMonitor = null!;
    private Label _lblLinkInfo = null!;
    private Label _lblMeterStatus = null!;
    private ModernButton _btnForceMetered = null!;
    private ModernButton _btnSuppressHogs = null!;

    // Telemetry strip
    private Label _lblLiveDown = null!;
    private Label _lblLiveUp = null!;
    private DualSparklineControl _sparkline = null!;
    private Label _lblSessionBurned = null!;
    private Label _lblSessionSplit = null!;
    private Label _lblSessionSaved = null!;
    private ModernButton _btnResetSession = null!;
    private ComboBox _cmbBudget = null!;
    private Label _lblBudgetText = null!;
    private BudgetBarControl _budgetBar = null!;
    private CheckBox _chkAutoLockBudget = null!;
    private Label _lblModeSummary = null!;
    private Label _lblCountsSummary = null!;
    private CheckBox _chkKeepRules = null!;

    // Alert bar
    private RoundedCard _alertBanner = null!;
    private Label _lblAlertTitle = null!;
    private Label _lblAlertDetail = null!;

    // Filter + Grid
    private ModernButton[] _filterButtons = [];
    private TextBox _txtSearch = null!;
    private DataGridView _gridApps = null!;

    // Command Deck
    private Label _lblSelectedApp = null!;
    private Label _lblSelectedReason = null!;
    private ModernButton _btnActAllow = null!;
    private ModernButton _btnActThrottle = null!;
    private ModernButton _btnActQuarantine = null!;
    private ModernButton _btnActFreeze = null!;
    private ModernButton _btnActKill = null!;
    private ModernButton _btnActFolder = null!;
    private ContextMenuStrip _throttleMenu = null!;

    // Bottom tabs
    private TabControl _bottomTabs = null!;
    private DataGridView _gridLog = null!;
    private TextBox _txtInspector = null!;
    private DataGridView _gridSockets = null!;
    private DataGridView _gridRules = null!;

    public MainForm()
    {
        _prefs = AppPrefs.Load();
        if (_prefs.Rules.Count == 0)
            _prefs.Rules = AppPrefsData.CreateDefaultRules();

        _policyEngine.Mode = _prefs.ShieldMode;
        _policyEngine.LoadRules(_prefs.Rules);

        _networkEngine = new NetworkEngine(_identityService, _policyEngine, _dnsResolver)
        {
            AlertOnUnknownApp = _prefs.AlertOnUnknownApp
        };
        _networkEngine.OnAttemptEvent += HandleEngineAttemptEvent;
        _networkEngine.OnPendingAlert += HandleEnginePendingAlert;

        InitializeFormWindow();
        BuildLayout();
        SetupTrayIcon();

        ApplyModeVisuals();
        RefreshRulesTab();

        _uiTimer.Tick += (_, _) => RefreshUiTick();
        _linkTimer.Tick += (_, _) => ProbeLinkAndApplyHotspotPolicies();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        // Enable Windows 11 dark titlebar
        try
        {
            int useDark = 1;
            DwmSetWindowAttribute(Handle, 20, ref useDark, sizeof(int));
        }
        catch { }
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        if (_started) return;
        _started = true;

        _networkEngine.Start();
        UpdateEngineBadges();
        ProbeLinkAndApplyHotspotPolicies();

        _uiTimer.Start();
        _linkTimer.Start();
    }

    private void InitializeFormWindow()
    {
        Text = "DataCommand — Windows 11 Hotspot & VPN Internet Command Center";
        Width = 1280;
        Height = 840;
        MinimumSize = new Size(1024, 680);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.BgWindow;
        ForeColor = Theme.TextPrimary;
        Font = new Font("Segoe UI", 9f);

        FormClosing += MainForm_FormClosing;
    }

    private void BuildLayout()
    {
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            BackColor = Theme.BgWindow,
            ColumnCount = 1,
            RowCount = 5,
            Padding = new Padding(12, 10, 12, 10)
        };
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 74));  // Header
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 114)); // Telemetry 4-cards
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // Alert banner (collapsible)
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 64));   // Grid + Command Deck
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 36));   // Bottom tabs
        Controls.Add(root);

        // 1. HEADER CARD
        var headerCard = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 8), Padding = new Padding(12, 8, 12, 8) };
        BuildHeader(headerCard);
        root.Controls.Add(headerCard, 0, 0);

        // 2. TELEMETRY STRIP
        var telemGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 4,
            RowCount = 1,
            Margin = new Padding(0, 0, 0, 8)
        };
        for (int i = 0; i < 4; i++)
            telemGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
        BuildTelemetryCards(telemGrid);
        root.Controls.Add(telemGrid, 0, 1);

        // 3. LIVE ALERT BANNER
        _alertBanner = new RoundedCard
        {
            Dock = DockStyle.Top,
            Height = 46,
            FillColor = Color.FromArgb(0x2B, 0x16, 0x1B),
            BorderColor = Theme.Crimson,
            Margin = new Padding(0, 0, 0, 8),
            Padding = new Padding(12, 6, 12, 6),
            Visible = false
        };
        BuildAlertBanner(_alertBanner);
        root.Controls.Add(_alertBanner, 0, 2);

        // 4. MAIN WORKSPACE (Filter + Grid + Command Deck)
        var mainCard = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 8), Padding = new Padding(10) };
        BuildMainWorkspace(mainCard);
        root.Controls.Add(mainCard, 0, 3);

        // 5. BOTTOM TABS
        var bottomCard = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0), Padding = new Padding(8) };
        BuildBottomTabs(bottomCard);
        root.Controls.Add(bottomCard, 0, 4);
    }

    private void BuildHeader(RoundedCard header)
    {
        var tbl = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 1 };
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 32));
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 38));
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 30));
        header.Controls.Add(tbl);

        // Left: Brand + Engine + VPN status
        var left = new Panel { Dock = DockStyle.Fill };
        _lblTitle = new Label
        {
            Text = "DATACOMMAND",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            ForeColor = Theme.Cyan,
            Location = new Point(0, 0),
            AutoSize = true
        };
        _lblEngineBadge = new Label
        {
            Text = "Engine starting...",
            Font = new Font("Segoe UI", 8f, FontStyle.Bold),
            ForeColor = Theme.Emerald,
            Location = new Point(2, 24),
            AutoSize = true
        };
        _lblVpnBadge = new Label
        {
            Text = "Checking VPN / Proxy...",
            Font = new Font("Segoe UI", 8f),
            ForeColor = Theme.TextSecondary,
            Location = new Point(2, 40),
            AutoSize = true
        };
        left.Controls.AddRange([_lblTitle, _lblEngineBadge, _lblVpnBadge]);
        tbl.Controls.Add(left, 0, 0);

        // Center: Mode Switcher
        var center = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            Padding = new Padding(4, 10, 4, 0)
        };
        _btnModeRestricted = new ModernButton { Text = "🔒 RESTRICTED MODE", Width = 148, Height = 34, Margin = new Padding(0, 0, 6, 0) };
        _btnModeSmart = new ModernButton { Text = "🛡 SMART HOTSPOT", Width = 142, Height = 34, Margin = new Padding(0, 0, 6, 0) };
        _btnModeMonitor = new ModernButton { Text = "👁 MONITOR ONLY", Width = 128, Height = 34 };

        _btnModeRestricted.Click += (_, _) => SetShieldMode(ShieldMode.Restricted);
        _btnModeSmart.Click += (_, _) => SetShieldMode(ShieldMode.SmartHotspot);
        _btnModeMonitor.Click += (_, _) => SetShieldMode(ShieldMode.MonitorOnly);

        center.Controls.AddRange([_btnModeRestricted, _btnModeSmart, _btnModeMonitor]);
        tbl.Controls.Add(center, 1, 0);

        // Right: Hotspot Link + Metered + Suppress Hogs
        var right = new Panel { Dock = DockStyle.Fill };
        _lblLinkInfo = new Label
        {
            Text = "Probing network...",
            Font = new Font("Segoe UI", 8.2f, FontStyle.Bold),
            ForeColor = Theme.TextPrimary,
            Location = new Point(0, 2),
            Size = new Size(340, 18),
            AutoEllipsis = true
        };
        _lblMeterStatus = new Label
        {
            Text = "Meter: Checking...",
            Font = new Font("Segoe UI", 8f, FontStyle.Bold),
            ForeColor = Theme.Amber,
            Location = new Point(0, 22),
            AutoSize = true
        };
        _btnForceMetered = new ModernButton
        {
            Text = "Force Metered",
            Width = 104,
            Height = 24,
            Location = new Point(155, 22),
            FillColor = Color.FromArgb(0x28, 0x20, 0x10),
            BorderColor = Theme.Amber,
            ForeColor = Theme.Amber
        };
        _btnForceMetered.Click += (_, _) => ForceMeteredNow();

        _btnSuppressHogs = new ModernButton
        {
            Text = "⚡ Kill Hogs",
            Width = 96,
            Height = 24,
            Location = new Point(265, 22),
            FillColor = Color.FromArgb(0x30, 0x14, 0x18),
            BorderColor = Theme.Crimson,
            ForeColor = Theme.Crimson
        };
        _btnSuppressHogs.Click += (_, _) => SuppressHogsNow();

        right.Controls.AddRange([_lblLinkInfo, _lblMeterStatus, _btnForceMetered, _btnSuppressHogs]);
        tbl.Controls.Add(right, 2, 0);
    }

    private void BuildTelemetryCards(TableLayoutPanel grid)
    {
        // Card 1: Live Throughput + Sparkline
        var c1 = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 8, 0), Padding = new Padding(10, 8, 10, 8) };
        c1.Controls.Add(MakeCardHeader("LIVE INTERNET SPEED"));
        _lblLiveDown = new Label
        {
            Text = "↓ 0 KB/s",
            Font = new Font("Consolas", 11.5f, FontStyle.Bold),
            ForeColor = Theme.Cyan,
            Location = new Point(10, 26),
            AutoSize = true
        };
        _lblLiveUp = new Label
        {
            Text = "↑ 0 KB/s",
            Font = new Font("Consolas", 10f, FontStyle.Bold),
            ForeColor = Theme.Amber,
            Location = new Point(145, 28),
            AutoSize = true
        };
        _sparkline = new DualSparklineControl
        {
            Location = new Point(10, 50),
            Size = new Size(270, 48),
            Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
        };
        c1.Controls.AddRange([_lblLiveDown, _lblLiveUp, _sparkline]);
        grid.Controls.Add(c1, 0, 0);

        // Card 2: Session Burned & Blocked/Saved
        var c2 = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 8, 0), Padding = new Padding(10, 8, 10, 8) };
        c2.Controls.Add(MakeCardHeader("SESSION DATA & SAVED"));
        _lblSessionBurned = new Label
        {
            Text = "0.0 MB",
            Font = new Font("Consolas", 14f, FontStyle.Bold),
            ForeColor = Theme.TextPrimary,
            Location = new Point(10, 26),
            AutoSize = true
        };
        _lblSessionSplit = new Label
        {
            Text = "↓ 0.0 MB   ↑ 0.0 MB",
            Font = new Font("Consolas", 8.5f),
            ForeColor = Theme.TextSecondary,
            Location = new Point(10, 53),
            AutoSize = true
        };
        _lblSessionSaved = new Label
        {
            Text = "Blocked: 0.0 MB (0 pkts)",
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            ForeColor = Theme.Emerald,
            Location = new Point(10, 74),
            AutoSize = true
        };
        _btnResetSession = new ModernButton
        {
            Text = "Reset",
            Width = 56,
            Height = 22,
            Location = new Point(222, 8),
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _btnResetSession.Click += (_, _) =>
        {
            _networkEngine.ClearSessionCounters();
            _policyEngine.BudgetLocked = false;
            RefreshUiTick();
        };
        c2.Controls.AddRange([_lblSessionBurned, _lblSessionSplit, _lblSessionSaved, _btnResetSession]);
        grid.Controls.Add(c2, 1, 0);

        // Card 3: Hotspot Budget
        var c3 = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 8, 0), Padding = new Padding(10, 8, 10, 8) };
        c3.Controls.Add(MakeCardHeader("HOTSPOT DATA BUDGET"));
        _cmbBudget = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 8.2f),
            Location = new Point(185, 6),
            Width = 96,
            Anchor = AnchorStyles.Top | AnchorStyles.Right
        };
        _cmbBudget.Items.AddRange(["250 MB", "500 MB", "1 GB", "2 GB", "5 GB", "Unlimited"]);
        _cmbBudget.SelectedIndex = _prefs.SessionBudgetMb switch
        {
            250 => 0,
            500 => 1,
            1024 => 2,
            2048 => 3,
            5120 => 4,
            0 => 5,
            _ => 1
        };
        _cmbBudget.SelectedIndexChanged += (_, _) =>
        {
            _prefs.SessionBudgetMb = _cmbBudget.SelectedIndex switch
            {
                0 => 250,
                1 => 500,
                2 => 1024,
                3 => 2048,
                4 => 5120,
                _ => 0
            };
            _policyEngine.BudgetLocked = false;
            AppPrefs.Save(_prefs);
            RefreshUiTick();
        };
        _lblBudgetText = new Label
        {
            Text = "0.0 / 500 MB (0%)",
            Font = new Font("Consolas", 9.5f, FontStyle.Bold),
            ForeColor = Theme.TextPrimary,
            Location = new Point(10, 32),
            AutoSize = true
        };
        _budgetBar = new BudgetBarControl
        {
            Location = new Point(10, 56),
            Size = new Size(270, 10),
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
        };
        _chkAutoLockBudget = new CheckBox
        {
            Text = "Auto-lockdown to Restricted at 100%",
            Checked = _prefs.AutoLockdownOnBudgetHit,
            ForeColor = Theme.TextSecondary,
            Font = new Font("Segoe UI", 8f),
            Location = new Point(10, 74),
            AutoSize = true
        };
        _chkAutoLockBudget.CheckedChanged += (_, _) =>
        {
            _prefs.AutoLockdownOnBudgetHit = _chkAutoLockBudget.Checked;
            AppPrefs.Save(_prefs);
        };
        c3.Controls.AddRange([_cmbBudget, _lblBudgetText, _budgetBar, _chkAutoLockBudget]);
        grid.Controls.Add(c3, 2, 0);

        // Card 4: Shield & Allowlist Summary
        var c4 = new RoundedCard { Dock = DockStyle.Fill, Margin = new Padding(0), Padding = new Padding(10, 8, 10, 8) };
        c4.Controls.Add(MakeCardHeader("SHIELD & ALLOWLIST"));
        _lblModeSummary = new Label
        {
            Text = "Restricted: Allowlist Only",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Theme.Emerald,
            Location = new Point(10, 28),
            Size = new Size(270, 20),
            AutoEllipsis = true
        };
        _lblCountsSummary = new Label
        {
            Text = "Allowed: 0  |  Throttled: 0  |  Blocked: 0",
            Font = new Font("Segoe UI", 8.2f),
            ForeColor = Theme.TextSecondary,
            Location = new Point(10, 52),
            AutoSize = true
        };
        _chkKeepRules = new CheckBox
        {
            Text = "Keep Windows Firewall rules after exit",
            Checked = _prefs.KeepRulesOnExit,
            ForeColor = Theme.TextSecondary,
            Font = new Font("Segoe UI", 8f),
            Location = new Point(10, 74),
            AutoSize = true
        };
        _chkKeepRules.CheckedChanged += (_, _) =>
        {
            _prefs.KeepRulesOnExit = _chkKeepRules.Checked;
            AppPrefs.Save(_prefs);
        };
        c4.Controls.AddRange([_lblModeSummary, _lblCountsSummary, _chkKeepRules]);
        grid.Controls.Add(c4, 3, 0);
    }

    private static Label MakeCardHeader(string text) => new()
    {
        Text = text,
        Font = new Font("Segoe UI", 7.6f, FontStyle.Bold),
        ForeColor = Theme.TextMuted,
        Location = new Point(10, 8),
        AutoSize = true
    };

    private void BuildAlertBanner(RoundedCard banner)
    {
        var tbl = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        banner.Controls.Add(tbl);

        var textPanel = new Panel { Dock = DockStyle.Fill };
        _lblAlertTitle = new Label
        {
            Text = "⚠ Blocked app attempt",
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = Theme.Crimson,
            Location = new Point(0, 0),
            AutoSize = true
        };
        _lblAlertDetail = new Label
        {
            Text = "",
            Font = new Font("Segoe UI", 8.2f),
            ForeColor = Theme.TextPrimary,
            Location = new Point(0, 17),
            Size = new Size(650, 18),
            AutoEllipsis = true
        };
        textPanel.Controls.AddRange([_lblAlertTitle, _lblAlertDetail]);
        tbl.Controls.Add(textPanel, 0, 0);

        var btns = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = false, Padding = new Padding(0, 3, 0, 0) };
        var bAllow = new ModernButton { Text = "✓ Allow", Width = 78, Height = 26, FillColor = Color.FromArgb(0x0D, 0x33, 0x26), BorderColor = Theme.Emerald, ForeColor = Theme.Emerald };
        var bThrottle = new ModernButton { Text = "⏱ 64 KB/s", Width = 86, Height = 26, FillColor = Color.FromArgb(0x33, 0x24, 0x0E), BorderColor = Theme.Amber, ForeColor = Theme.Amber };
        var bKeep = new ModernButton { Text = "Keep Blocked", Width = 100, Height = 26 };
        var bKill = new ModernButton { Text = "✖ Kill", Width = 68, Height = 26, FillColor = Color.FromArgb(0x3A, 0x15, 0x1A), BorderColor = Theme.Crimson, ForeColor = Theme.Crimson };

        bAllow.Click += (_, _) => HandleBannerDecision(AppRuleAction.Allow, 0);
        bThrottle.Click += (_, _) => HandleBannerDecision(AppRuleAction.Throttle, 64);
        bKeep.Click += (_, _) => { _alertBanner.Visible = false; ShowNextQueuedAlert(); };
        bKill.Click += (_, _) =>
        {
            if (_currentAlert != null)
            {
                ProcessControl.KillProcess(_currentAlert.Pid, out _);
                _alertBanner.Visible = false;
                ShowNextQueuedAlert();
            }
        };

        btns.Controls.AddRange([bAllow, bThrottle, bKeep, bKill]);
        tbl.Controls.Add(btns, 1, 0);
    }

    private void BuildMainWorkspace(RoundedCard card)
    {
        var tbl = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        tbl.RowStyles.Add(new RowStyle(SizeType.Absolute, 36)); // Filter bar
        tbl.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // DataGridView
        tbl.RowStyles.Add(new RowStyle(SizeType.Absolute, 42)); // Command Deck
        card.Controls.Add(tbl);

        // Filter bar
        var filterBar = new Panel { Dock = DockStyle.Fill };
        var flowFilters = new FlowLayoutPanel { Dock = DockStyle.Left, Width = 690, WrapContents = false, Padding = new Padding(0, 2, 0, 0) };
        var defs = new (AppFilterTab Tab, string Label)[]
        {
            (AppFilterTab.All, "All Apps"),
            (AppFilterTab.BurningNow, "🔥 Burning Now"),
            (AppFilterTab.Allowed, "✓ Allowed"),
            (AppFilterTab.Throttled, "⏱ Throttled"),
            (AppFilterTab.Quarantined, "⛔ Quarantined"),
            (AppFilterTab.KnownHogs, "⚠ Known Hogs")
        };

        _filterButtons = defs.Select(d =>
        {
            var btn = new ModernButton { Text = d.Label, Width = 108, Height = 28, Tag = d.Tab, Margin = new Padding(0, 0, 5, 0) };
            btn.Click += (_, _) => { _activeFilter = d.Tab; UpdateFilterVisuals(); RenderGridRows(); };
            return btn;
        }).ToArray();
        flowFilters.Controls.AddRange(_filterButtons);

        _txtSearch = new TextBox
        {
            PlaceholderText = "Search app, Windows service (DoSvc, wuauserv), exe, or IP...",
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 9f),
            Dock = DockStyle.Right,
            Width = 340
        };
        _txtSearch.TextChanged += (_, _) => RenderGridRows();

        filterBar.Controls.Add(flowFilters);
        filterBar.Controls.Add(_txtSearch);
        tbl.Controls.Add(filterBar, 0, 0);

        // Apps Grid
        _gridApps = CreateDarkGrid();
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Key", Visible = false });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "App", HeaderText = "Application / Service", FillWeight = 28, MinimumWidth = 210 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Category", HeaderText = "Tag", FillWeight = 10, MinimumWidth = 85 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "State", HeaderText = "Rule / State", FillWeight = 14, MinimumWidth = 115 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Rate", HeaderText = "Live ↓ / ↑", FillWeight = 14, MinimumWidth = 120 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Total", HeaderText = "Session Data", FillWeight = 10, MinimumWidth = 90 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Blocked", HeaderText = "Blocked", FillWeight = 10, MinimumWidth = 90 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Sockets", HeaderText = "Threads/Sockets", FillWeight = 10, MinimumWidth = 90 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "Dest", HeaderText = "Top Destination", FillWeight = 18, MinimumWidth = 150 });

        _gridApps.SelectionChanged += (_, _) =>
        {
            if (_suppressSelectionChange) return;
            if (_gridApps.SelectedRows.Count > 0)
            {
                _selectedIdentityKey = _gridApps.SelectedRows[0].Cells["Key"].Value?.ToString() ?? "";
                UpdateCommandDeck();
                UpdateInspectorTab();
            }
        };
        _gridApps.CellFormatting += GridApps_CellFormatting;
        tbl.Controls.Add(_gridApps, 0, 1);

        // Command Deck
        var deck = new Panel { Dock = DockStyle.Fill, BackColor = Theme.BgCardAlt, Padding = new Padding(8, 5, 8, 4) };
        _lblSelectedApp = new Label
        {
            Text = "Select an app or service above to control it",
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = Theme.TextPrimary,
            Location = new Point(8, 3),
            Size = new Size(340, 18),
            AutoEllipsis = true
        };
        _lblSelectedReason = new Label
        {
            Text = "",
            Font = new Font("Segoe UI", 7.8f),
            ForeColor = Theme.TextSecondary,
            Location = new Point(8, 21),
            Size = new Size(340, 16),
            AutoEllipsis = true
        };

        var deckBtns = new FlowLayoutPanel
        {
            Dock = DockStyle.Right,
            AutoSize = true,
            WrapContents = false,
            Padding = new Padding(0, 2, 0, 0)
        };

        _btnActAllow = new ModernButton { Text = "✓ Allow", Width = 84, Height = 28, FillColor = Color.FromArgb(0x0D, 0x33, 0x26), BorderColor = Theme.Emerald, ForeColor = Theme.Emerald, Margin = new Padding(0, 0, 6, 0) };
        _btnActThrottle = new ModernButton { Text = "⏱ Throttle ▾", Width = 102, Height = 28, FillColor = Color.FromArgb(0x33, 0x24, 0x0E), BorderColor = Theme.Amber, ForeColor = Theme.Amber, Margin = new Padding(0, 0, 6, 0) };
        _btnActQuarantine = new ModernButton { Text = "⛔ Quarantine", Width = 106, Height = 28, FillColor = Color.FromArgb(0x3A, 0x15, 0x1A), BorderColor = Theme.Crimson, ForeColor = Theme.Crimson, Margin = new Padding(0, 0, 6, 0) };
        _btnActFreeze = new ModernButton { Text = "❄ Freeze Threads", Width = 114, Height = 28, Margin = new Padding(0, 0, 6, 0) };
        _btnActKill = new ModernButton { Text = "✖ Kill / Stop", Width = 96, Height = 28, Margin = new Padding(0, 0, 6, 0) };
        _btnActFolder = new ModernButton { Text = "📂 Folder", Width = 80, Height = 28 };

        _throttleMenu = new ContextMenuStrip { BackColor = Theme.BgCard, ForeColor = Theme.TextPrimary };
        foreach (int kbps in new[] { 16, 32, 64, 128, 256, 512, 1024 })
        {
            int cap = kbps;
            _throttleMenu.Items.Add($"Limit to {cap} KB/s ↓ / {Math.Max(16, cap / 2)} KB/s ↑", null, (_, _) => ApplySelectedThrottle(cap, Math.Max(16, cap / 2)));
        }
        _throttleMenu.Items.Add(new ToolStripSeparator());
        _throttleMenu.Items.Add("Custom KB/s limit...", null, (_, _) => PromptCustomThrottle());

        _btnActAllow.Click += (_, _) => ApplyRuleToSelected(AppRuleAction.Allow, 0, 0);
        _btnActThrottle.Click += (_, _) => _throttleMenu.Show(_btnActThrottle, new Point(0, _btnActThrottle.Height));
        _btnActQuarantine.Click += (_, _) => ApplyRuleToSelected(AppRuleAction.Quarantine, 0, 0);
        _btnActFreeze.Click += (_, _) => ToggleFreezeSelected();
        _btnActKill.Click += (_, _) => KillOrStopSelected();
        _btnActFolder.Click += (_, _) => OpenSelectedFolder();

        deckBtns.Controls.AddRange([_btnActAllow, _btnActThrottle, _btnActQuarantine, _btnActFreeze, _btnActKill, _btnActFolder]);
        deck.Controls.Add(_lblSelectedApp);
        deck.Controls.Add(_lblSelectedReason);
        deck.Controls.Add(deckBtns);
        tbl.Controls.Add(deck, 0, 2);

        UpdateFilterVisuals();
        UpdateCommandDeck();
    }

    private void BuildBottomTabs(RoundedCard card)
    {
        _bottomTabs = new TabControl { Dock = DockStyle.Fill };

        // Tab 1: Live Attempt & Block Feed
        var tabLog = new TabPage("Live Attempt & Block Log") { BackColor = Theme.BgCard, ForeColor = Theme.TextPrimary };
        _gridLog = CreateDarkGrid();
        _gridLog.Columns.Add(new DataGridViewTextBoxColumn { Name = "Time", HeaderText = "Time", FillWeight = 10, MinimumWidth = 75 });
        _gridLog.Columns.Add(new DataGridViewTextBoxColumn { Name = "Outcome", HeaderText = "Action", FillWeight = 12, MinimumWidth = 95 });
        _gridLog.Columns.Add(new DataGridViewTextBoxColumn { Name = "App", HeaderText = "App / Service", FillWeight = 24, MinimumWidth = 170 });
        _gridLog.Columns.Add(new DataGridViewTextBoxColumn { Name = "Dest", HeaderText = "Destination", FillWeight = 24, MinimumWidth = 170 });
        _gridLog.Columns.Add(new DataGridViewTextBoxColumn { Name = "Reason", HeaderText = "Intelligence / Note", FillWeight = 30, MinimumWidth = 200 });
        tabLog.Controls.Add(_gridLog);

        // Tab 2: Selected App Inspector & Sockets
        var tabInspect = new TabPage("Selected App Sockets & Details") { BackColor = Theme.BgCard, ForeColor = Theme.TextPrimary };
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Vertical,
            Panel1MinSize = 100,
            Panel2MinSize = 100
        };
        bool splitterInitialized = false;
        split.SizeChanged += (_, _) =>
        {
            if (splitterInitialized) return;
            int minTotal = split.Panel1MinSize + split.Panel2MinSize + split.SplitterWidth + 20;
            if (split.Width > minTotal)
            {
                split.SplitterDistance = Math.Clamp(380, split.Panel1MinSize, split.Width - split.Panel2MinSize - split.SplitterWidth);
                splitterInitialized = true;
            }
        };
        _txtInspector = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            BorderStyle = BorderStyle.None,
            Font = new Font("Consolas", 8.8f)
        };
        _gridSockets = CreateDarkGrid();
        _gridSockets.Columns.Add(new DataGridViewTextBoxColumn { Name = "Pid", HeaderText = "PID", FillWeight = 10 });
        _gridSockets.Columns.Add(new DataGridViewTextBoxColumn { Name = "Proto", HeaderText = "Proto", FillWeight = 10 });
        _gridSockets.Columns.Add(new DataGridViewTextBoxColumn { Name = "Local", HeaderText = "Local", FillWeight = 25 });
        _gridSockets.Columns.Add(new DataGridViewTextBoxColumn { Name = "Remote", HeaderText = "Remote Endpoint", FillWeight = 35 });
        _gridSockets.Columns.Add(new DataGridViewTextBoxColumn { Name = "State", HeaderText = "State", FillWeight = 20 });
        split.Panel1.Controls.Add(_txtInspector);
        split.Panel2.Controls.Add(_gridSockets);
        tabInspect.Controls.Add(split);

        // Tab 3: Allowlist & Rules Manager
        var tabRules = new TabPage("Allowed List & Custom Rules") { BackColor = Theme.BgCard, ForeColor = Theme.TextPrimary };
        var rulesPanel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        rulesPanel.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
        rulesPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var rulesBar = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(4, 4, 4, 2) };
        var btnAddExe = new ModernButton { Text = "+ Allow Program (.exe)...", Width = 165, Height = 26, FillColor = Color.FromArgb(0x0D, 0x33, 0x26), BorderColor = Theme.Emerald, ForeColor = Theme.Emerald, Margin = new Padding(0, 0, 8, 0) };
        var btnRemoveRule = new ModernButton { Text = "Remove Selected Rule", Width = 155, Height = 26, Margin = new Padding(0, 0, 8, 0) };
        var btnResetDefaults = new ModernButton { Text = "↺ Reset Defaults (Firefox + AntiGravity)", Width = 250, Height = 26 };

        btnAddExe.Click += (_, _) => BrowseAndAllowExe();
        btnRemoveRule.Click += (_, _) => RemoveSelectedRule();
        btnResetDefaults.Click += (_, _) =>
        {
            _prefs.Rules = AppPrefsData.CreateDefaultRules();
            _policyEngine.LoadRules(_prefs.Rules);
            FirewallControl.RemoveAllDataCommandRules();
            AppPrefs.Save(_prefs);
            RefreshRulesTab();
            RefreshUiTick();
        };
        rulesBar.Controls.AddRange([btnAddExe, btnRemoveRule, btnResetDefaults]);

        _gridRules = CreateDarkGrid();
        _gridRules.Columns.Add(new DataGridViewTextBoxColumn { Name = "Key", HeaderText = "Identity Key", FillWeight = 25 });
        _gridRules.Columns.Add(new DataGridViewTextBoxColumn { Name = "Name", HeaderText = "Application / Service", FillWeight = 30 });
        _gridRules.Columns.Add(new DataGridViewTextBoxColumn { Name = "Action", HeaderText = "Rule Action", FillWeight = 20 });
        _gridRules.Columns.Add(new DataGridViewTextBoxColumn { Name = "Limits", HeaderText = "Speed Cap", FillWeight = 25 });

        rulesPanel.Controls.Add(rulesBar, 0, 0);
        rulesPanel.Controls.Add(_gridRules, 0, 1);
        tabRules.Controls.Add(rulesPanel);

        _bottomTabs.TabPages.AddRange([tabLog, tabInspect, tabRules]);
        card.Controls.Add(_bottomTabs);
    }

    private static DataGridView CreateDarkGrid()
    {
        var g = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = Theme.BgInput,
            BorderStyle = BorderStyle.None,
            CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal,
            GridColor = Theme.Border,
            ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None,
            EnableHeadersVisualStyles = false,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            ReadOnly = true,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            RowTemplate = { Height = 26 }
        };
        g.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = Theme.BgCardAlt,
            ForeColor = Theme.TextSecondary,
            Font = new Font("Segoe UI", 8.2f, FontStyle.Bold),
            Padding = new Padding(6, 4, 6, 4)
        };
        g.DefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            SelectionBackColor = Color.FromArgb(0x1E, 0x3A, 0x5F),
            SelectionForeColor = Theme.TextPrimary,
            Font = new Font("Segoe UI", 8.6f),
            Padding = new Padding(6, 2, 6, 2)
        };
        g.ColumnHeadersHeight = 28;
        Theme.EnableDoubleBuffering(g);
        return g;
    }

    private void GridApps_CellFormatting(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (e.RowIndex < 0 || e.Value == null) return;
        string col = _gridApps.Columns[e.ColumnIndex].Name;
        string val = e.Value.ToString() ?? "";

        if (col == "State")
        {
            e.CellStyle!.Font = FontCellBold82;
            if (val.Contains("QUARANTINED") || val.Contains("FROZEN"))
                e.CellStyle.ForeColor = Theme.Crimson;
            else if (val.Contains("THROTTLED"))
                e.CellStyle.ForeColor = Theme.Amber;
            else if (val.Contains("VPN CARRIER"))
                e.CellStyle.ForeColor = Theme.Violet;
            else
                e.CellStyle.ForeColor = Theme.Emerald;
        }
        else if (col == "Category")
        {
            e.CellStyle!.Font = FontCellBold78;
            e.CellStyle.ForeColor = val is "WIN UPDATE" or "TELEMETRY" or "STORE/BITS" or "CLOUD SYNC" or "GAME/PATCH"
                ? Theme.Crimson
                : val == "VPN CARRIER" ? Theme.Violet
                : val == "BROWSER" ? Theme.Cyan
                : Theme.TextSecondary;
        }
        else if (col == "Rate")
        {
            e.CellStyle!.Font = FontMonoBold85;
            e.CellStyle.ForeColor = val != "—" ? Theme.Cyan : Theme.TextMuted;
        }
        else if (col == "Blocked")
        {
            e.CellStyle!.Font = FontMono83;
            e.CellStyle.ForeColor = val != "0" ? Theme.Crimson : Theme.TextMuted;
        }
    }

    private void SetShieldMode(ShieldMode mode)
    {
        _prefs.ShieldMode = mode;
        _policyEngine.Mode = mode;
        _policyEngine.BudgetLocked = false;
        _networkEngine.ResetAlertHistory();
        AppPrefs.Save(_prefs);

        if (mode is ShieldMode.Restricted or ShieldMode.SmartHotspot)
        {
            _ = Task.Run(() =>
            {
                if (_prefs.AutoForceMeteredOnHotspot)
                    HotspotManager.ForceWindowsMetered(out _);
                if (_prefs.AutoStopHogServices)
                    HotspotManager.SuppressKnownHogServices(_identityService, _networkEngine);
            });
        }

        ApplyModeVisuals();
        RefreshUiTick();
    }

    private void ApplyModeVisuals()
    {
        var activeMode = _policyEngine.BudgetLocked ? ShieldMode.Restricted : _prefs.ShieldMode;

        StyleModeBtn(_btnModeRestricted, activeMode == ShieldMode.Restricted, Theme.Emerald, Color.FromArgb(0x0D, 0x33, 0x26));
        StyleModeBtn(_btnModeSmart, activeMode == ShieldMode.SmartHotspot, Theme.Cyan, Color.FromArgb(0x0E, 0x2F, 0x3F));
        StyleModeBtn(_btnModeMonitor, activeMode == ShieldMode.MonitorOnly, Theme.TextPrimary, Color.FromArgb(0x23, 0x30, 0x47));

        _lblModeSummary.Text = _policyEngine.BudgetLocked
            ? "BUDGET LOCKED -> Restricted (Allowlist Only)"
            : activeMode switch
            {
                ShieldMode.Restricted => "Restricted: Allowlist Only (Firefox, AntiGravity + Essential)",
                ShieldMode.SmartHotspot => "Smart Hotspot: Known Hogs Auto-Blocked",
                _ => "Monitor Only: Watching All Traffic"
            };
        _lblModeSummary.ForeColor = _policyEngine.BudgetLocked ? Theme.Crimson
            : activeMode == ShieldMode.Restricted ? Theme.Emerald
            : activeMode == ShieldMode.SmartHotspot ? Theme.Cyan
            : Theme.TextSecondary;

        UpdateTrayIcon();
    }

    private static void StyleModeBtn(ModernButton btn, bool active, Color accent, Color activeBg)
    {
        btn.FillColor = active ? activeBg : Color.FromArgb(0x16, 0x20, 0x32);
        btn.BorderColor = active ? accent : Theme.BorderBright;
        btn.ForeColor = active ? accent : Theme.TextSecondary;
        btn.Invalidate();
    }

    private void UpdateFilterVisuals()
    {
        foreach (var btn in _filterButtons)
        {
            bool active = btn.Tag is AppFilterTab t && t == _activeFilter;
            btn.FillColor = active ? Color.FromArgb(0x16, 0x2C, 0x46) : Color.FromArgb(0x16, 0x20, 0x32);
            btn.BorderColor = active ? Theme.Cyan : Theme.Border;
            btn.ForeColor = active ? Theme.Cyan : Theme.TextSecondary;
            btn.Invalidate();
        }
    }

    private void UpdateEngineBadges()
    {
        _lblEngineBadge.Text = _networkEngine.EngineStatus;
        _lblEngineBadge.ForeColor = _networkEngine.IsWinDivertActive ? Theme.Emerald : Theme.Amber;
        _lblVpnBadge.Text = _networkEngine.VpnInspectSummary;
        _lblVpnBadge.ForeColor = _networkEngine.HasActiveVpnTunnel ? Theme.Violet : Theme.TextSecondary;
    }

    private void ProbeLinkAndApplyHotspotPolicies()
    {
        _ = Task.Run(() =>
        {
            var info = HotspotManager.ProbeActiveLink();
            if (IsDisposed || !IsHandleCreated) return;

            try
            {
                BeginInvoke(() =>
                {
                    if (IsDisposed) return;
                    _linkStatus = info;
                    if (!info.IsConnected)
                    {
                        _lblLinkInfo.Text = "Offline / No active internet gateway";
                        _lblLinkInfo.ForeColor = Theme.TextMuted;
                        _lblMeterStatus.Text = "Meter: Offline";
                        _lblMeterStatus.ForeColor = Theme.TextMuted;
                        _autoAppliedHotspotForCurrentLink = false;
                        return;
                    }

                    string hotspotTag = info.LooksLikeHotspot ? $" 📱 {info.HotspotHint}" : "";
                    _lblLinkInfo.Text = $"{info.SsidOrProfile} ({info.GatewayIp}){hotspotTag}";
                    _lblLinkInfo.ForeColor = info.LooksLikeHotspot ? Theme.Cyan : Theme.TextPrimary;

                    if (info.IsWindowsMetered == true)
                    {
                        _lblMeterStatus.Text = "Windows Meter: METERED ✓";
                        _lblMeterStatus.ForeColor = Theme.Emerald;
                        _btnForceMetered.Visible = false;
                    }
                    else if (info.IsWindowsMetered == false)
                    {
                        _lblMeterStatus.Text = "⚠ WINDOWS SEES UNLIMITED!";
                        _lblMeterStatus.ForeColor = Theme.Crimson;
                        _btnForceMetered.Visible = true;
                    }
                    else
                    {
                        _lblMeterStatus.Text = "Meter: Unknown (Click to Force)";
                        _lblMeterStatus.ForeColor = Theme.Amber;
                        _btnForceMetered.Visible = true;
                    }

                    if (info.LooksLikeHotspot && !_autoAppliedHotspotForCurrentLink)
                    {
                        _autoAppliedHotspotForCurrentLink = true;
                        if (_prefs.AutoEnableRestrictedOnHotspot && _prefs.ShieldMode != ShieldMode.Restricted)
                        {
                            SetShieldMode(ShieldMode.Restricted);
                            _trayIcon.ShowBalloonTip(3500, "Hotspot Detected — Restricted Mode Active",
                                $"Phone hotspot ({info.SsidOrProfile}) detected. Only Firefox, AntiGravity & your allowlist can use data.", ToolTipIcon.Info);
                        }
                        else if (_prefs.AutoForceMeteredOnHotspot && info.IsWindowsMetered == false)
                        {
                            ForceMeteredNow();
                        }
                    }
                });
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        });
    }

    private void ForceMeteredNow()
    {
        _ = Task.Run(() =>
        {
            HotspotManager.ForceWindowsMetered(out var msg);
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(() =>
                {
                    if (IsDisposed) return;
                    ProbeLinkAndApplyHotspotPolicies();
                    AppendUiEvent("METERED", "Windows Network", msg);
                });
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        });
    }

    private void SuppressHogsNow()
    {
        _ = Task.Run(() =>
        {
            var (stopped, severed) = HotspotManager.SuppressKnownHogServices(_identityService, _networkEngine);
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(() =>
                {
                    if (IsDisposed) return;
                    AppendUiEvent("SUPPRESS HOGS", "Windows Update / Telemetry / Cloud",
                        $"Stopped {stopped} hog service(s), severed {severed} active socket(s).");
                    RefreshUiTick();
                });
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        });
    }

    private void RefreshUiTick()
    {
        if (IsDisposed) return;

        UpdateEngineBadges();
        _latestSnapshots = _networkEngine.GetSnapshots();

        double downBps = _networkEngine.TotalDownBps;
        double upBps = _networkEngine.TotalUpBps;
        _lblLiveDown.Text = $"↓ {FormatRate(downBps)}";
        _lblLiveUp.Text = $"↑ {FormatRate(upBps)}";
        _sparkline.PushSample(downBps, upBps);

        long totalBytes = _networkEngine.SessionTotalBytes;
        long downBytes = _networkEngine.SessionDownBytes;
        long upBytes = _networkEngine.SessionUpBytes;
        long blockedBytes = _networkEngine.SessionBlockedBytes;
        long blockedPkts = _networkEngine.SessionBlockedPackets;

        _lblSessionBurned.Text = FormatBytes(totalBytes);
        _lblSessionSplit.Text = $"↓ {FormatBytes(downBytes)}   ↑ {FormatBytes(upBytes)}";
        _lblSessionSaved.Text = $"Blocked: {FormatBytes(blockedBytes)} ({blockedPkts:N0} pkts)";

        // Budget check
        if (_prefs.SessionBudgetMb > 0)
        {
            double budgetBytes = _prefs.SessionBudgetMb * 1024.0 * 1024.0;
            double frac = totalBytes / budgetBytes;
            _budgetBar.Fraction = frac;
            _budgetBar.FillColor = frac >= 1.0 ? Theme.Crimson : frac >= 0.8 ? Theme.Amber : Theme.Emerald;
            _lblBudgetText.Text = $"{FormatBytes(totalBytes)} / {_prefs.SessionBudgetMb} MB ({Math.Min(999, frac * 100):0.0}%)";
            _lblBudgetText.ForeColor = frac >= 1.0 ? Theme.Crimson : frac >= 0.8 ? Theme.Amber : Theme.TextPrimary;

            if (frac >= 1.0 && _prefs.AutoLockdownOnBudgetHit && !_policyEngine.BudgetLocked)
            {
                _policyEngine.BudgetLocked = true;
                ApplyModeVisuals();
                _trayIcon.ShowBalloonTip(4000, "DataCommand Budget Hit (100%)",
                    "Hotspot budget reached! Auto-locked to Restricted Mode (allowlist only).", ToolTipIcon.Warning);
            }
        }
        else
        {
            _budgetBar.Fraction = 0;
            _lblBudgetText.Text = $"{FormatBytes(totalBytes)} / Unlimited";
            _lblBudgetText.ForeColor = Theme.TextSecondary;
        }

        int allowed = _latestSnapshots.Count(s => s.Action == AppRuleAction.Allow && !s.IsVpnCarrier);
        int throttled = _latestSnapshots.Count(s => s.Action == AppRuleAction.Throttle);
        int blocked = _latestSnapshots.Count(s => s.Action == AppRuleAction.Quarantine);
        _lblCountsSummary.Text = $"Allowed: {allowed}  |  Throttled: {throttled}  |  Blocked: {blocked}";

        RenderGridRows();
        if (_bottomTabs.SelectedIndex == 1)
            UpdateInspectorTab();

        if (!_alertBanner.Visible)
            ShowNextQueuedAlert();
    }

    private void RenderGridRows()
    {
        string search = _txtSearch.Text.Trim();
        IEnumerable<AppTrafficSnapshot> query = _latestSnapshots;

        query = _activeFilter switch
        {
            AppFilterTab.BurningNow => query.Where(s => s.TotalRateBps >= 64 || s.ActiveTcpCount > 0),
            AppFilterTab.Allowed => query.Where(s => s.Action == AppRuleAction.Allow),
            AppFilterTab.Throttled => query.Where(s => s.Action == AppRuleAction.Throttle),
            AppFilterTab.Quarantined => query.Where(s => s.Action == AppRuleAction.Quarantine || s.IsFrozen),
            AppFilterTab.KnownHogs => query.Where(s => s.Category is AppCategory.WindowsUpdate or AppCategory.Telemetry
                or AppCategory.CloudSync or AppCategory.StoreAndTransfer or AppCategory.GameLauncher or AppCategory.AppUpdater),
            _ => query
        };

        if (!string.IsNullOrEmpty(search))
        {
            query = query.Where(s =>
                s.DisplayName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                s.ExecutableName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                s.ServiceNamesDisplay.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                s.TopRemoteEndpoint.Contains(search, StringComparison.OrdinalIgnoreCase));
        }

        var sorted = query
            .OrderByDescending(s => s.TotalRateBps > 0 ? 1 : 0)
            .ThenByDescending(s => s.TotalRateBps)
            .ThenByDescending(s => s.TotalBytes)
            .ThenByDescending(s => s.BlockedPackets)
            .ToList();

        int firstDisplayed = _gridApps.FirstDisplayedScrollingRowIndex;
        string keepSelection = _selectedIdentityKey;

        _suppressSelectionChange = true;
        _gridApps.SuspendLayout();
        try
        {
            _gridApps.Rows.Clear();

            int selectedIdx = -1;
            for (int i = 0; i < sorted.Count; i++)
            {
                var s = sorted[i];
                string state = s.IsVpnCarrier ? "VPN CARRIER"
                    : s.IsFrozen ? "FROZEN"
                    : s.Action == AppRuleAction.Quarantine ? "QUARANTINED"
                    : s.Action == AppRuleAction.Throttle ? $"THROTTLED ↓{s.DownLimitKbps}K"
                    : "ALLOWED";

                string rate = (s.DownBytesPerSec >= 10 || s.UpBytesPerSec >= 10)
                    ? $"↓{FormatRate(s.DownBytesPerSec)}  ↑{FormatRate(s.UpBytesPerSec)}"
                    : "—";

                string blockedStr = s.BlockedPackets > 0
                    ? $"{FormatBytes(s.BlockedBytes)} ({s.BlockedPackets})"
                    : "0";

                string socketsStr = $"{s.ActiveTcpCount}T · {s.ActiveUdpCount}U";

                int rowIdx = _gridApps.Rows.Add(
                    s.IdentityKey,
                    s.DisplayName,
                    HogCatalog.CategoryTag(s.Category),
                    state,
                    rate,
                    FormatBytes(s.TotalBytes),
                    blockedStr,
                    socketsStr,
                    string.IsNullOrEmpty(s.TopRemoteEndpoint) ? "—" : s.TopRemoteEndpoint);

                if (s.IdentityKey.Equals(keepSelection, StringComparison.OrdinalIgnoreCase))
                    selectedIdx = rowIdx;
            }

            if (selectedIdx >= 0 && selectedIdx < _gridApps.Rows.Count)
            {
                _gridApps.ClearSelection();
                _gridApps.Rows[selectedIdx].Selected = true;
            }
            if (firstDisplayed >= 0 && firstDisplayed < _gridApps.Rows.Count)
            {
                try { _gridApps.FirstDisplayedScrollingRowIndex = firstDisplayed; } catch { }
            }
        }
        finally
        {
            _gridApps.ResumeLayout();
            _suppressSelectionChange = false;
        }

        UpdateCommandDeck();
    }

    private AppTrafficSnapshot? GetSelectedSnapshot()
    {
        if (string.IsNullOrEmpty(_selectedIdentityKey)) return null;
        return _latestSnapshots.FirstOrDefault(s =>
            s.IdentityKey.Equals(_selectedIdentityKey, StringComparison.OrdinalIgnoreCase));
    }

    private void UpdateCommandDeck()
    {
        var sel = GetSelectedSnapshot();
        if (sel == null)
        {
            _lblSelectedApp.Text = "Select an app or service above to control it";
            _lblSelectedReason.Text = "";
            _btnActAllow.Enabled = false;
            _btnActThrottle.Enabled = false;
            _btnActQuarantine.Enabled = false;
            _btnActFreeze.Enabled = false;
            _btnActKill.Enabled = false;
            _btnActFolder.Enabled = false;
            return;
        }

        _lblSelectedApp.Text = $"{sel.DisplayName}  ({sel.ExecutableName})";
        _lblSelectedReason.Text = !string.IsNullOrEmpty(sel.HogReason) ? sel.HogReason
            : !string.IsNullOrEmpty(sel.ServiceNamesDisplay) ? $"Services: {sel.ServiceNamesDisplay}"
            : sel.ExecutablePath;

        bool canControl = !sel.IsSystemProtected && !sel.IsSelf;
        _btnActAllow.Enabled = canControl;
        _btnActThrottle.Enabled = canControl;
        _btnActQuarantine.Enabled = canControl;
        _btnActFreeze.Enabled = canControl && !sel.IsServiceHost && sel.Pids.Length > 0;
        _btnActFreeze.Text = sel.IsFrozen ? "▶ Resume Threads" : "❄ Freeze Threads";
        _btnActKill.Enabled = canControl && (sel.Pids.Length > 0 || !string.IsNullOrEmpty(sel.ServiceNamesDisplay));
        _btnActFolder.Enabled = !string.IsNullOrEmpty(sel.ExecutablePath) && File.Exists(sel.ExecutablePath);
    }

    private void ApplyRuleToSelected(AppRuleAction action, int downKbps, int upKbps)
    {
        var sel = GetSelectedSnapshot();
        if (sel == null || sel.IsSystemProtected || sel.IsSelf) return;

        string svcName = sel.IdentityKey.StartsWith("svc:", StringComparison.OrdinalIgnoreCase)
            ? sel.IdentityKey[4..]
            : "";

        var rule = new AppRule
        {
            IdentityKey = sel.IdentityKey,
            DisplayName = sel.DisplayName,
            ExePath = sel.ExecutablePath,
            ServiceName = svcName,
            Action = action,
            DownLimitKbps = downKbps,
            UpLimitKbps = upKbps,
            IsUserDefined = true
        };
        _policyEngine.SetRule(rule);
        SaveRulesFromPolicy();

        if (action == AppRuleAction.Quarantine)
        {
            int severed = _networkEngine.EnforceQuarantineNow(sel.IdentityKey);
            FirewallControl.BlockExecutableOrService(sel.IdentityKey, sel.ExecutablePath, svcName, out _);
            if (!string.IsNullOrEmpty(svcName) && _prefs.AutoStopHogServices)
                ProcessControl.StopService(svcName, out _);
            AppendUiEvent("QUARANTINED", sel.DisplayName, $"Blocked + severed {severed} TCP socket(s)");
        }
        else
        {
            FirewallControl.RemoveRule(sel.IdentityKey);
            AppendUiEvent(action == AppRuleAction.Allow ? "ALLOWED" : $"THROTTLED {downKbps}K", sel.DisplayName,
                action == AppRuleAction.Allow ? "Added to Allowed list" : $"Capped at ↓{downKbps} KB/s ↑{upKbps} KB/s");
        }

        RefreshRulesTab();
        RefreshUiTick();
    }

    private void ApplySelectedThrottle(int downKbps, int upKbps)
        => ApplyRuleToSelected(AppRuleAction.Throttle, downKbps, upKbps);

    private void PromptCustomThrottle()
    {
        string? input = ShowInputPrompt("Custom Speed Cap", "Enter max Download speed in KB/s (e.g. 80):", "64");
        if (int.TryParse(input, out int downKbps) && downKbps > 0)
        {
            ApplySelectedThrottle(downKbps, Math.Max(16, downKbps / 2));
        }
    }

    private void ToggleFreezeSelected()
    {
        var sel = GetSelectedSnapshot();
        if (sel == null || sel.IsSystemProtected || sel.IsSelf || sel.IsServiceHost) return;

        bool freezing = !sel.IsFrozen;
        foreach (int pid in sel.Pids)
        {
            bool ok = freezing
                ? ProcessControl.FreezeProcess(pid, out _)
                : ProcessControl.ResumeProcess(pid, out _);
            if (ok) _networkEngine.MarkPidFrozen(pid, freezing);
        }
        AppendUiEvent(freezing ? "FROZEN" : "RESUMED", sel.DisplayName,
            freezing ? "Suspended process threads" : "Resumed process threads");
        RefreshUiTick();
    }

    private void KillOrStopSelected()
    {
        var sel = GetSelectedSnapshot();
        if (sel == null || sel.IsSystemProtected || sel.IsSelf) return;

        if (sel.IdentityKey.StartsWith("svc:", StringComparison.OrdinalIgnoreCase))
        {
            string svc = sel.IdentityKey[4..];
            bool ok = ProcessControl.StopService(svc, out var err);
            AppendUiEvent(ok ? "SERVICE STOPPED" : "STOP FAILED", sel.DisplayName, ok ? $"Stopped service {svc}" : err);
        }
        else
        {
            int killed = 0;
            foreach (int pid in sel.Pids)
            {
                if (ProcessControl.KillProcess(pid, out _)) killed++;
            }
            AppendUiEvent("KILLED", sel.DisplayName, $"Terminated {killed} process tree(s)");
        }
        RefreshUiTick();
    }

    private void OpenSelectedFolder()
    {
        var sel = GetSelectedSnapshot();
        if (sel == null || string.IsNullOrEmpty(sel.ExecutablePath) || !File.Exists(sel.ExecutablePath)) return;
        Process.Start("explorer.exe", $"/select,\"{sel.ExecutablePath}\"");
    }

    private void UpdateInspectorTab()
    {
        var sel = GetSelectedSnapshot();
        if (sel == null)
        {
            _txtInspector.Text = "Select an app or service to inspect its PIDs, services, and active sockets.";
            _gridSockets.Rows.Clear();
            return;
        }

        _txtInspector.Text =
            $"Name:       {sel.DisplayName}\r\n" +
            $"Key:        {sel.IdentityKey}\r\n" +
            $"Executable: {sel.ExecutablePath}\r\n" +
            $"Company:    {sel.CompanyName}\r\n" +
            $"Parent:     {sel.ParentName}\r\n" +
            $"Services:   {sel.ServiceNamesDisplay}\r\n" +
            $"PIDs:       {string.Join(", ", sel.Pids)}\r\n" +
            $"Policy:     {sel.Action} (Down: {sel.DownLimitKbps} KB/s, Up: {sel.UpLimitKbps} KB/s)\r\n" +
            $"Session:    Down {FormatBytes(sel.TotalDownBytes)} | Up {FormatBytes(sel.TotalUpBytes)} | Blocked {FormatBytes(sel.BlockedBytes)}\r\n" +
            $"Note:       {sel.HogReason}";

        var sockets = _networkEngine.GetSocketsForIdentity(sel.IdentityKey);
        _gridSockets.Rows.Clear();
        foreach (var s in sockets.Take(100))
        {
            string host = _dnsResolver.ResolveCached(s.RemoteAddress.ToString());
            string remote = string.IsNullOrEmpty(host)
                ? $"{s.RemoteAddress}:{s.RemotePort}"
                : $"{host} ({s.RemoteAddress}:{s.RemotePort})";
            _gridSockets.Rows.Add(s.Pid, s.Protocol == 6 ? "TCP" : "UDP", $"{s.LocalAddress}:{s.LocalPort}", remote, s.StateName);
        }
    }

    private void RefreshRulesTab()
    {
        if (_gridRules == null) return;
        _gridRules.Rows.Clear();
        foreach (var r in _policyEngine.ExportRules())
        {
            string cap = r.Action == AppRuleAction.Throttle
                ? $"↓ {r.DownLimitKbps} KB/s   ↑ {r.UpLimitKbps} KB/s"
                : "—";
            _gridRules.Rows.Add(r.IdentityKey, r.DisplayName, r.Action.ToString().ToUpperInvariant(), cap);
        }
    }

    private void BrowseAndAllowExe()
    {
        using var ofd = new OpenFileDialog
        {
            Filter = "Windows Executables (*.exe)|*.exe",
            Title = "Select an application to allow in Restricted Mode"
        };
        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        string exeName = Path.GetFileName(ofd.FileName);
        string key = exeName.ToLowerInvariant();
        _policyEngine.SetRule(new AppRule
        {
            IdentityKey = key,
            DisplayName = Path.GetFileNameWithoutExtension(exeName),
            ExePath = ofd.FileName,
            Action = AppRuleAction.Allow,
            IsUserDefined = true
        });
        FirewallControl.RemoveRule(key);
        SaveRulesFromPolicy();
        RefreshRulesTab();
        RefreshUiTick();
    }

    private void RemoveSelectedRule()
    {
        if (_gridRules.SelectedRows.Count == 0) return;
        string key = _gridRules.SelectedRows[0].Cells["Key"].Value?.ToString() ?? "";
        if (string.IsNullOrEmpty(key)) return;
        _policyEngine.RemoveRule(key);
        FirewallControl.RemoveRule(key);
        SaveRulesFromPolicy();
        RefreshRulesTab();
        RefreshUiTick();
    }

    private void SaveRulesFromPolicy()
    {
        _prefs.Rules = _policyEngine.ExportRules();
        AppPrefs.Save(_prefs);
    }

    private void HandleEngineAttemptEvent(AttemptEvent ev)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try
        {
            BeginInvoke(() =>
            {
                if (IsDisposed) return;
                string dest = string.IsNullOrEmpty(ev.RemoteHost)
                    ? $"{ev.RemoteIp}:{ev.RemotePort} ({ev.Protocol})"
                    : $"{ev.RemoteHost} ({ev.RemoteIp}:{ev.RemotePort})";
                _logRows.Insert(0, ev);
                if (_logRows.Count > 250) _logRows.RemoveAt(_logRows.Count - 1);

                _gridLog.Rows.Insert(0,
                    ev.TimestampLocal.ToString("HH:mm:ss"),
                    ev.Outcome,
                    ev.DisplayName,
                    dest,
                    ev.Reason);
                if (_gridLog.Rows.Count > 250)
                    _gridLog.Rows.RemoveAt(_gridLog.Rows.Count - 1);
            });
        }
        catch (ObjectDisposedException) { }
        catch (InvalidOperationException) { }
    }

    private void AppendUiEvent(string outcome, string app, string reason)
    {
        _gridLog.Rows.Insert(0, DateTime.Now.ToString("HH:mm:ss"), outcome, app, "—", reason);
        if (_gridLog.Rows.Count > 250)
            _gridLog.Rows.RemoveAt(_gridLog.Rows.Count - 1);
    }

    private void HandleEnginePendingAlert(PendingAlert alert)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try
        {
            BeginInvoke(() =>
            {
                if (IsDisposed) return;
                if (!_alertBanner.Visible)
                    ShowNextQueuedAlert();
            });
        }
        catch (ObjectDisposedException) { }
        catch (InvalidOperationException) { }
    }

    private void ShowNextQueuedAlert()
    {
        if (_networkEngine.TryDequeuePendingAlert(out var alert) && alert != null)
        {
            _currentAlert = alert;
            string tag = HogCatalog.CategoryTag(alert.Category);
            _lblAlertTitle.Text = $"⚠ [{tag}] {alert.DisplayName} tried to access the internet";
            _lblAlertDetail.Text = string.IsNullOrEmpty(alert.HogReason)
                ? $"Destination: {alert.RemoteDisplay}   |   {alert.ExePath}"
                : $"{alert.HogReason}   (Dest: {alert.RemoteDisplay})";
            _alertBanner.Visible = true;
        }
        else
        {
            _currentAlert = null;
            _alertBanner.Visible = false;
        }
    }

    private void HandleBannerDecision(AppRuleAction action, int kbps)
    {
        if (_currentAlert == null) return;
        var a = _currentAlert;
        var rule = new AppRule
        {
            IdentityKey = a.IdentityKey,
            DisplayName = a.DisplayName,
            ExePath = a.ExePath,
            ServiceName = a.IdentityKey.StartsWith("svc:", StringComparison.OrdinalIgnoreCase) ? a.IdentityKey[4..] : "",
            Action = action,
            DownLimitKbps = kbps,
            UpLimitKbps = Math.Max(16, kbps / 2),
            IsUserDefined = true
        };
        _policyEngine.SetRule(rule);
        SaveRulesFromPolicy();
        if (action == AppRuleAction.Allow || action == AppRuleAction.Throttle)
            FirewallControl.RemoveRule(a.IdentityKey);

        RefreshRulesTab();
        _alertBanner.Visible = false;
        ShowNextQueuedAlert();
        RefreshUiTick();
    }

    private void SetupTrayIcon()
    {
        var menu = new ContextMenuStrip { BackColor = Theme.BgCard, ForeColor = Theme.TextPrimary };
        menu.Items.Add("Open DataCommand", null, (_, _) => RestoreFromTray());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("🔒 Restricted Mode (Allowlist Only)", null, (_, _) => SetShieldMode(ShieldMode.Restricted));
        menu.Items.Add("🛡 Smart Hotspot Mode", null, (_, _) => SetShieldMode(ShieldMode.SmartHotspot));
        menu.Items.Add("👁 Monitor Only", null, (_, _) => SetShieldMode(ShieldMode.MonitorOnly));
        menu.Items.Add("⚡ Suppress Windows Hogs Now", null, (_, _) => SuppressHogsNow());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit DataCommand", null, (_, _) => ExitApplicationCleanly());

        _trayIcon.ContextMenuStrip = menu;
        _trayIcon.Text = "DataCommand — Hotspot & VPN Command Center";
        UpdateTrayIcon();
        _trayIcon.Visible = true;
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();
    }

    private void UpdateTrayIcon()
    {
        var old = _currentTrayIcon;
        _currentTrayIcon = TrayIconRenderer.RenderShieldIcon(_prefs.ShieldMode, _policyEngine.BudgetLocked);
        _trayIcon.Icon = _currentTrayIcon;
        old?.Dispose();
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void MainForm_FormClosing(object? sender, FormClosingEventArgs e)
    {
        if (!_exitingCleanly && e.CloseReason == CloseReason.UserClosing && _prefs.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
            _trayIcon.ShowBalloonTip(2000, "DataCommand Running in Tray",
                "Still protecting your hotspot in the background. Right-click tray icon to exit.", ToolTipIcon.Info);
            return;
        }

        ShutdownEngine();
    }

    private void ExitApplicationCleanly()
    {
        _exitingCleanly = true;
        ShutdownEngine();
        Close();
    }

    private void ShutdownEngine()
    {
        if (_shutdownDone) return;
        _shutdownDone = true;

        _uiTimer.Stop();
        _linkTimer.Stop();
        _networkEngine.Dispose();

        if (!_prefs.KeepRulesOnExit)
            FirewallControl.RemoveAllDataCommandRules();

        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _currentTrayIcon?.Dispose();
    }

    private static string? ShowInputPrompt(string title, string prompt, string defaultVal)
    {
        using var form = new Form
        {
            Text = title,
            Width = 360,
            Height = 155,
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            BackColor = Theme.BgCard,
            ForeColor = Theme.TextPrimary
        };
        var lbl = new Label { Text = prompt, Location = new Point(14, 14), AutoSize = true };
        var txt = new TextBox { Text = defaultVal, Location = new Point(14, 38), Width = 315, BackColor = Theme.BgInput, ForeColor = Theme.TextPrimary };
        var ok = new Button { Text = "Apply", DialogResult = DialogResult.OK, Location = new Point(170, 74), Width = 75 };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(254, 74), Width = 75 };
        form.AcceptButton = ok;
        form.CancelButton = cancel;
        form.Controls.AddRange([lbl, txt, ok, cancel]);
        return form.ShowDialog() == DialogResult.OK ? txt.Text : null;
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return $"{kb:0.0} KB";
        double mb = kb / 1024.0;
        if (mb < 1024) return $"{mb:0.1} MB";
        return $"{mb / 1024.0:0.2} GB";
    }

    private static string FormatRate(double bps)
    {
        if (bps < 1024) return $"{bps:0} B/s";
        double kbps = bps / 1024.0;
        if (kbps < 1024) return $"{kbps:0.0} KB/s";
        return $"{kbps / 1024.0:0.2} MB/s";
    }
}
