namespace DataCommand;

internal static class Program
{
    private static readonly string CrashLogPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DataCommand",
        "crash.log");

    [STAThread]
    static void Main()
    {
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => LogAndShowCrash("UI Thread Error", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            var ex = e.ExceptionObject as Exception ?? new Exception(e.ExceptionObject?.ToString() ?? "Unknown fatal error");
            LogAndShowCrash("Fatal Error", ex);
        };

        using var mutex = new Mutex(true, "DataCommand_SingleInstance_Mutex", out bool isNew);
        if (!isNew)
        {
            MessageBox.Show(
                "DataCommand is already running (check the Windows system tray).",
                "DataCommand",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        try
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm());
        }
        catch (Exception ex)
        {
            LogAndShowCrash("Startup Error", ex);
        }
    }

    private static void LogAndShowCrash(string title, Exception ex)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(CrashLogPath)!);
            File.AppendAllText(
                CrashLogPath,
                $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {title}{Environment.NewLine}{ex}{Environment.NewLine}{new string('-', 60)}{Environment.NewLine}");
        }
        catch
        {
            // Ignore file logging failures
        }

        try
        {
            MessageBox.Show(
                $"DataCommand encountered an error and could not continue:\n\n{ex.GetType().Name}: {ex.Message}\n\nDetails logged to:\n{CrashLogPath}",
                $"DataCommand — {title}",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
        catch
        {
            // Ignore UI error dialog failures
        }
    }
}
