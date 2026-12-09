namespace DataCommand;

internal static class Program
{
    [STAThread]
    static void Main()
    {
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

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}
