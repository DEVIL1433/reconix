using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace Reconix.Desktop;

public partial class App : Application
{
    // The app must never vanish silently: any unhandled error is logged
    // and shown, and the window stays open.
    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            LogCrash("Background task", args.Exception);
            args.SetObserved();
            ShowError(args.Exception.GetBaseException().Message);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            LogCrash("AppDomain", args.ExceptionObject as Exception);
        base.OnStartup(e);
    }

    private void OnDispatcherUnhandledException(
        object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogCrash("UI thread", e.Exception);
        ShowError(e.Exception.Message);
        e.Handled = true; // keep the app open
    }

    private static void ShowError(string message)
    {
        try
        {
            Current?.Dispatcher.BeginInvoke(() =>
                MessageBox.Show(
                    "Something went wrong, but Reconix is still open.\n\n" +
                    message +
                    "\n\nDetails were saved to the crash log in " +
                    "%LOCALAPPDATA%\\Reconix\\crash.log",
                    "Reconix — error",
                    MessageBoxButton.OK, MessageBoxImage.Warning));
        }
        catch { /* never crash while reporting a crash */ }
    }

    internal static void LogCrash(string where, Exception? ex)
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData), "Reconix");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "crash.log"),
                $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {where}: {ex}\n\n");
        }
        catch { /* logging must never crash the app */ }
    }
}
