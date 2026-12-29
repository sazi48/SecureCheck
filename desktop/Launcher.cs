using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

internal static class Launcher
{
    [STAThread]
    private static int Main(string[] args)
    {
        string folder = Path.Combine(Path.GetTempPath(), "SecureCheck-" + Guid.NewGuid().ToString("N"));
        try {
            Directory.CreateDirectory(folder);
            using (var payload = Assembly.GetExecutingAssembly().GetManifestResourceStream("SecureCheck.payload"))
            using (var archive = new ZipArchive(payload, ZipArchiveMode.Read))
                archive.ExtractToDirectory(folder);

            var start = new ProcessStartInfo {
                FileName = Path.Combine(folder, "SecureCheck.exe"),
                WorkingDirectory = folder,
                UseShellExecute = false,
                Arguments = args.Length == 1 && (args[0] == "--smoke-test" || args[0] == "--check-example")
                    ? args[0] : ""
            };
            using (var window = Process.Start(start)) {
                window.WaitForExit();
                return window.ExitCode;
            }
        } catch (Exception error) {
            MessageBox.Show(error.Message, "SecureCheck", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        } finally {
            try {
                if (Directory.Exists(folder)) Directory.Delete(folder, true);
            } catch (IOException) {
                // Windows may still be releasing a DLL after the window closes.
            } catch (UnauthorizedAccessException) {
                // A locked file must not prevent the application from exiting.
            }
        }
    }
}
