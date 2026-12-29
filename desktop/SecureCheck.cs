using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

internal sealed class ScannerWindow : Form
{
    private readonly WebView2 view = new WebView2 { Dock = DockStyle.Fill };
    private Process scanner;
    private readonly bool smokeTest;
    private readonly bool checkExample;

    [STAThread]
    static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new ScannerWindow(args.Length == 1 ? args[0] : ""));
    }

    private ScannerWindow(string mode)
    {
        checkExample = mode == "--check-example";
        smokeTest = mode == "--smoke-test" || checkExample;
        Text = "SecureCheck";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Size = new Size(1280, 900);
        MinimumSize = new Size(390, 600);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(11, 16, 24);
        Controls.Add(view);
        view.DefaultBackgroundColor = BackColor;
        Shown += Start;
        FormClosed += delegate {
            view.Dispose();
            if (scanner != null) {
                if (!scanner.HasExited) {
                    scanner.Kill();
                    scanner.WaitForExit(3000);
                }
                scanner.Dispose();
            }
        };
    }

    private async void Start(object sender, EventArgs args)
    {
        try {
            string root = AppDomain.CurrentDomain.BaseDirectory;
            scanner = Process.Start(new ProcessStartInfo {
                FileName = Path.Combine(root, "runtime", "python.exe"),
                Arguments = "-E -s -B -u -m app.desktop --window",
                WorkingDirectory = root,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true
            });
            var address = scanner.StandardOutput.ReadLineAsync();
            if (await Task.WhenAny(address, Task.Delay(15000)) != address)
                throw new TimeoutException("Scanner startup timed out.");
            string url = await address;
            Uri target;
            if (!Uri.TryCreate(url, UriKind.Absolute, out target) ||
                target.Scheme != "http" || target.Host != "127.0.0.1" || target.AbsolutePath != "/")
                throw new InvalidOperationException("Scanner startup failed.");

            string profile = Path.Combine(Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData), "SecureCheck", "WebView2");
            var environment = await CoreWebView2Environment.CreateAsync(null, profile);
            await view.EnsureCoreWebView2Async(environment);
            var browser = view.CoreWebView2;
            browser.Settings.AreDevToolsEnabled = false;
            browser.Settings.AreDefaultContextMenusEnabled = false;
            browser.NavigationStarting += (s, e) => e.Cancel = e.Uri.Split('#')[0] != url;
            browser.NewWindowRequested += (s, e) => e.Handled = true;
            if (smokeTest) browser.NavigationCompleted += CheckPage;
            browser.Navigate(url);
        } catch (Exception ex) {
            Environment.ExitCode = 1;
            if (!smokeTest) MessageBox.Show(ex.Message, "SecureCheck", MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
        }
    }

    private async void CheckPage(object sender, CoreWebView2NavigationCompletedEventArgs args)
    {
        Environment.ExitCode = 1;
        if (args.IsSuccess) {
            for (int i = 0; i < 50; i++) {
                string result = await view.ExecuteScriptAsync("!!document.querySelector('.scan-button')");
                if (result == "true") {
                    if (!checkExample || await CheckExample()) Environment.ExitCode = 0;
                    break;
                }
                await Task.Delay(100);
            }
        }
        Close();
    }

    private async Task<bool> CheckExample()
    {
        await view.ExecuteScriptAsync(
            "const input = document.querySelector('input');" +
            "Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'example.com');" +
            "input.dispatchEvent(new Event('input', {bubbles:true}));");
        await view.ExecuteScriptAsync("document.querySelector('.scan-button').click()");
        for (int i = 0; i < 70; i++) {
            var result = await view.ExecuteScriptAsync(
                "document.querySelector('.results-section h2')?.textContent === 'example.com' && " +
                "!!document.querySelector('.score-number')");
            if (result == "true") return true;
            await Task.Delay(500);
        }
        return false;
    }
}
