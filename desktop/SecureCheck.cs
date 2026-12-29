using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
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
    private bool fullscreen;
    private Rectangle windowBounds;

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr handle, int message, IntPtr command, IntPtr position);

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
        WindowState = FormWindowState.Normal;
        FormBorderStyle = FormBorderStyle.None;
        Padding = new Padding(5);
        Size = new Size(1240, 800);
        MinimumSize = new Size(390, 360);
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

    protected override void WndProc(ref Message message)
    {
        const int systemCommand = 0x0112;
        const int maximize = 0xF030;
        if (message.Msg == systemCommand && (message.WParam.ToInt64() & 0xFFF0) == maximize) {
            ToggleFullscreen();
            return;
        }
        base.WndProc(ref message);
        if (message.Msg == 0x0084 && !fullscreen && message.Result.ToInt64() == 1) {
            var point = PointToClient(Cursor.Position);
            int horizontal = point.X < Padding.Left ? -1 : point.X >= Width - Padding.Right ? 1 : 0;
            int vertical = point.Y < Padding.Top ? -1 : point.Y >= Height - Padding.Bottom ? 1 : 0;
            if (horizontal != 0 || vertical != 0)
                message.Result = new IntPtr(vertical < 0 ? 13 + horizontal :
                    vertical > 0 ? 16 + horizontal : horizontal < 0 ? 10 : 11);
        }
    }

    private void ToggleFullscreen()
    {
        if (!fullscreen) {
            windowBounds = Bounds;
            var screen = Screen.FromHandle(Handle);
            Padding = Padding.Empty;
            Bounds = screen.Bounds;
        } else {
            Padding = new Padding(5);
            Bounds = windowBounds;
        }
        fullscreen = !fullscreen;
        if (view.CoreWebView2 != null)
            view.CoreWebView2.PostWebMessageAsString(fullscreen ? "fullscreen" : "windowed");
    }

    private async void Start(object sender, EventArgs args)
    {
        try {
            var area = Screen.FromHandle(Handle).WorkingArea;
            Size = new Size(Math.Min(Width, area.Width * 9 / 10), Math.Min(Height, area.Height * 9 / 10));
            CenterToScreen();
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
            browser.WebMessageReceived += (s, e) => {
                if (e.Source.Split('#')[0] != url) return;
                switch (e.TryGetWebMessageAsString()) {
                    case "toggle-fullscreen": ToggleFullscreen(); break;
                    case "minimize": WindowState = FormWindowState.Minimized; break;
                    case "close": BeginInvoke(new Action(Close)); break;
                    case "drag":
                        if (!fullscreen) {
                            ReleaseCapture();
                            SendMessage(Handle, 0x00A1, new IntPtr(2), IntPtr.Zero);
                        }
                        break;
                }
            };
            browser.Settings.AreDevToolsEnabled = false;
            browser.Settings.AreDefaultContextMenusEnabled = false;
            browser.NavigationStarting += (s, e) => e.Cancel = e.Uri.Split('#')[0] != url;
            browser.NavigationCompleted += (s, e) => {
                if (e.IsSuccess && fullscreen) browser.PostWebMessageAsString("fullscreen");
            };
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
                    if (await CheckFullscreen() && (!checkExample || await CheckExample()))
                        Environment.ExitCode = 0;
                    break;
                }
                await Task.Delay(100);
            }
        }
        Close();
    }

    private async Task<bool> CheckFullscreen()
    {
        var initial = Bounds;
        var screen = Screen.FromHandle(Handle).Bounds;
        await view.ExecuteScriptAsync("document.querySelector('.window-toggle').click()");
        for (int i = 0; i < 30 && !fullscreen; i++) await Task.Delay(50);
        if (!fullscreen || Bounds != screen) return false;
        for (int i = 0; i < 30; i++) {
            if (await view.ExecuteScriptAsync("document.querySelectorAll('.window-controls button').length === 3 && !!document.querySelector('.exit-fullscreen')") == "true") {
                await view.ExecuteScriptAsync("document.querySelector('.window-toggle').click()");
                for (int j = 0; j < 30 && fullscreen; j++) await Task.Delay(50);
                return !fullscreen && Bounds == initial;
            }
            await Task.Delay(100);
        }
        return false;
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
