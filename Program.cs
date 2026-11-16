using System.ComponentModel;
using System.Diagnostics;
using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
using pxdSecurityCheck.Core;

namespace pxdSecurityCheck;

internal static class Program
{
    public const string AppId = "pxdSecurityCheck";
    public const string Version = "1.0.0";

    /// <summary>Where updates come from: this app's releases (asked at pxdtek.com first, GitHub as the fallback) and its Windows zip (the same asset the pxd Toolkit installs).</summary>
    public const string UpdateRepo = "pxdtek/pxdSecurityCheck";
    public const string UpdateAsset = @"^pxdSecurityCheck-.*-win-x64\.zip$";

    /// <summary>Runs that never update first: the build step, the elevated copy the app starts itself (the first copy already updated).</summary>
    public static readonly string[] NoUpdateArgs = ["--write-icon", "--elevated", "--report"];

    /// <summary>Settings (window placement). PXDSC_DATA overrides it (the self-test).</summary>
    public static string DataFolder =>
        Environment.GetEnvironmentVariable("PXDSC_DATA") is { Length: > 0 } d ? d : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), AppId);

    private static bool Has(string[] args, string flag) => args.Any(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));

    private static string? After(string[] args, string flag)
    {
        var i = Array.FindIndex(args, a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    [STAThread]
    public static int Main(string[] args)
    {
        // --report FILE: run the checks and write the text report, no window (for scripts and remote shells).
        if (After(args, "--report") is { } reportFile)
        {
            var facts = Reader.ReadAsync().GetAwaiter().GetResult();
            File.WriteAllText(reportFile, ReportText.Build(facts, Rules.Evaluate(facts), Version));
            return 0;
        }

        // pxd standard rule 6: an installed copy updates itself before it opens, however it was started. A no-op for dev
        // builds (bin\), --self-test, PXD_NO_UPDATE=1, offline or when neither pxdtek.com nor GitHub answers in time.
        if (!args.Any(a => NoUpdateArgs.Contains(a, StringComparer.OrdinalIgnoreCase))
            && pxdStandard.pxdUpdate.BeforeStart(UpdateRepo, UpdateAsset, args))
            return 0;

        if (After(args, "--write-icon") is { } icon)
        {
            BuildAvaloniaApp().SetupWithoutStarting();
            BrandIcon.Write(icon);
            return 0;
        }

        if (After(args, "--self-test") is { } testDir)
        {
            SelfTest.Dir = Path.GetFullPath(testDir);
            SelfTest.Sample = Has(args, "--sample");
            Directory.CreateDirectory(SelfTest.Dir);
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PXDSC_DATA")))
                Environment.SetEnvironmentVariable("PXDSC_DATA", Path.Combine(SelfTest.Dir, "data"));
            pxdStandard.pxdChrome.Configure(AppId, DataFolder);
            AppBuilder.Configure<App>()
                .UseSkia()
                .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
                .SetupWithoutStarting();
            using var done = new CancellationTokenSource();
            Dispatcher.UIThread.Post(async () =>
            {
                await SelfTest.RunAsync();
                done.Cancel();
            });
            Dispatcher.UIThread.MainLoop(done.Token);
            return SelfTest.ExitCode;
        }

        if (!SingleInstance.Claim(SingleInstance.Name(AppId), args))
            return 0;

        pxdStandard.pxdChrome.Configure(AppId, DataFolder);
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        return 0;
    }

    /// <summary>Starts an elevated copy (it asks Windows for administrator rights). Null when it started; otherwise why not.</summary>
    public static string? RestartElevated()
    {
        try
        {
            SingleInstance.Release();
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, AppId + ".exe"),
                Arguments = "--elevated",
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory,
            });
            return null;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            SingleInstance.Claim(SingleInstance.Name(AppId), []);
            return "The Windows prompt was cancelled.";
        }
        catch (Exception ex)
        {
            SingleInstance.Claim(SingleInstance.Name(AppId), []);
            return ex.Message;
        }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .With(new Win32PlatformOptions { RenderingMode = new[] { Win32RenderingMode.Software } })
            .LogToTrace();
}
