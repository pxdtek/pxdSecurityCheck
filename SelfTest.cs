using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using pxdSecurityCheck.Core;
using pxdSecurityCheck.Views;

namespace pxdSecurityCheck;

/// <summary>
/// --self-test DIR [--sample]: checks every rule on canned inputs (pass, warn and fail cases), runs the real read-only
/// checks on this PC, compares them with the PowerShell edition (when cli\pxdSecurityCheck.ps1 is found), and renders
/// the window to PNGs on the headless platform (nothing on screen). Settings pages and the administrator restart are
/// swapped for recorders that fail the test if anything calls them. --sample = README screenshots from made-up data.
/// Exit code 0 = all passed.
/// </summary>
internal static class SelfTest
{
    public static string? Dir { get; set; }
    public static bool Sample { get; set; }
    public static int ExitCode { get; private set; } = 1;

    private static readonly StringBuilder R = new();
    private static int _failed;
    private static readonly List<string> Opened = [];

    private static void Check(string name, bool ok, string? detail = null)
    {
        R.AppendLine($"[{(ok ? "PASS" : "FAIL")}] {name}{(detail is null ? "" : ": " + detail)}");
        if (!ok) _failed++;
    }

    public static async Task RunAsync()
    {
        R.AppendLine($"pxd Security Check {Program.Version} self-test, {DateTime.Now:yyyy-MM-dd HH:mm}");
        R.AppendLine($"Elevated: {Reader.IsElevated}");
        R.AppendLine();
        // Nothing may open a Settings page or ask for administrator rights during a test.
        MainWindow.OpenSetting = uri => Opened.Add(uri);
        MainWindow.Elevate = () =>
        {
            Opened.Add("elevate");
            return "self-test";
        };
        try
        {
            RuleChecks();
            if (!Sample) await RealChecks();
            await Render();
            await Placement();
            var feedback = Feedback.SelfTest(Dir!);
            Check("Send feedback: window drawn, ticket sent to a stand-in desk", feedback.Ok, feedback.Detail);
            SingleInstanceCheck();
            if (!Sample) await UpdateChecks();
            Check("Nothing opened a Settings page or asked for administrator rights", Opened.Count == 0, string.Join(", ", Opened));
        }
        catch (Exception ex)
        {
            Check("no crash", false, ex.ToString());
        }

        R.AppendLine();
        R.AppendLine(_failed == 0 ? "RESULT: all checks passed" : $"RESULT: {_failed} check(s) FAILED");
        ExitCode = _failed == 0 ? 0 : 1;
        await File.WriteAllTextAsync(Path.Combine(Dir!, "report.txt"), R.ToString());
    }

    // ---------- Canned inputs ----------

    private static readonly DateTime Now = new(2026, 11, 15, 12, 0, 0);
    private const uint DefenderOn = 0x61100, DefenderOff = 0x60100, OtherOn = 0x41000, OtherOutdated = 0x41010;

    /// <summary>A PC where everything passes; each case below changes one thing.</summary>
    public static Facts Good() => new()
    {
        Now = Now, IsAdmin = true, Computer = "TEST-PC",
        Antivirus = [new SecProduct("Windows Defender", DefenderOn)],
        Firewalls = [],
        Defender = new DefenderInfo { AntivirusEnabled = true, RealTime = true, Tamper = true, SignaturesUpdated = Now.AddHours(-5), QuickScanEnd = Now.AddDays(-1), RunningMode = "Normal" },
        Threats = [],
        FirewallProfiles = [("Domain", true), ("Private", true), ("Public", true)],
        Windows = new WindowsInfo(26200, 7171, "Professional", "25H2", "Windows 10 Pro", "Client"),
        LastUpdate = Now.AddDays(-6), UpdateServiceDisabled = false, PendingRestart = [], LicenseStatus = 1,
        Browsers = [new BrowserInfo("Chrome", "157.0.7000.10"), new BrowserInfo("Edge", "157.0.3000.5"), new BrowserInfo("Firefox", "159.0")],
        EnableLua = 1, ConsentPromptAdmin = 5, PromptOnSecureDesktop = 1,
        Admins = ["sam"], BuiltinAdminEnabled = false, GuestEnabled = false, AutoAdminLogon = "0",
        Passwords = new PasswordPolicy(12, -1, 0, 10),
        BitLocker = [new DriveCrypt("C:", true, "On")], SecureBoot = 1, Tpm = new TpmInfo(true, "2.0", true),
        DeviceGuardRunning = [1, 2], DeviceGuardConfigured = [1, 2], RunAsPpl = 2,
        RdpDeny = 1, RdpNla = 1, Smb1Server = false, Smb1Feature = 2, FeaturesRead = true,
        Ports = [new ListenPort(135, "svchost"), new ListenPort(445, "System")], PsV2 = null, DisableAutoplay = 1,
    };

    private static Status S(Func<Facts, CheckResult> rule, Action<Facts> change)
    {
        var f = Good();
        change(f);
        return rule(f).Status;
    }

    private static void Expect(string name, Func<Facts, CheckResult> rule, Action<Facts> change, Status want)
    {
        var f = Good();
        change(f);
        var r = rule(f);
        Check($"{name} → {want}", r.Status == want, r.Status == want ? null : $"got {r.Status}: {r.Value} | {r.Reason}");
    }

    private static void RuleChecks()
    {
        R.AppendLine("== Rules on canned inputs ==");
        var all = Rules.Evaluate(Good());
        Check("A good PC: every check passes", all.All(r => r.Status == Status.Pass), string.Join(", ", all.Where(r => r.Status != Status.Pass).Select(r => $"{r.Id}={r.Status} ({r.Value})")));
        Check("28 checks, unique ids, every category used", all.Count == 28 && all.Select(r => r.Id).Distinct().Count() == 28 && Rules.Categories.All(c => all.Any(r => r.Category == c)), all.Count.ToString());
        Check("Score of a good PC is 100", Rules.ScoreOf(all).Percent == 100);
        Check("Every warning or failure says how to fix it", Rules.Evaluate(Bad()).Where(r => r.Status is Status.Warn or Status.Fail).All(r => r.Fix.Length > 0));
        Check("A passing check has no fix text", all.All(r => r.Fix.Length == 0));

        // Antivirus.
        Expect("Antivirus: Defender on", Rules.Antivirus, _ => { }, Status.Pass);
        Expect("Antivirus: only product off", Rules.Antivirus, f => f.Antivirus = [new SecProduct("Windows Defender", DefenderOff)], Status.Fail);
        Expect("Antivirus: on but out of date", Rules.Antivirus, f => f.Antivirus = [new SecProduct("Other AV", OtherOutdated)], Status.Warn);
        Expect("Antivirus: third-party on", Rules.Antivirus, f => f.Antivirus = [new SecProduct("Windows Defender", DefenderOff), new SecProduct("Other AV", OtherOn)], Status.Pass);
        Expect("Antivirus: no Security Center, Defender on (Server)", Rules.Antivirus, f => f.Antivirus = null, Status.Pass);
        Expect("Antivirus: nothing readable", Rules.Antivirus, f => { f.Antivirus = null; f.Defender = null; }, Status.Unknown);
        Check("productState decoding", new SecProduct("x", 397568).On && !new SecProduct("x", 397568).Outdated && !new SecProduct("x", 393472).On && new SecProduct("x", OtherOutdated).Outdated);

        // Defender.
        Expect("Defender: real-time off, nothing else", Rules.DefenderRealTime, f => f.Defender = new DefenderInfo { AntivirusEnabled = true, RealTime = false }, Status.Fail);
        Expect("Defender: off, another antivirus in charge", Rules.DefenderRealTime, f => { f.Antivirus = [new SecProduct("Other AV", OtherOn)]; f.Defender = new DefenderInfo { RealTime = false }; }, Status.Info);
        Expect("Defender: unreadable, nothing else", Rules.DefenderRealTime, f => f.Defender = null, Status.Unknown);
        Expect("Tamper protection off", Rules.Tamper, f => f.Defender = new DefenderInfo { AntivirusEnabled = true, RealTime = true, Tamper = false }, Status.Warn);
        Expect("Tamper: not Defender's job", Rules.Tamper, f => { f.Antivirus = [new SecProduct("Other AV", OtherOn)]; f.Defender = new DefenderInfo { RealTime = false }; }, Status.Info);
        Expect("Signatures 10 days old", Rules.Signatures, f => f.Defender = new DefenderInfo { RealTime = true, SignaturesUpdated = Now.AddDays(-10) }, Status.Warn);
        Expect("Signatures 20 days old", Rules.Signatures, f => f.Defender = new DefenderInfo { RealTime = true, SignaturesUpdated = Now.AddDays(-20) }, Status.Fail);
        Expect("Last scan 30 days ago", Rules.LastScan, f => f.Defender = new DefenderInfo { RealTime = true, QuickScanEnd = Now.AddDays(-30) }, Status.Warn);
        Expect("No scan on record", Rules.LastScan, f => f.Defender = new DefenderInfo { RealTime = true }, Status.Warn);
        Expect("Threat quarantined last week", Rules.Threats, f => f.Threats = [new ThreatInfo("Trojan:Win32/Sample", Now.AddDays(-7), 3)], Status.Warn);
        Expect("Threat not removed", Rules.Threats, f => f.Threats = [new ThreatInfo("Trojan:Win32/Sample", Now.AddDays(-2), 1)], Status.Fail);
        Expect("Threat removal failed", Rules.Threats, f => f.Threats = [new ThreatInfo("Trojan:Win32/Sample", Now.AddDays(-2), 103)], Status.Fail);
        Expect("Old threat, dealt with", Rules.Threats, f => f.Threats = [new ThreatInfo("Trojan:Win32/Sample", Now.AddDays(-90), 4)], Status.Pass);
        Expect("Threats unreadable without admin", Rules.Threats, f => { f.Threats = null; f.IsAdmin = false; }, Status.Admin);
        var threats = Good();
        threats.Threats = [new ThreatInfo("A", Now.AddDays(-3), 3), new ThreatInfo("A", Now.AddDays(-2), 3), new ThreatInfo("B", Now.AddDays(-1), 4)];
        var tr = Rules.Threats(threats);
        Check("Threats: names grouped with counts", tr.Details.Count == 2 && tr.Details.Any(d => d.StartsWith("A: 2 times")) && tr.Reason.Contains("A and B"), string.Join(" | ", tr.Details));

        // Firewall, SmartScreen.
        Expect("Firewall off for Public", Rules.Firewall, f => f.FirewallProfiles = [("Domain", true), ("Private", true), ("Public", false)], Status.Fail);
        Expect("Firewall off, third-party firewall on", Rules.Firewall, f => { f.FirewallProfiles = [("Domain", false), ("Private", false), ("Public", false)]; f.Firewalls = [new SecProduct("Other Firewall", OtherOn)]; }, Status.Pass);
        Expect("Firewall unreadable", Rules.Firewall, f => f.FirewallProfiles = null, Status.Unknown);
        Expect("SmartScreen off", Rules.SmartScreen, f => f.SmartScreen = "Off", Status.Warn);
        Expect("SmartScreen off by policy", Rules.SmartScreen, f => f.SmartScreenPolicy = 0, Status.Warn);

        // Windows support (dates as of 2026-11-15).
        Expect("Windows 10 22H2 Pro: ended", Rules.Support, f => f.Windows = new WindowsInfo(19045, 6456, "Professional", "22H2", "Windows 10 Pro", "Client"), Status.Fail);
        Expect("Windows 11 24H2 Home: ended 2026-10-13", Rules.Support, f => f.Windows = new WindowsInfo(26100, 4000, "Core", "24H2", "Windows 10 Home", "Client"), Status.Fail);
        Expect("Windows 11 24H2 Enterprise: until 2027", Rules.Support, f => f.Windows = new WindowsInfo(26100, 4000, "Enterprise", "24H2", "Windows 10 Enterprise", "Client"), Status.Pass);
        Expect("Windows 11 23H2 Enterprise: ends within 60 days", Rules.Support, f => { f.Now = new DateTime(2026, 10, 1); f.Windows = new WindowsInfo(22631, 4000, "Enterprise", "23H2", "", "Client"); }, Status.Warn);
        Expect("Insider build newer than the table", Rules.Support, f => f.Windows = new WindowsInfo(27900, 1, "Professional", "", "", "Client"), Status.Pass);
        Expect("Windows 10 LTSC 2021: ends 2027-01-12, within 60 days", Rules.Support, f => f.Windows = new WindowsInfo(19044, 5000, "EnterpriseS", "21H2", "", "Client"), Status.Warn);
        Expect("Windows 10 IoT LTSC 2021: until 2032", Rules.Support, f => f.Windows = new WindowsInfo(19044, 5000, "IoTEnterpriseS", "21H2", "", "Client"), Status.Pass);
        Expect("Windows Server 2022", Rules.Support, f => f.Windows = new WindowsInfo(20348, 2000, "ServerStandard", "21H2", "Windows Server 2022 Standard", "Server"), Status.Pass);
        Expect("Windows 10 1909", Rules.Support, f => f.Windows = new WindowsInfo(18363, 1, "Professional", "", "", "Client"), Status.Fail);

        // Updates, restart, activation, browsers.
        Expect("Last update 50 days ago", Rules.WindowsUpdate, f => f.LastUpdate = Now.AddDays(-50), Status.Warn);
        Expect("Last update 100 days ago", Rules.WindowsUpdate, f => f.LastUpdate = Now.AddDays(-100), Status.Fail);
        Expect("Update service disabled", Rules.WindowsUpdate, f => f.UpdateServiceDisabled = true, Status.Fail);
        Expect("Restart waiting", Rules.Restart, f => f.PendingRestart = ["Windows Update"], Status.Warn);
        Expect("Not activated", Rules.Activation, f => f.LicenseStatus = 5, Status.Warn);
        Expect("Chrome 140 is out of date", Rules.Browsers, f => f.Browsers = [new BrowserInfo("Chrome", "140.0.1.2")], Status.Warn);
        Expect("Firefox 160 is current", Rules.Browsers, f => f.Browsers = [new BrowserInfo("Firefox", "160.0")], Status.Pass);
        Check("Browser version estimate", Rules.ExpectedMajor("Chrome", Now) is >= 154 and <= 159 && Rules.ExpectedMajor("Firefox", Now) is >= 156 and <= 161,
            $"Chrome {Rules.ExpectedMajor("Chrome", Now)}, Firefox {Rules.ExpectedMajor("Firefox", Now)}");

        // Accounts.
        Expect("UAC off", Rules.Uac, f => f.EnableLua = 0, Status.Fail);
        Expect("UAC never notify", Rules.Uac, f => f.ConsentPromptAdmin = 0, Status.Warn);
        Expect("UAC: value missing means on", Rules.Uac, f => { f.EnableLua = null; f.ConsentPromptAdmin = null; }, Status.Pass);
        Expect("Built-in Administrator on", Rules.Admins, f => f.BuiltinAdminEnabled = true, Status.Warn);
        Expect("Five administrators", Rules.Admins, f => f.Admins = ["a", "b", "c", "d", "e"], Status.Warn);
        Expect("Guest on", Rules.Guest, f => f.GuestEnabled = true, Status.Fail);
        Expect("Auto sign-in with stored password", Rules.AutoLogon, f => { f.AutoAdminLogon = "1"; f.DefaultPasswordPresent = true; }, Status.Fail);
        Expect("Auto sign-in, no password", Rules.AutoLogon, f => f.AutoAdminLogon = "1", Status.Warn);
        Expect("Leftover stored password", Rules.AutoLogon, f => f.DefaultPasswordPresent = true, Status.Warn);
        Expect("No minimum password length", Rules.Passwords, f => f.Passwords = new PasswordPolicy(0, 42, 0, 10), Status.Warn);
        Expect("No lockout", Rules.Passwords, f => f.Passwords = new PasswordPolicy(12, 42, 0, 0), Status.Warn);

        // Device security.
        Expect("BitLocker off on C:", Rules.BitLocker, f => f.BitLocker = [new DriveCrypt("C:", true, "Off"), new DriveCrypt("D:", false, "On")], Status.Warn);
        Expect("BitLocker suspended", Rules.BitLocker, f => f.BitLocker = [new DriveCrypt("C:", true, "Suspended")], Status.Warn);
        Expect("BitLocker on C:, off on D:", Rules.BitLocker, f => f.BitLocker = [new DriveCrypt("C:", true, "On"), new DriveCrypt("D:", false, "Off")], Status.Pass);
        Expect("BitLocker unreadable without admin", Rules.BitLocker, f => { f.BitLocker = null; f.IsAdmin = false; }, Status.Admin);
        Check("Explorer's BitLocker values", Reader.ShellState(1) == "On" && Reader.ShellState(2) == "Off" && Reader.ShellState(5) == "Suspended" && Reader.ShellState(null) == "NotAvailable");
        Expect("Secure Boot off", Rules.SecureBoot, f => f.SecureBoot = 0, Status.Warn);
        Expect("Legacy BIOS", Rules.SecureBoot, f => f.SecureBoot = null, Status.Warn);
        Expect("No TPM", Rules.Tpm, f => f.Tpm = new TpmInfo(false, "", null), Status.Warn);
        Expect("TPM 1.2", Rules.Tpm, f => f.Tpm = new TpmInfo(true, "1.2", true), Status.Warn);
        Expect("TPM 2.0 not ready", Rules.Tpm, f => f.Tpm = new TpmInfo(true, "2.0", false), Status.Warn);
        var tpm = Good();
        tpm.Tpm = new TpmInfo(true, "2.0", null);
        Check("TPM 2.0, readiness needs admin → Pass with a note", Rules.Tpm(tpm) is { Status: Status.Pass, AdminNote: not null });
        Expect("Memory integrity off", Rules.MemoryIntegrity, f => { f.DeviceGuardRunning = []; f.DeviceGuardConfigured = []; }, Status.Warn);
        Expect("Memory integrity on, not running", Rules.MemoryIntegrity, f => { f.DeviceGuardRunning = []; f.DeviceGuardConfigured = [2]; }, Status.Warn);
        Expect("LSA protection and Credential Guard off", Rules.Lsa, f => { f.RunAsPpl = 0; f.DeviceGuardRunning = [2]; }, Status.Warn);
        Expect("Credential Guard alone", Rules.Lsa, f => { f.RunAsPpl = null; f.DeviceGuardRunning = [1]; }, Status.Pass);

        // Network.
        Expect("Remote Desktop on with NLA", Rules.RemoteDesktop, f => f.RdpDeny = 0, Status.Warn);
        Expect("Remote Desktop on without NLA", Rules.RemoteDesktop, f => { f.RdpDeny = 0; f.RdpNla = 0; }, Status.Fail);
        Expect("SMBv1 installed", Rules.Smb1, f => f.Smb1Feature = 1, Status.Warn);
        Expect("SMBv1 server on (admin)", Rules.Smb1, f => f.Smb1Server = true, Status.Warn);
        Expect("VNC listening on every connection", Rules.Ports, f => f.Ports = [new ListenPort(5900, "vncserver"), new ListenPort(445, "System")], Status.Warn);
        Expect("Same port on IPv4 and IPv6 counts once", Rules.Ports, f => f.Ports = [new ListenPort(135, "svchost"), new ListenPort(135, "svchost")], Status.Pass);
        Expect("PowerShell 2.0 installed", Rules.PowerShell2, f => f.PsV2 = 1, Status.Warn);
        Expect("PowerShell 2.0 off", Rules.PowerShell2, f => f.PsV2 = 2, Status.Pass);
        Expect("AutoPlay on", Rules.AutoPlay, f => f.DisableAutoplay = 0, Status.Warn);
        Expect("AutoPlay off by policy", Rules.AutoPlay, f => { f.DisableAutoplay = 0; f.NoDriveTypeAutoRun = 255; }, Status.Pass);

        // Score: Warn counts half, Info / Admin / Unknown not at all.
        var mixed = new List<CheckResult>
        {
            new() { Id = "a", Category = "x", Title = "a", Weight = 3, Status = Status.Pass },
            new() { Id = "b", Category = "x", Title = "b", Weight = 2, Status = Status.Warn },
            new() { Id = "c", Category = "x", Title = "c", Weight = 1, Status = Status.Fail },
            new() { Id = "d", Category = "x", Title = "d", Weight = 3, Status = Status.Admin },
        };
        var sc = Rules.ScoreOf(mixed);
        Check("Score: (3 + 2/2) / 6 = 67", sc is { Percent: 67, Pass: 1, Warn: 1, Fail: 1, Other: 1 }, sc.ToString());
        Check("Ago", Rules.Ago(Now.AddDays(-3), Now) == "3 days ago" && Rules.Ago(Now.AddHours(-5), Now) == "5 hours ago" && Rules.Ago(Now.AddMinutes(-7), Now) == "7 minutes ago");
        R.AppendLine();
    }

    /// <summary>A PC with something wrong in every check.</summary>
    private static Facts Bad() => new()
    {
        Now = Now, IsAdmin = true, Computer = "TEST-PC",
        Antivirus = [new SecProduct("Windows Defender", DefenderOff)],
        Defender = new DefenderInfo { AntivirusEnabled = true, RealTime = false, Tamper = false, SignaturesUpdated = Now.AddDays(-30) },
        Threats = [new ThreatInfo("Trojan:Win32/Sample", Now.AddDays(-1), 1)],
        FirewallProfiles = [("Domain", false), ("Private", false), ("Public", false)], SmartScreen = "Off",
        Windows = new WindowsInfo(19045, 1, "Professional", "22H2", "", "Client"), LastUpdate = Now.AddDays(-200), PendingRestart = ["Windows Update"], LicenseStatus = 0,
        Browsers = [new BrowserInfo("Chrome", "120.0")], EnableLua = 0, Admins = ["a"], BuiltinAdminEnabled = true, GuestEnabled = true, AutoAdminLogon = "1", DefaultPasswordPresent = true,
        Passwords = new PasswordPolicy(0, -1, 0, 0), BitLocker = [new DriveCrypt("C:", true, "Off")], SecureBoot = 0, Tpm = new TpmInfo(false, "", null),
        DeviceGuardRunning = [], DeviceGuardConfigured = [], RunAsPpl = 0, RdpDeny = 0, RdpNla = 0, Smb1Feature = 1, FeaturesRead = true,
        Ports = [new ListenPort(23, "telnetd")], PsV2 = 1, DisableAutoplay = 0,
    };

    // ---------- This PC (read only) ----------

    private static async Task RealChecks()
    {
        R.AppendLine("== This PC (read only) ==");
        var sw = Stopwatch.StartNew();
        var f = await Reader.ReadAsync();
        Check("Read every source", true, $"{sw.ElapsedMilliseconds} ms, {f.Errors.Count} source(s) couldn't be read" + (f.Errors.Count > 0 ? ": " + string.Join("; ", f.Errors) : ""));
        Check("Windows version read", f.Windows is { Build: > 10000 }, f.Windows?.ToString());
        Check("Firewall profiles read", f.FirewallProfiles is { Count: 3 }, f.FirewallProfiles is null ? "null" : string.Join(", ", f.FirewallProfiles.Select(p => $"{p.Name}={p.On}")));
        Check("Antivirus list read", f.Antivirus is not null || f.Defender is not null);
        Check("Listening ports read", f.Ports is not null, $"{f.Ports?.Count} sockets");
        Check("Password policy read", f.Passwords is not null, f.Passwords?.ToString());
        Check("Administrators read", f.Admins is { Count: > 0 }, $"{f.Admins?.Count} member(s)");
        Check("Guest account read", f.GuestEnabled is not null);
        Check("BitLocker read (as a standard user too)", f.BitLocker is { Count: > 0 }, f.BitLocker is null ? "null" : string.Join(", ", f.BitLocker.Select(d => $"{d.Drive}={d.State}")));
        Check("TPM read", f.Tpm is not null, f.Tpm?.ToString());
        Check("Optional features read", f.FeaturesRead);
        var results = Rules.Evaluate(f);
        var score = Rules.ScoreOf(results);
        Check("Every check has a verdict and a reason", results.Count == 28 && results.All(r => r.Reason.Length > 0 && r.Value.Length > 0));
        var text = ReportText.Build(f, results, Program.Version);
        Check("The report never shows a stored password", !text.Contains("DefaultPassword=", StringComparison.OrdinalIgnoreCase));
        await File.WriteAllTextAsync(Path.Combine(Dir!, "this-pc.txt"), text);
        R.AppendLine($"       Score {score.Percent} ({score.Grade}): {score.Pass} pass, {score.Warn} warn, {score.Fail} fail, {score.Other} not scored (full results in this-pc.txt)");
        foreach (var r in results) R.AppendLine($"       {ReportText.Label(r.Status),-5} {r.Id,-11} {r.Value}");
        await CompareWithPowerShell(results);
        R.AppendLine();
    }

    private static string? FindScript()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            var p = Path.Combine(d.FullName, "cli", "pxdSecurityCheck.ps1");
            if (File.Exists(p)) return p;
        }

        return null;
    }

    /// <summary>Runs the PowerShell edition (hidden, -Json) in Windows PowerShell and PowerShell 7 and compares every verdict.</summary>
    private static async Task CompareWithPowerShell(List<CheckResult> mine)
    {
        if (FindScript() is not { } script)
        {
            R.AppendLine("       (cli\\pxdSecurityCheck.ps1 not found next to the app: PowerShell comparison skipped)");
            return;
        }

        foreach (var shell in new[] { "powershell.exe", "pwsh.exe" })
        {
            var json = Path.Combine(Dir!, $"ps-{Path.GetFileNameWithoutExtension(shell)}.json");
            if (File.Exists(json)) File.Delete(json);
            var cmd = $"& ([scriptblock]::Create([IO.File]::ReadAllText('{script.Replace("'", "''")}'))) -Json '{json.Replace("'", "''")}' -Quiet";
            var psi = new ProcessStartInfo(shell) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd }) psi.ArgumentList.Add(a);
            Process? p;
            try { p = Process.Start(psi); }
            catch (Exception ex)
            {
                R.AppendLine($"       ({shell} not available: {ex.Message})");
                continue;
            }

            using (p)
            {
                var errTask = p!.StandardError.ReadToEndAsync();
                await p.StandardOutput.ReadToEndAsync();
                await p.WaitForExitAsync();
                var err = await errTask;
                if (!File.Exists(json))
                {
                    Check($"PowerShell edition ran ({shell})", false, err.Trim());
                    continue;
                }

                using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(json));
                var theirs = doc.RootElement.GetProperty("checks").EnumerateArray().ToDictionary(e => e.GetProperty("id").GetString()!, e => e.GetProperty("status").GetString()!);
                var diff = mine.Where(r => !theirs.TryGetValue(r.Id, out var s) || !string.Equals(s, r.Status.ToString(), StringComparison.OrdinalIgnoreCase))
                    .Select(r => $"{r.Id}: app {r.Status}, script {(theirs.TryGetValue(r.Id, out var s) ? s : "missing")}").ToList();
                Check($"PowerShell edition agrees on every verdict ({shell})", diff.Count == 0 && theirs.Count == mine.Count, diff.Count == 0 ? $"{theirs.Count} checks, score {doc.RootElement.GetProperty("score").GetInt32()}" : string.Join("; ", diff));
            }
        }
    }

    // ---------- Window ----------

    /// <summary>Made-up results for the README screenshots: no real user or PC names.</summary>
    public static Facts SampleFacts()
    {
        var now = new DateTime(2026, 11, 12, 14, 30, 0);
        return new Facts
        {
            Now = now, IsAdmin = false, Computer = "WORKSTATION-07", SignedIn = @"WORKSTATION-07\alex",
            Antivirus = [new SecProduct("Windows Defender", DefenderOn)], Firewalls = [],
            Defender = new DefenderInfo { AntivirusEnabled = true, RealTime = true, Tamper = true, SignaturesUpdated = now.AddHours(-6), QuickScanEnd = now.AddDays(-1).AddHours(-3), RunningMode = "Normal" },
            Threats = [new ThreatInfo("PUA:Win32/Presenoker", now.AddDays(-12), 3), new ThreatInfo("Trojan:Script/Wacatac.B!ml", now.AddDays(-80), 4)],
            FirewallProfiles = [("Domain", true), ("Private", true), ("Public", false)],
            Windows = new WindowsInfo(26200, 7171, "Professional", "25H2", "Windows 10 Pro", "Client"),
            LastUpdate = now.AddDays(-9), UpdateServiceDisabled = false, PendingRestart = ["Windows Update"], LicenseStatus = 1,
            Browsers = [new BrowserInfo("Chrome", "156.0.7680.90"), new BrowserInfo("Edge", "156.0.3502.41"), new BrowserInfo("Firefox", "148.0.2")],
            EnableLua = 1, ConsentPromptAdmin = 5, PromptOnSecureDesktop = 1,
            Admins = ["alex", "itadmin"], BuiltinAdminEnabled = false, GuestEnabled = false, AutoAdminLogon = "0",
            Passwords = new PasswordPolicy(0, 42, 0, 10),
            BitLocker = [new DriveCrypt("C:", true, "On"), new DriveCrypt("D:", false, "Off")], SecureBoot = 1, Tpm = new TpmInfo(true, "2.0", null),
            DeviceGuardRunning = [], DeviceGuardConfigured = [], RunAsPpl = 2, RdpDeny = 1, RdpNla = 1, Smb1Feature = 2, FeaturesRead = true,
            Ports = [new ListenPort(135, "svchost"), new ListenPort(445, "System"), new ListenPort(5040, "svchost"), new ListenPort(5900, "tvnserver"), new ListenPort(27036, "steam")],
            PsV2 = null, DisableAutoplay = 0,
        };
    }

    private static MainWindow OffScreen(Facts facts, int height = 860) => new(facts)
    {
        WindowStartupLocation = WindowStartupLocation.Manual,
        Position = new PixelPoint(-30000, -30000),
        ShowActivated = false,
        ShowInTaskbar = false,
        SelfTestMode = true,
        Height = height,
    };

    private static void Shot(Window w, string file)
    {
        w.UpdateLayout();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        using var bmp = new RenderTargetBitmap(new PixelSize((int)w.Width, (int)w.Height));
        bmp.Render(w);
        var dir = Sample ? Path.Combine(Dir!, "screenshots") : Dir!;
        Directory.CreateDirectory(dir);
        bmp.Save(Path.Combine(dir, file), PngBitmapEncoderOptions.Default);
    }

    private static async Task Render()
    {
        R.AppendLine("== Window ==");
        var facts = SampleFacts();
        var w = OffScreen(facts, 1180);
        w.Show();
        await Task.Delay(100);
        var expected = Rules.Evaluate(facts);
        var problems = expected.Count(r => r.Status is Status.Warn or Status.Fail);
        Check("Shows every check", w.Shown == 28, w.Shown.ToString());
        Check("Score shown", w.Score is { } s && s.Percent == Rules.ScoreOf(expected).Percent, $"{w.Score?.Percent} ({w.Score?.Grade})");
        Check("Standard user: notice names the limited checks and offers the restart", w.NoticeShowing && w.NoticeText.Contains("TPM") && w.NoticeText.Contains("BitLocker") && w.NoticeButton.IsVisible, w.NoticeText);
        Check("Open the setting buttons for warnings and failures that have a Settings page",
            w.SettingButtons.Keys.OrderBy(k => k).SequenceEqual(expected.Where(r => r.Setting is not null && r.Status is Status.Warn or Status.Fail).Select(r => r.Id).OrderBy(k => k)),
            string.Join(", ", w.SettingButtons.Keys));
        Shot(w, "main.png");
        w.ProblemsOnly = true;
        await Task.Delay(50);
        Check("Problems only", w.Shown == problems, $"{w.Shown} of {problems}");
        Shot(w, "problems.png");
        w.Close();

        // As administrator: no notice.
        var admin = SampleFacts();
        admin.IsAdmin = true;
        admin.Tpm = new TpmInfo(true, "2.0", true);
        var w2 = OffScreen(admin);
        w2.Show();
        await Task.Delay(50);
        Check("Administrator: no limited-rights notice", !w2.NoticeShowing);
        w2.Close();

        if (!Sample)
        {
            // This PC, rendered.
            var real = OffScreen(new Facts(), 1180);
            real.Show();
            await real.LoadAsync();
            await Task.Delay(50);
            Check("This PC renders", real.Results.Count == 28 && real.Shown > 0, $"{real.Shown} shown, score {real.Score?.Percent}");
            Shot(real, "this-pc.png");
            real.Close();
        }

        var icon = BrandIcon.Render(256);
        Check("Icon renders at 256 px", icon.PixelSize.Width == 256);
        using (var fs = File.Create(Path.Combine(Dir!, "icon.png"))) icon.Save(fs, PngBitmapEncoderOptions.Default);
        R.AppendLine();
    }

    private static async Task Placement()
    {
        R.AppendLine("== Window placement ==");
        const string key = "selftest";
        var file = Path.Combine(Program.DataFolder, "windows.json");
        if (File.Exists(file)) File.Delete(file);
        var a = OffScreen(SampleFacts());
        pxdStandard.pxdChrome.RememberPlacement(a, key);
        a.Show();
        await Task.Delay(50);
        a.Width = 1000;
        a.Height = 700;
        a.Position = new PixelPoint(-29000, -29000);
        a.UpdateLayout();
        await Task.Delay(50);
        a.Close();
        var json = File.Exists(file) ? await File.ReadAllTextAsync(file) : "";
        Check("Placement saved", json.Contains("\"selftest\"") && json.Contains("\"Width\":1000") && json.Contains("\"Height\":700"), json);
        var b = OffScreen(SampleFacts());
        pxdStandard.pxdChrome.RememberPlacement(b, key);
        Check("Placement restored (size), off-screen spot ignored", b.Width == 1000 && b.Height == 700 && b.Position == new PixelPoint(-30000, -30000), $"{b.Width}x{b.Height} at {b.Position}");
        R.AppendLine();
    }

    private static void SingleInstanceCheck()
    {
        R.AppendLine("== Single instance ==");
        var name = "pxdSecurityCheck-selftest-" + Guid.NewGuid().ToString("N")[..8];
        string[]? got = null;
        using var done = new ManualResetEventSlim();
        using (SingleInstance.Listen(name, args => { got = args; done.Set(); }))
        {
            var sent = SingleInstance.Send(name, ["--from-second-start"]);
            done.Wait(3000);
            Check("Second start reaches the running copy", sent && got is ["--from-second-start"], got is null ? "nothing received" : string.Join("|", got));
        }

        R.AppendLine();
    }

    private static async Task UpdateChecks()
    {
        R.AppendLine("== Update before start (local fake release, temp folders) ==");
        foreach (var (name, ok, detail) in await SelfTestUpdate.RunAsync(Dir!))
            Check(name, ok, detail.Length > 0 ? detail : null);
        R.AppendLine();
    }
}
