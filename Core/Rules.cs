namespace pxdSecurityCheck.Core;

/// <summary>
/// The rules: Facts in, one CheckResult per check out. Pure functions of the facts (and Facts.Now), so the self-test
/// runs them on canned inputs. The PowerShell edition (cli\pxdSecurityCheck.ps1) carries the same rules, in the same
/// order, with the same thresholds and weights; change both together.
/// </summary>
public static class Rules
{
    public const string Protection = "Protection";
    public const string Updates = "Updates and support";
    public const string Accounts = "Accounts and sign-in";
    public const string Device = "Device security";
    public const string Network = "Network and sharing";
    public static readonly string[] Categories = [Protection, Updates, Accounts, Device, Network];

    // Thresholds (the PowerShell edition uses the same numbers).
    public const int SignatureWarnDays = 7, SignatureFailDays = 14;
    public const int ScanWarnDays = 14;
    public const int ThreatDays = 30;
    public const int UpdateWarnDays = 45, UpdateFailDays = 90;
    public const int SupportWarnDays = 60;
    public const int BrowserBehind = 4;
    public const int MinPasswordLength = 8;
    public const int MaxAdmins = 3;

    /// <summary>Defender detections that weren't dealt with: detected, quarantine / remove failed, abandoned, block failed.</summary>
    public static readonly int[] ActiveThreatStatus = [1, 102, 103, 105, 107];

    /// <summary>Ports worth a second look when a program listens on every network connection.</summary>
    public static readonly Dictionary<int, string> RiskyPorts = new()
    {
        [21] = "FTP", [22] = "SSH", [23] = "Telnet", [69] = "TFTP", [1433] = "SQL Server", [3306] = "MySQL",
        [3389] = "Remote Desktop", [5432] = "PostgreSQL", [5800] = "VNC (web)", [5900] = "VNC", [5901] = "VNC",
        [5985] = "WinRM", [5986] = "WinRM", [6379] = "Redis", [9200] = "Elasticsearch", [11211] = "Memcached", [27017] = "MongoDB",
    };

    public static List<CheckResult> Evaluate(Facts f) =>
    [
        Antivirus(f), DefenderRealTime(f), Tamper(f), Signatures(f), LastScan(f), Threats(f), Firewall(f), SmartScreen(f),
        Support(f), WindowsUpdate(f), Restart(f), Activation(f), Browsers(f),
        Uac(f), Admins(f), Guest(f), AutoLogon(f), Passwords(f),
        BitLocker(f), SecureBoot(f), Tpm(f), MemoryIntegrity(f), Lsa(f),
        RemoteDesktop(f), Smb1(f), Ports(f), PowerShell2(f), AutoPlay(f),
    ];

    public static Score ScoreOf(IEnumerable<CheckResult> results)
    {
        double earned = 0, possible = 0;
        int pass = 0, warn = 0, fail = 0, other = 0;
        foreach (var r in results)
        {
            switch (r.Status)
            {
                case Status.Pass: earned += r.Weight; possible += r.Weight; pass++; break;
                case Status.Warn: earned += r.Weight / 2.0; possible += r.Weight; warn++; break;
                case Status.Fail: possible += r.Weight; fail++; break;
                default: other++; break;
            }
        }

        return new Score(possible == 0 ? 0 : (int)Math.Round(100 * earned / possible, MidpointRounding.AwayFromZero), pass, warn, fail, other);
    }

    public static string Ago(DateTime when, DateTime now)
    {
        var d = now - when;
        if (d.TotalDays >= 2) return $"{(int)Math.Floor(d.TotalDays)} days ago";
        if (d.TotalHours >= 2) return $"{(int)Math.Floor(d.TotalHours)} hours ago";
        return $"{(int)Math.Max(0, Math.Floor(d.TotalMinutes))} minutes ago";
    }

    private static string Join(IEnumerable<string> items)
    {
        var l = items.ToList();
        return l.Count switch { 0 => "", 1 => l[0], 2 => l[0] + " and " + l[1], _ => string.Join(", ", l.Take(l.Count - 1)) + " and " + l[^1] };
    }

    private static CheckResult New(string id, string cat, string title, int weight, string? setting = null) =>
        new() { Id = id, Category = cat, Title = title, Weight = weight, Setting = setting };

    private static bool OtherAvOn(Facts f) => f.Antivirus?.Any(p => p.On && !p.IsDefender) == true;
    private static string OtherAvNames(Facts f) => Join(f.Antivirus?.Where(p => p.On && !p.IsDefender).Select(p => p.Display).Distinct() ?? []);

    /// <summary>Microsoft Defender is the antivirus doing the work (so its signatures, scans and tamper protection matter).</summary>
    public static bool DefenderInCharge(Facts f) => f.Defender is { } d && (d.RealTime || (d.AntivirusEnabled && !OtherAvOn(f)));

    // ---------- Protection ----------

    public static CheckResult Antivirus(Facts f)
    {
        var r = New("av", Protection, "Antivirus", 3, "ms-settings:windowsdefender");
        const string fix = "Open Windows Security > Virus & threat protection and turn Microsoft Defender on, or turn on (or renew) your other antivirus.";
        var list = f.Antivirus;
        if (list is null || list.Count == 0)
        {
            // No Security Center list (Windows Server, or it couldn't be read): Defender's own status decides.
            if (f.Defender is { RealTime: true })
                return r.Set(Status.Pass, "Microsoft Defender", "Microsoft Defender is protecting this PC.");
            if (list is null && f.Defender is null)
                return r.Set(Status.Unknown, "Couldn't read", "Couldn't read which antivirus is installed (Windows Security Center didn't answer).", fix);
            return r.Set(Status.Fail, "None", "No antivirus is protecting this PC, so nothing checks files as they're downloaded or opened.", fix);
        }

        foreach (var p in list)
            r.Details.Add($"{p.Display}: {(p.On ? "on" : "off")}, {(p.Outdated ? "definitions out of date" : "definitions up to date")}");
        var on = list.Where(p => p.On).ToList();
        if (on.Count == 0)
            return r.Set(Status.Fail, "None turned on", $"{Join(list.Select(p => p.Display).Distinct())} {(list.Count == 1 ? "is" : "are")} installed but turned off or expired, so nothing checks files as they open.", fix);
        var current = on.Where(p => !p.Outdated).ToList();
        if (current.Count == 0)
            return r.Set(Status.Warn, Join(on.Select(p => p.Display).Distinct()) + ": out of date",
                $"{Join(on.Select(p => p.Display).Distinct())} is on, but its virus definitions are out of date, so it can miss new threats.",
                "Open it and update it, and check its subscription hasn't run out.");
        var names = Join(current.Select(p => p.Display).Distinct());
        return r.Set(Status.Pass, names, $"{names} is on and up to date.");
    }

    public static CheckResult DefenderRealTime(Facts f)
    {
        var r = New("defender", Protection, "Defender real-time protection", 3, "ms-settings:windowsdefender");
        if (f.Defender is not { } d)
            return OtherAvOn(f)
                ? r.Set(Status.Info, "Not in use", $"{OtherAvNames(f)} is in charge, so Microsoft Defender steps aside. That's normal.")
                : r.Set(Status.Unknown, "Couldn't read", "Couldn't read Microsoft Defender's status (it may be turned off or removed).", "Open Windows Security > Virus & threat protection to see what's wrong.");
        if (d.RealTime)
            return r.Set(Status.Pass, "On", "Microsoft Defender checks files as they're downloaded and opened.");
        if (OtherAvOn(f))
            return r.Set(Status.Info, "Off (another antivirus is in charge)", $"{OtherAvNames(f)} is in charge, so Defender's real-time protection is off. That's normal.");
        return r.Set(Status.Fail, "Off", "Real-time protection is off and no other antivirus is on, so new files aren't checked.",
            "Windows Security > Virus & threat protection > Manage settings: turn Real-time protection on.");
    }

    private static CheckResult NotDefender(CheckResult r, Facts f) => OtherAvOn(f)
        ? r.Set(Status.Info, "Not used", $"{OtherAvNames(f)} is in charge, so this Defender setting doesn't apply.")
        : r.Set(Status.Unknown, "Couldn't read", "Couldn't read Microsoft Defender's status.", "Open Windows Security > Virus & threat protection to see what's wrong.");

    public static CheckResult Tamper(Facts f)
    {
        var r = New("tamper", Protection, "Tamper protection", 2, "ms-settings:windowsdefender");
        if (!DefenderInCharge(f)) return NotDefender(r, f);
        return f.Defender!.Tamper
            ? r.Set(Status.Pass, "On", "Programs can't switch Defender's protection off behind your back.")
            : r.Set(Status.Warn, "Off", "Tamper protection is off, so malware (or anyone with admin rights) can quietly turn Defender's protection off.",
                "Windows Security > Virus & threat protection > Manage settings: turn Tamper Protection on.");
    }

    public static CheckResult Signatures(Facts f)
    {
        var r = New("signatures", Protection, "Virus definitions", 2, "ms-settings:windowsdefender");
        if (!DefenderInCharge(f)) return NotDefender(r, f);
        if (f.Defender!.SignaturesUpdated is not { } at)
            return r.Set(Status.Unknown, "Couldn't read", "Defender didn't say when its definitions were last updated.", "Windows Security > Virus & threat protection > Protection updates > Check for updates.");
        var days = (f.Now - at).TotalDays;
        var value = $"Updated {Ago(at, f.Now)}";
        const string fix = "Windows Security > Virus & threat protection > Protection updates > Check for updates (or run Windows Update).";
        if (days > SignatureFailDays) return r.Set(Status.Fail, value, $"Defender's virus definitions are {(int)days} days old, so it doesn't know about recent threats.", fix);
        if (days > SignatureWarnDays) return r.Set(Status.Warn, value, $"Defender's virus definitions are {(int)days} days old. They normally update every day.", fix);
        return r.Set(Status.Pass, value, $"Defender's virus definitions were updated {at:yyyy-MM-dd} ({Ago(at, f.Now)}).");
    }

    public static CheckResult LastScan(Facts f)
    {
        var r = New("scan", Protection, "Last virus scan", 1, "ms-settings:windowsdefender");
        if (!DefenderInCharge(f)) return NotDefender(r, f);
        var d = f.Defender!;
        DateTime? last = d.QuickScanEnd is null ? d.FullScanEnd : d.FullScanEnd is null ? d.QuickScanEnd : (d.QuickScanEnd > d.FullScanEnd ? d.QuickScanEnd : d.FullScanEnd);
        const string fix = "Windows Security > Virus & threat protection > Quick scan. Defender normally scans by itself when the PC is idle.";
        if (last is not { } at) return r.Set(Status.Warn, "None on record", "Defender has no finished scan on record.", fix);
        var kind = at == d.FullScanEnd ? "full" : "quick";
        if ((f.Now - at).TotalDays > ScanWarnDays)
            return r.Set(Status.Warn, Ago(at, f.Now), $"The last {kind} scan finished {at:yyyy-MM-dd} ({Ago(at, f.Now)}).", fix);
        return r.Set(Status.Pass, Ago(at, f.Now), $"The last {kind} scan finished {at:yyyy-MM-dd} ({Ago(at, f.Now)}).");
    }

    public static string ThreatStatusName(int id) => id switch
    {
        1 => "detected, not removed", 2 => "cleaned", 3 => "quarantined", 4 => "removed", 5 => "allowed", 6 => "blocked",
        102 => "quarantine failed", 103 => "removal failed", 104 => "allow failed", 105 => "abandoned", 107 => "block failed", _ => "status unknown",
    };

    public static CheckResult Threats(Facts f)
    {
        var r = New("threats", Protection, "Threats found", 3, "ms-settings:windowsdefender");
        if (f.Threats is not { } all)
        {
            if (!f.IsAdmin)
            {
                r.AdminNote = "Defender's detection history needs administrator rights on this PC.";
                return r.Set(Status.Admin, "Needs administrator", "Defender's list of detections couldn't be read without administrator rights.");
            }

            return OtherAvOn(f) && f.Defender is null
                ? r.Set(Status.Info, "Ask your antivirus", $"{OtherAvNames(f)} keeps its own list of what it found.")
                : r.Set(Status.Unknown, "Couldn't read", "Couldn't read Defender's list of detections.", "Windows Security > Virus & threat protection > Protection history.");
        }

        // One line per threat: how often, when last, what happened to it.
        foreach (var g in all.GroupBy(t => t.Name).OrderByDescending(g => g.Max(t => t.When)))
        {
            var lastOne = g.OrderByDescending(t => t.When).First();
            r.Details.Add($"{g.Key}: {(g.Count() > 1 ? g.Count() + " times, last " : "")}{lastOne.When:yyyy-MM-dd}, {ThreatStatusName(lastOne.StatusId)}");
        }

        var since = f.Now.AddDays(-ThreatDays);
        var recent = all.Where(t => t.When >= since).ToList();
        var active = recent.Where(t => ActiveThreatStatus.Contains(t.StatusId)).Select(t => t.Name).Distinct().ToList();
        var recentNames = recent.Select(t => t.Name).Distinct().ToList();
        if (active.Count > 0)
            return r.Set(Status.Fail, $"{active.Count} not dealt with", $"Defender found threats in the last {ThreatDays} days that weren't removed: {Join(active)}.",
                "Windows Security > Virus & threat protection > Current threats: remove them, then run a Full scan.");
        if (recent.Count > 0)
            return r.Set(Status.Warn, $"{recentNames.Count} in the last {ThreatDays} days",
                $"Defender found and dealt with {Join(recentNames)} in the last {ThreatDays} days. Something on this PC (a download, a USB stick, an email) brought {(recentNames.Count == 1 ? "it" : "them")} in.",
                "Look at Protection history in Windows Security to see where it came from, and run a Full scan.");
        if (all.Count > 0)
            return r.Set(Status.Pass, "None recently", $"Nothing in the last {ThreatDays} days ({all.Select(t => t.Name).Distinct().Count()} older, all dealt with).");
        return r.Set(Status.Pass, "None", "Defender hasn't found any threats.");
    }

    public static CheckResult Firewall(Facts f)
    {
        var r = New("firewall", Protection, "Firewall", 3, "ms-settings:windowsdefender");
        if (f.FirewallProfiles is not { } profiles)
            return r.Set(Status.Unknown, "Couldn't read", "Couldn't read Windows Firewall's settings.", "Windows Security > Firewall & network protection.");
        foreach (var (name, on) in profiles) r.Details.Add($"{name} networks: {(on ? "on" : "OFF")}");
        var off = profiles.Where(p => !p.On).Select(p => p.Name).ToList();
        if (off.Count == 0) return r.Set(Status.Pass, "On for every network", "Windows Firewall is on for domain, private and public networks.");
        var other = f.Firewalls?.Where(p => p.On && !p.IsDefender).Select(p => p.Display).Distinct().ToList() ?? [];
        if (other.Count > 0)
            return r.Set(Status.Pass, $"{Join(other)} is in charge", $"Windows Firewall is off for {Join(off)} networks, but {Join(other)} is on and doing that job.");
        return r.Set(Status.Fail, $"Off for {Join(off)}", $"Windows Firewall is off for {Join(off)} networks, so this PC accepts connections it should block there.",
            "Windows Security > Firewall & network protection: turn Microsoft Defender Firewall on for each kind of network.");
    }

    public static CheckResult SmartScreen(Facts f)
    {
        var r = New("smartscreen", Protection, "SmartScreen", 1, "ms-settings:windowsdefender");
        const string fix = "Windows Security > App & browser control > Reputation-based protection: turn on Check apps and files.";
        if (f.SmartScreenPolicy == 0)
            return r.Set(Status.Warn, "Off (by policy)", "A policy turns SmartScreen off, so Windows won't warn before running unrecognised downloads.", "Ask whoever manages this PC, or remove the EnableSmartScreen policy.");
        if (string.Equals(f.SmartScreen, "Off", StringComparison.OrdinalIgnoreCase))
            return r.Set(Status.Warn, "Off", "SmartScreen's Check apps and files is off, so Windows won't warn before running unrecognised downloads.", fix);
        return r.Set(Status.Pass, "On", "Windows warns before running apps and files it doesn't recognise.");
    }

    // ---------- Updates and support ----------

    /// <summary>A Windows release and when it stops getting security updates (Home/Pro, Enterprise/Education).</summary>
    public sealed record Release(string Family, int Build, string Name, DateTime HomeEnd, DateTime EnterpriseEnd);

    private static DateTime D(string s) => DateTime.Parse(s, System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Microsoft's published end-of-servicing dates (26H2: expected, the usual 24/36 months).</summary>
    public static readonly Release[] Releases =
    [
        new("Windows 10", 10240, "1507", D("2017-05-09"), D("2017-05-09")),
        new("Windows 10", 10586, "1511", D("2017-10-10"), D("2018-04-10")),
        new("Windows 10", 14393, "1607", D("2018-04-10"), D("2019-04-09")),
        new("Windows 10", 15063, "1703", D("2018-10-09"), D("2019-10-08")),
        new("Windows 10", 16299, "1709", D("2019-04-09"), D("2020-10-13")),
        new("Windows 10", 17134, "1803", D("2019-11-12"), D("2021-05-11")),
        new("Windows 10", 17763, "1809", D("2020-11-10"), D("2021-05-11")),
        new("Windows 10", 18362, "1903", D("2020-12-08"), D("2020-12-08")),
        new("Windows 10", 18363, "1909", D("2021-05-11"), D("2022-05-10")),
        new("Windows 10", 19041, "2004", D("2021-12-14"), D("2021-12-14")),
        new("Windows 10", 19042, "20H2", D("2022-05-10"), D("2023-05-09")),
        new("Windows 10", 19043, "21H1", D("2022-12-13"), D("2022-12-13")),
        new("Windows 10", 19044, "21H2", D("2023-06-13"), D("2024-06-11")),
        new("Windows 10", 19045, "22H2", D("2025-10-14"), D("2025-10-14")),
        new("Windows 11", 22000, "21H2", D("2023-10-10"), D("2024-10-08")),
        new("Windows 11", 22621, "22H2", D("2024-10-08"), D("2025-10-14")),
        new("Windows 11", 22631, "23H2", D("2025-11-11"), D("2026-11-10")),
        new("Windows 11", 26100, "24H2", D("2026-10-13"), D("2027-10-12")),
        new("Windows 11", 26200, "25H2", D("2027-10-12"), D("2028-10-10")),
        new("Windows 11", 26300, "26H2", D("2028-10-10"), D("2029-10-09")),
        new("LTSC", 14393, "LTSB 2016", D("2026-10-13"), D("2026-10-13")),
        new("LTSC", 17763, "LTSC 2019", D("2029-01-09"), D("2029-01-09")),
        new("LTSC", 19044, "LTSC 2021", D("2027-01-12"), D("2027-01-12")),
        new("LTSC", 26100, "LTSC 2024", D("2029-10-09"), D("2029-10-09")),
        new("Windows Server", 14393, "2016", D("2027-01-12"), D("2027-01-12")),
        new("Windows Server", 17763, "2019", D("2029-01-09"), D("2029-01-09")),
        new("Windows Server", 20348, "2022", D("2031-10-14"), D("2031-10-14")),
        new("Windows Server", 26100, "2025", D("2034-10-10"), D("2034-10-10")),
    ];

    public static (string Family, Release? Release, bool Newer) FindRelease(WindowsInfo w)
    {
        var family = w.InstallationType.Contains("Server", StringComparison.OrdinalIgnoreCase) ? "Windows Server"
            : w.EditionId.Contains("EnterpriseS", StringComparison.OrdinalIgnoreCase) ? "LTSC"
            : w.Build >= 22000 ? "Windows 11" : "Windows 10";
        var rows = Releases.Where(x => x.Family == family).OrderBy(x => x.Build).ToList();
        var hit = rows.LastOrDefault(x => x.Build <= w.Build);
        var newer = rows.Count > 0 && w.Build > rows[^1].Build;
        return (family, hit, newer);
    }

    public static CheckResult Support(Facts f)
    {
        var r = New("support", Updates, "Windows version support", 3, "ms-settings:windowsupdate");
        if (f.Windows is not { } w) return r.Set(Status.Unknown, "Couldn't read", "Couldn't read which Windows this is.");
        var (family, rel, newer) = FindRelease(w);
        var shown = family is "LTSC" ? "Windows " + (w.Build >= 22000 ? "11" : "10") + " " + (rel?.Name ?? "LTSC") : family + " " + (string.IsNullOrEmpty(w.DisplayVersion) ? rel?.Name ?? "" : w.DisplayVersion);
        r.Details.Add($"{shown.Trim()}, {w.EditionId}, build {w.Build}.{w.Ubr}");
        if (newer)
            return r.Set(Status.Pass, $"{shown.Trim()} (build {w.Build})", $"Build {w.Build} is newer than any release this check knows about (a new release or an Insider build), so it's still supported.");
        if (rel is null)
            return r.Set(Status.Fail, $"Build {w.Build}", $"Build {w.Build} is older than any supported Windows release.", "Upgrade to a supported version of Windows.");
        var ent = w.EditionId.StartsWith("Enterprise", StringComparison.OrdinalIgnoreCase) || w.EditionId.StartsWith("Education", StringComparison.OrdinalIgnoreCase)
                  || w.EditionId.StartsWith("IoTEnterprise", StringComparison.OrdinalIgnoreCase);
        var end = ent ? rel.EnterpriseEnd : rel.HomeEnd;
        if (family == "LTSC" && w.EditionId.StartsWith("IoT", StringComparison.OrdinalIgnoreCase) && rel.Build is 19044 or 26100)
            end = rel.Build == 19044 ? D("2032-01-13") : D("2034-10-10");
        var name = family == "Windows Server" ? $"Windows Server {rel.Name}" : shown.Trim();
        var fix = family == "Windows 10" && rel.Build == 19045
            ? "Upgrade to Windows 11 if the PC can run it (Settings > Windows Update), or replace the PC."
            : "Settings > Windows Update: install the newest Windows version (the feature update).";
        if (end < f.Now)
            return r.Set(Status.Fail, $"{name}: support ended", $"{name} stopped getting security updates on {end:yyyy-MM-dd}" +
                (family == "Windows 10" && rel.Build == 19045 ? " (paid Extended Security Updates run longer on some PCs)." : "."), fix);
        if ((end - f.Now).TotalDays <= SupportWarnDays)
            return r.Set(Status.Warn, $"{name}: support ends {end:yyyy-MM-dd}", $"{name} stops getting security updates on {end:yyyy-MM-dd}, in {(int)Math.Ceiling((end - f.Now).TotalDays)} days.", fix);
        return r.Set(Status.Pass, $"{name}, supported until {end:yyyy-MM-dd}", $"{name} gets security updates until {end:yyyy-MM-dd}.");
    }

    public static CheckResult WindowsUpdate(Facts f)
    {
        var r = New("updates", Updates, "Windows Update", 3, "ms-settings:windowsupdate");
        const string fix = "Settings > Windows Update > Check for updates, and install what it finds.";
        if (f.UpdateServiceDisabled == true)
            return r.Set(Status.Fail, "Update service disabled", "The Windows Update service is disabled, so this PC gets no security fixes.", "Set the Windows Update service (wuauserv) back to Manual in Services, then check for updates.");
        if (f.LastUpdate is not { } at)
            return r.Set(Status.Warn, "No update on record", "There's no record of an installed update on this PC.", fix);
        var days = (f.Now - at).TotalDays;
        var value = $"Last update {Ago(at, f.Now)}";
        if (days > UpdateFailDays) return r.Set(Status.Fail, value, $"No update has installed for {(int)days} days, so this PC is missing months of security fixes.", fix);
        if (days > UpdateWarnDays) return r.Set(Status.Warn, value, $"No update has installed for {(int)days} days. Windows normally installs fixes every month.", fix);
        return r.Set(Status.Pass, value, $"The last update installed {at:yyyy-MM-dd} ({Ago(at, f.Now)}).");
    }

    public static CheckResult Restart(Facts f)
    {
        var r = New("restart", Updates, "Restart waiting", 1);
        if (f.PendingRestart is not { } why) return r.Set(Status.Unknown, "Couldn't read", "Couldn't tell whether a restart is waiting.");
        if (why.Count == 0) return r.Set(Status.Pass, "No", "Nothing is waiting for a restart.");
        return r.Set(Status.Warn, "Yes: " + Join(why), $"{Join(why)} {(why.Count == 1 ? "is" : "are")} waiting for a restart; until then some fixes aren't in effect.", "Save your work and restart the PC.");
    }

    public static string LicenseName(int s) => s switch
    {
        0 => "not activated", 1 => "activated", 2 or 3 => "grace period", 4 => "not genuine grace", 5 => "not activated", 6 => "extended grace", _ => "unknown",
    };

    public static CheckResult Activation(Facts f)
    {
        var r = New("activation", Updates, "Windows activation", 1, "ms-settings:activation");
        if (f.LicenseStatus is not { } s) return r.Set(Status.Unknown, "Couldn't read", "Couldn't read Windows' activation status.", "Settings > System > Activation.");
        return s == 1
            ? r.Set(Status.Pass, "Activated", "Windows is activated.")
            : r.Set(Status.Warn, char.ToUpperInvariant(LicenseName(s)[0]) + LicenseName(s)[1..], $"Windows is {LicenseName(s)}. Unactivated copies nag, lose settings, and can be a sign of a tampered install.", "Settings > System > Activation.");
    }

    /// <summary>
    /// Roughly which major version a browser should be on today: Chromium browsers (Chrome, Edge) and Firefox ship a new
    /// major version every 4 weeks. An estimate, so a browser only counts as out of date when it's well behind.
    /// </summary>
    public static int ExpectedMajor(string browser, DateTime now)
    {
        var (anchor, at) = browser == "Firefox" ? (133, D("2024-11-26")) : (131, D("2024-11-12"));
        return anchor + (int)Math.Floor((now - at).TotalDays / 28);
    }

    public static CheckResult Browsers(Facts f)
    {
        var r = New("browsers", Updates, "Browsers up to date", 2);
        if (f.Browsers is not { Count: > 0 } list) return r.Set(Status.Info, "None found", "No Chrome, Edge or Firefox was found.");
        var old = new List<string>();
        foreach (var b in list)
        {
            var major = int.TryParse(b.Version.Split('.')[0], out var m) ? m : 0;
            var behind = ExpectedMajor(b.Name, f.Now) - major;
            r.Details.Add($"{b.Name} {b.Version}" + (behind > BrowserBehind ? $" (about {behind} versions behind)" : ""));
            if (behind > BrowserBehind) old.Add($"{b.Name} {major}");
        }

        var value = Join(list.Select(b => $"{b.Name} {b.Version.Split('.')[0]}"));
        if (old.Count > 0)
            return r.Set(Status.Warn, "Out of date: " + Join(old), $"{Join(old)} {(old.Count == 1 ? "is" : "are")} several versions behind, so {(old.Count == 1 ? "it's" : "they're")} missing security fixes for websites that attack browsers.",
                "Open the browser's menu > Help > About to update it, then restart it. (Firefox ESR is supported for longer; ignore this if that's what you use.)");
        return r.Set(Status.Pass, value, "Every browser found is on a current version.");
    }

    // ---------- Accounts and sign-in ----------

    public static CheckResult Uac(Facts f)
    {
        var r = New("uac", Accounts, "User Account Control", 3);
        const string fix = "Start > type \"Change User Account Control settings\" > move the slider to the default (second from top), then restart.";
        if (f.EnableLua == 0)
            return r.Set(Status.Fail, "Off", "UAC is off, so every program runs with full administrator rights without asking.", fix);
        if (f.ConsentPromptAdmin == 0)
            return r.Set(Status.Warn, "Never notify", "UAC never asks, so programs you run as an administrator can change Windows without a prompt.", fix);
        if (f.ConsentPromptAdmin == 2) return r.Set(Status.Pass, "Always notify", "Windows asks before anything gets administrator rights, even Windows settings.");
        if (f.PromptOnSecureDesktop == 0)
            return r.Set(Status.Pass, "On (doesn't dim the desktop)", "Windows asks before programs get administrator rights. The prompt doesn't use the dimmed secure desktop, which is a little easier to fake.");
        return r.Set(Status.Pass, "On", "Windows asks before programs get administrator rights.");
    }

    public static CheckResult Admins(Facts f)
    {
        var r = New("admins", Accounts, "Administrators", 1, "ms-settings:otherusers");
        if (f.Admins is not { } list) return r.Set(Status.Unknown, "Couldn't read", "Couldn't list the members of the Administrators group.");
        r.Details.AddRange(list);
        var people = list.Count;
        const string fix = "Settings > Accounts > Other users: change anyone who doesn't need it to a Standard account. Use a standard account day to day if you can.";
        if (f.BuiltinAdminEnabled == true)
            return r.Set(Status.Warn, $"{people} (built-in Administrator on)", "The built-in Administrator account is turned on. It never gets a UAC prompt and is the first account attackers try.",
                "As administrator: net user Administrator /active:no (make sure another admin account works first).");
        if (people > MaxAdmins)
            return r.Set(Status.Warn, $"{people} accounts", $"{people} accounts can change anything on this PC. Every extra administrator is another way in.", fix);
        return r.Set(Status.Pass, people == 1 ? "1 account" : $"{people} accounts", $"These can change anything on this PC: {Join(list)}.");
    }

    public static CheckResult Guest(Facts f)
    {
        var r = New("guest", Accounts, "Guest account", 2);
        if (f.GuestEnabled is not { } on) return r.Set(Status.Unknown, "Couldn't read", "Couldn't read the Guest account.");
        return on
            ? r.Set(Status.Fail, "On", "The Guest account is on, so anyone can sign in to this PC without a password.", "As administrator: net user guest /active:no")
            : r.Set(Status.Pass, "Off", "The Guest account is turned off.");
    }

    public static CheckResult AutoLogon(Facts f)
    {
        var r = New("autologon", Accounts, "Automatic sign-in", 2);
        const string where = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        var on = f.AutoAdminLogon == "1";
        if (on && f.DefaultPasswordPresent)
            return r.Set(Status.Fail, "On, password stored", "Windows signs in by itself, and the password is stored in the registry in plain text (DefaultPassword), where programs can read it.",
                $"Delete the DefaultPassword value and set AutoAdminLogon to 0 under {where}. If you need automatic sign-in, Sysinternals Autologon stores the password encrypted.");
        if (on)
            return r.Set(Status.Warn, "On", "Windows signs in by itself at start-up, so anyone who switches the PC on gets in.", $"Set AutoAdminLogon to 0 under {where} (or untick it in netplwiz).");
        if (f.DefaultPasswordPresent)
            return r.Set(Status.Warn, "Off, but a password is stored", "Automatic sign-in is off, but an old password is still stored in the registry in plain text (DefaultPassword).", $"Delete the DefaultPassword value under {where}.");
        return r.Set(Status.Pass, "Off", "Windows asks for a sign-in at start-up.");
    }

    public static CheckResult Passwords(Facts f)
    {
        var r = New("passwords", Accounts, "Password policy", 1);
        if (f.Passwords is not { } p) return r.Set(Status.Unknown, "Couldn't read", "Couldn't read the password policy.");
        r.Details.Add($"Minimum length: {p.MinLength}");
        r.Details.Add("Maximum age: " + (p.MaxAgeDays < 0 ? "never expires" : p.MaxAgeDays + " days"));
        r.Details.Add($"History kept: {p.History}");
        r.Details.Add("Lockout: " + (p.LockoutThreshold == 0 ? "never" : $"after {p.LockoutThreshold} wrong tries"));
        var value = $"Min length {p.MinLength}, lockout " + (p.LockoutThreshold == 0 ? "never" : $"after {p.LockoutThreshold}");
        var problems = new List<string>();
        if (p.MinLength < MinPasswordLength) problems.Add(p.MinLength == 0 ? "local accounts may have no password at all" : $"local account passwords can be as short as {p.MinLength} characters");
        if (p.LockoutThreshold == 0) problems.Add("accounts never lock after wrong guesses");
        if (problems.Count > 0)
        {
            var text = string.Join("; ", problems);
            return r.Set(Status.Warn, value, char.ToUpperInvariant(text[0]) + text[1..] + ". (Microsoft accounts and Windows Hello PINs have their own rules.)",
                "As administrator: net accounts /minpwlen:8 /lockoutthreshold:10, or set them in Local Security Policy > Account Policies.");
        }

        return r.Set(Status.Pass, value, $"Local passwords need at least {p.MinLength} characters and accounts lock after {p.LockoutThreshold} wrong tries.");
    }

    // ---------- Device security ----------

    public static CheckResult BitLocker(Facts f)
    {
        var r = New("bitlocker", Device, "Drive encryption (BitLocker)", 2, "ms-settings:deviceencryption");
        if (f.BitLocker is not { Count: > 0 } drives)
        {
            if (!f.IsAdmin)
            {
                r.AdminNote = "BitLocker's status needs administrator rights.";
                return r.Set(Status.Admin, "Needs administrator", "BitLocker's status couldn't be read without administrator rights.");
            }

            return r.Set(Status.Unknown, "Couldn't read", "Couldn't read BitLocker's status.", "Control Panel > BitLocker Drive Encryption.");
        }

        if (!f.IsAdmin) r.AdminNote = "Read without administrator rights (from Explorer); the encryption method needs administrator.";
        foreach (var d in drives) r.Details.Add($"{d.Drive} {StateText(d.State)}{(d.IsSystem ? " (the Windows drive)" : "")}");
        var sys = drives.FirstOrDefault(d => d.IsSystem) ?? drives[0];
        var others = drives.Where(d => d != sys && d.State is "Off" or "Waiting").Select(d => d.Drive).ToList();
        var home = f.Windows?.EditionId.StartsWith("Core", StringComparison.OrdinalIgnoreCase) == true;
        var fix = home
            ? "Windows Home has no BitLocker: turn on Settings > Privacy & security > Device encryption if it's there. Save the recovery key somewhere safe first."
            : "Control Panel > BitLocker Drive Encryption > Turn on BitLocker (or Settings > Privacy & security > Device encryption). Save the recovery key somewhere safe first.";
        var also = others.Count > 0 ? $" Not encrypted: {Join(others)}." : "";
        switch (sys.State)
        {
            case "On" or "Locked":
                return r.Set(Status.Pass, others.Count > 0 ? $"On for {sys.Drive}; off for {Join(others)}" : $"On for {sys.Drive}", $"The Windows drive is encrypted, so its files can't be read if the PC is lost or stolen.{also}");
            case "Encrypting":
                return r.Set(Status.Pass, $"Encrypting {sys.Drive}", $"BitLocker is encrypting the Windows drive now.{also}");
            case "Suspended":
                return r.Set(Status.Warn, $"Suspended on {sys.Drive}", "BitLocker is paused on the Windows drive, so it isn't protected until it resumes (usually after the next restart).", "Restart the PC, or Control Panel > BitLocker Drive Encryption > Resume protection.");
            case "Decrypting":
                return r.Set(Status.Warn, $"Decrypting {sys.Drive}", "BitLocker is being turned off on the Windows drive.", fix);
            case "NotAvailable":
                return r.Set(Status.Warn, "Not available", home ? "This is Windows Home, which has no BitLocker, and Device encryption isn't available." : $"{sys.Drive} can't use BitLocker.", fix);
            default:
                return r.Set(Status.Warn, $"Off for {sys.Drive}", $"The Windows drive ({sys.Drive}) isn't encrypted. If the PC is lost or stolen, anyone can read its files by taking the drive out.", fix);
        }
    }

    public static string StateText(string s) => s switch
    {
        "On" => "encrypted", "Off" => "not encrypted", "Encrypting" => "encrypting", "Decrypting" => "decrypting", "Suspended" => "suspended",
        "Locked" => "encrypted (locked)", "Waiting" => "not encrypted (waiting to be turned on)", "NotAvailable" => "BitLocker not available", _ => s,
    };

    public static CheckResult SecureBoot(Facts f)
    {
        var r = New("secureboot", Device, "Secure Boot", 2);
        const string fix = "Turn Secure Boot on in the PC's UEFI/BIOS setup (usually under Boot or Security). Windows 11 expects it.";
        return f.SecureBoot switch
        {
            1 => r.Set(Status.Pass, "On", "The PC only starts a boot loader that's signed, which keeps boot-time malware (bootkits) out."),
            0 => r.Set(Status.Warn, "Off", "Secure Boot is off, so the PC would start a tampered boot loader (a bootkit) without complaint.", fix),
            _ => r.Set(Status.Warn, "Not supported (legacy BIOS)", "This PC starts in legacy BIOS mode, which has no Secure Boot.", "Switching to UEFI mode needs the drive converted to GPT first (mbr2gpt); only for the confident."),
        };
    }

    public static CheckResult Tpm(Facts f)
    {
        var r = New("tpm", Device, "TPM security chip", 2);
        if (f.Tpm is not { } t) return r.Set(Status.Unknown, "Couldn't read", "Couldn't find out whether this PC has a TPM.");
        const string fix = "Turn on the TPM (called TPM, fTPM or PTT) in the PC's UEFI/BIOS setup.";
        if (!t.Present) return r.Set(Status.Warn, "None found", "No TPM was found. BitLocker, Windows Hello and Windows 11 rely on it to keep keys safe.", fix);
        if (t.Version.StartsWith('1')) return r.Set(Status.Warn, $"TPM {t.Version}", "This is an old TPM 1.2. Windows 11 and the newest protections need TPM 2.0.", "Look for a firmware TPM 2.0 (fTPM/PTT) option in the UEFI/BIOS setup.");
        if (t.Ready == false) return r.Set(Status.Warn, $"TPM {t.Version}, not ready", "The TPM is there but not ready for use, so BitLocker and Windows Hello can't use it.", "Windows Security > Device security > Security processor details > Security processor troubleshooting.");
        if (t.Ready is null)
        {
            r.AdminNote = "Whether the TPM is ready needs administrator rights.";
            return r.Set(Status.Pass, $"TPM {t.Version}", $"A TPM {t.Version} security chip is present (whether it's ready needs administrator rights).");
        }

        return r.Set(Status.Pass, $"TPM {t.Version}, ready", $"A TPM {t.Version} security chip is present and ready.");
    }

    public static CheckResult MemoryIntegrity(Facts f)
    {
        var r = New("hvci", Device, "Core isolation (memory integrity)", 2, "ms-settings:windowsdefender");
        const string fix = "Windows Security > Device security > Core isolation details: turn Memory integrity on, then restart. It lists any old driver that blocks it.";
        if (f.DeviceGuardRunning is null && f.HvciRegistry is null) return r.Set(Status.Unknown, "Couldn't read", "Couldn't read Core isolation's settings.");
        if (f.DeviceGuardRunning?.Contains(2) == true) return r.Set(Status.Pass, "On", "Memory integrity is on, so malicious or vulnerable drivers can't get into the core of Windows.");
        if (f.DeviceGuardConfigured?.Contains(2) == true || f.HvciRegistry == 1)
            return r.Set(Status.Warn, "On, but not running", "Memory integrity is turned on but isn't running yet: it needs a restart, or a driver or setting is blocking it.", fix);
        return r.Set(Status.Warn, "Off", "Memory integrity is off. It stops malicious or vulnerable drivers getting into the core of Windows.", fix);
    }

    public static CheckResult Lsa(Facts f)
    {
        var r = New("lsa", Device, "LSA protection / Credential Guard", 1, "ms-settings:windowsdefender");
        var ppl = f.RunAsPpl is 1 or 2;
        var cg = f.DeviceGuardRunning?.Contains(1) == true;
        r.Details.Add("LSA protection: " + (ppl ? "on" : "off"));
        r.Details.Add("Credential Guard: " + (cg ? "running" : f.DeviceGuardRunning is null ? "unknown" : "not running"));
        if (ppl || cg)
            return r.Set(Status.Pass, ppl && cg ? "Both on" : ppl ? "LSA protection on" : "Credential Guard on", "Saved sign-in secrets are shielded from programs that try to read them out of memory.");
        return r.Set(Status.Warn, "Off", "LSA protection is off, so a program with admin rights can read saved sign-in secrets out of memory (how password-stealing tools work).",
            "Windows Security > Device security > Core isolation details: turn Local Security Authority protection on, then restart.");
    }

    // ---------- Network and sharing ----------

    public static CheckResult RemoteDesktop(Facts f)
    {
        var r = New("rdp", Network, "Remote Desktop", 2, "ms-settings:remotedesktop");
        if (f.RdpDeny is not { } deny) return r.Set(Status.Unknown, "Couldn't read", "Couldn't read whether Remote Desktop is on.");
        if (deny != 0) return r.Set(Status.Pass, "Off", "This PC doesn't accept Remote Desktop connections.");
        const string fix = "If you don't use it: Settings > System > Remote Desktop: Off.";
        if (f.RdpNla == 1)
            return r.Set(Status.Warn, "On (with NLA)", "This PC accepts Remote Desktop connections. Network Level Authentication is on, so callers must sign in before they get a session.", fix + " If you do, keep it behind a VPN rather than open to the internet.");
        return r.Set(Status.Fail, "On, without NLA", "This PC accepts Remote Desktop connections without Network Level Authentication, so anyone who can reach it gets the sign-in screen to attack.",
            fix + " If you need it: Settings > System > Remote Desktop > Advanced settings: require Network Level Authentication.");
    }

    public static CheckResult Smb1(Facts f)
    {
        var r = New("smb1", Network, "SMBv1 file sharing", 2);
        var on = f.Smb1Server == true || f.Smb1Feature == 1;
        if (!on && f.Smb1Server is null && !f.FeaturesRead) return r.Set(Status.Unknown, "Couldn't read", "Couldn't tell whether SMBv1 is installed.");
        if (on)
            return r.Set(Status.Warn, "On", "SMBv1 is an old file-sharing protocol with no defence against attacks like WannaCry.",
                "Control Panel > Programs > Turn Windows features on or off: untick SMB 1.0/CIFS File Sharing Support, then restart.");
        return r.Set(Status.Pass, "Off", "The old SMBv1 file-sharing protocol is off.");
    }

    public static CheckResult Ports(Facts f)
    {
        var r = New("ports", Network, "Open ports", 1);
        if (f.Ports is not { } ports) return r.Set(Status.Unknown, "Couldn't read", "Couldn't list the ports this PC listens on.");
        var unique = ports.GroupBy(p => p.Port).Select(g => g.First()).OrderBy(p => p.Port).ToList();
        foreach (var p in unique) r.Details.Add($"{p.Port}  {p.Process}" + (RiskyPorts.TryGetValue(p.Port, out var what) ? $"  ({what})" : ""));
        var risky = unique.Where(p => RiskyPorts.ContainsKey(p.Port)).Select(p => $"{RiskyPorts[p.Port]} {p.Port} ({p.Process})").ToList();
        if (risky.Count > 0)
            return r.Set(Status.Warn, $"{risky.Count} worth a look", $"Listening on every network connection: {Join(risky)}. The firewall decides who gets through, but each one is a way in that attackers look for.",
                "Stop or uninstall what you don't use. For the rest, make sure the firewall only lets in your own network.");
        return r.Set(Status.Pass, unique.Count == 1 ? "1 port, nothing risky" : $"{unique.Count} ports, nothing risky",
            unique.Count == 0 ? "Nothing listens on every network connection." : "None of the programs listening on every network connection are the remote-access or database kinds attackers look for first.");
    }

    public static CheckResult PowerShell2(Facts f)
    {
        var r = New("psv2", Network, "PowerShell 2.0", 1);
        if (f.PsV2 == 1)
            return r.Set(Status.Warn, "Installed", "PowerShell 2.0 skips modern script logging and antivirus scanning (AMSI), so attackers use it to slip past them.",
                "Control Panel > Programs > Turn Windows features on or off: untick Windows PowerShell 2.0.");
        if (f.PsV2 is null && !f.FeaturesRead) return r.Set(Status.Unknown, "Couldn't read", "Couldn't tell whether PowerShell 2.0 is installed.");
        return r.Set(Status.Pass, f.PsV2 is null or 3 ? "Not on this Windows" : "Off", "The old PowerShell 2.0 engine isn't available.");
    }

    public static CheckResult AutoPlay(Facts f)
    {
        var r = New("autoplay", Network, "AutoPlay", 1, "ms-settings:autoplay");
        if (f.NoDriveTypeAutoRun == 0xFF) return r.Set(Status.Pass, "Off (by policy)", "A policy turns AutoPlay off for every kind of drive.");
        if (f.DisableAutoplay == 1) return r.Set(Status.Pass, "Off", "Windows doesn't offer to run anything when a USB stick or disc goes in.");
        return r.Set(Status.Warn, "On", "AutoPlay offers to open or run things from USB sticks and discs as soon as they're plugged in, which is one click from running something bad.",
            "Settings > Bluetooth & devices > AutoPlay: turn off Use AutoPlay for all media and devices.");
    }
}
