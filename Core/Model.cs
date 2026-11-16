namespace pxdSecurityCheck.Core;

/// <summary>A check's verdict. Pass, Warn and Fail count toward the score; the others don't.</summary>
public enum Status
{
    Pass,
    Warn,
    Fail,
    /// <summary>Not applicable here (another antivirus is in charge, say).</summary>
    Info,
    /// <summary>Can't be read without administrator rights.</summary>
    Admin,
    /// <summary>Couldn't be read.</summary>
    Unknown,
}

/// <summary>One line of the report: what was checked, the verdict, why, and how to fix it.</summary>
public sealed class CheckResult
{
    public required string Id { get; init; }
    public required string Category { get; init; }
    public required string Title { get; init; }
    public int Weight { get; init; } = 1;
    public Status Status { get; set; } = Status.Unknown;
    /// <summary>The short answer ("On", "Off for Public", "Updated 2 days ago").</summary>
    public string Value { get; set; } = "";
    /// <summary>Plain-English reason for the verdict.</summary>
    public string Reason { get; set; } = "";
    /// <summary>How to fix it (empty when there's nothing to do).</summary>
    public string Fix { get; set; } = "";
    /// <summary>Extra lines: drives, threats, accounts, ports.</summary>
    public List<string> Details { get; } = [];
    /// <summary>The Settings page that fixes it (an ms-settings: URI), or null.</summary>
    public string? Setting { get; init; }
    /// <summary>Set when part of this check needs administrator rights and was read in a limited way.</summary>
    public string? AdminNote { get; set; }

    public bool Scored => Status is Status.Pass or Status.Warn or Status.Fail;

    public CheckResult Set(Status status, string value, string reason, string fix = "")
    {
        Status = status;
        Value = value;
        Reason = reason;
        Fix = status is Status.Pass or Status.Info ? "" : fix;
        return this;
    }
}

public sealed record SecProduct(string Name, uint State)
{
    public bool IsDefender => Name.Contains("Defender", StringComparison.OrdinalIgnoreCase);
    /// <summary>productState bits 12-15: 1 = on (0 off, 2 snoozed, 3 expired).</summary>
    public bool On => ((State >> 12) & 0xF) == 1;
    /// <summary>productState bits 4-7: 0 = definitions up to date.</summary>
    public bool Outdated => ((State >> 4) & 0xF) != 0;
    public string Display => IsDefender ? "Microsoft Defender" : Name;
}

public sealed class DefenderInfo
{
    public bool AntivirusEnabled { get; init; }
    public bool RealTime { get; init; }
    public bool Tamper { get; init; }
    public DateTime? SignaturesUpdated { get; init; }
    public DateTime? QuickScanEnd { get; init; }
    public DateTime? FullScanEnd { get; init; }
    public string RunningMode { get; init; } = "";
}

/// <summary>A Defender detection (MSFT_MpThreatDetection) with its threat's name (MSFT_MpThreat).</summary>
public sealed record ThreatInfo(string Name, DateTime When, int StatusId);

public sealed record WindowsInfo(int Build, int Ubr, string EditionId, string DisplayVersion, string ProductName, string InstallationType);

public sealed record BrowserInfo(string Name, string Version);

public sealed record PasswordPolicy(int MinLength, int MaxAgeDays, int History, int LockoutThreshold);

/// <summary>A fixed drive's BitLocker state: On, Off, Encrypting, Decrypting, Suspended, Locked, Waiting, NotAvailable.</summary>
public sealed record DriveCrypt(string Drive, bool IsSystem, string State);

public sealed record TpmInfo(bool Present, string Version, bool? Ready);

public sealed record ListenPort(int Port, string Process);

/// <summary>
/// Everything the checks look at, read once from the PC (Reader) or made up (self-test, screenshots). Null means
/// "couldn't be read". The rules (Rules.Evaluate) only ever look at this, so they can be tested on canned inputs.
/// </summary>
public sealed class Facts
{
    public DateTime Now { get; set; } = DateTime.Now;
    public bool IsAdmin { get; set; }
    public bool IsSystem { get; set; }
    public string Computer { get; set; } = "";
    public string SignedIn { get; set; } = "";

    public List<SecProduct>? Antivirus { get; set; }
    public List<SecProduct>? Firewalls { get; set; }
    public DefenderInfo? Defender { get; set; }
    public List<ThreatInfo>? Threats { get; set; }
    /// <summary>Domain, Private, Public → on.</summary>
    public List<(string Name, bool On)>? FirewallProfiles { get; set; }
    public string? SmartScreen { get; set; }
    public int? SmartScreenPolicy { get; set; }

    public WindowsInfo? Windows { get; set; }
    public DateTime? LastUpdate { get; set; }
    public bool? UpdateServiceDisabled { get; set; }
    public List<string>? PendingRestart { get; set; }
    public int? LicenseStatus { get; set; }
    public List<BrowserInfo>? Browsers { get; set; }

    public int? EnableLua { get; set; }
    public int? ConsentPromptAdmin { get; set; }
    public int? PromptOnSecureDesktop { get; set; }
    public List<string>? Admins { get; set; }
    public bool? BuiltinAdminEnabled { get; set; }
    public bool? GuestEnabled { get; set; }
    public string? AutoAdminLogon { get; set; }
    public bool DefaultPasswordPresent { get; set; }
    public PasswordPolicy? Passwords { get; set; }

    public List<DriveCrypt>? BitLocker { get; set; }
    /// <summary>1 on, 0 off, null = not UEFI (legacy BIOS) or not reported.</summary>
    public int? SecureBoot { get; set; }
    public TpmInfo? Tpm { get; set; }
    /// <summary>Win32_DeviceGuard SecurityServicesRunning / Configured: 1 = Credential Guard, 2 = memory integrity (HVCI).</summary>
    public int[]? DeviceGuardRunning { get; set; }
    public int[]? DeviceGuardConfigured { get; set; }
    public int? HvciRegistry { get; set; }
    public int? RunAsPpl { get; set; }

    public int? RdpDeny { get; set; }
    public int? RdpNla { get; set; }
    public bool? Smb1Server { get; set; }
    /// <summary>Win32_OptionalFeature InstallState of SMB1Protocol: 1 enabled, 2 disabled, 3 absent; null = not listed.</summary>
    public int? Smb1Feature { get; set; }
    public bool FeaturesRead { get; set; }
    public List<ListenPort>? Ports { get; set; }
    /// <summary>InstallState of MicrosoftWindowsPowerShellV2Root (null = not on this Windows).</summary>
    public int? PsV2 { get; set; }
    public int? DisableAutoplay { get; set; }
    public int? NoDriveTypeAutoRun { get; set; }

    /// <summary>What went wrong reading (for the self-test report).</summary>
    public List<string> Errors { get; } = [];
}

public sealed record Score(int Percent, int Pass, int Warn, int Fail, int Other)
{
    public string Grade => Percent >= 90 ? "Well protected" : Percent >= 75 ? "Mostly good" : Percent >= 50 ? "Needs attention" : "At risk";
}
