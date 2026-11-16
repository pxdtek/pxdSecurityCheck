using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace pxdSecurityCheck.Core;

/// <summary>
/// Reads the facts from this PC. Read only: nothing here changes a setting. Each source is read on its own (in
/// parallel) and a source that fails just leaves its facts null ("couldn't read"). Mirrors the PowerShell edition and
/// pxd Report (same WMI classes, registry values and event IDs) so all three agree.
/// </summary>
public static class Reader
{
    public static bool IsElevated { get; } = CheckElevated();

    private static bool CheckElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static async Task<Facts> ReadAsync()
    {
        var f = new Facts { IsAdmin = IsElevated, Computer = Environment.MachineName };
        using (var me = WindowsIdentity.GetCurrent()) f.IsSystem = me.User?.Value == "S-1-5-18";
        void Run(string name, Action a)
        {
            try { a(); }
            catch (Exception ex) { lock (f.Errors) f.Errors.Add($"{name}: {ex.GetType().Name}: {ex.Message.Trim()}"); }
        }

        Task T(string name, Action a) => Task.Run(() => Run(name, a));
        string? userHive = null;
        await Task.WhenAll(
            T("user", () => (f.SignedIn, userHive) = SignedInUser(f.IsSystem)),
            T("antivirus", () => f.Antivirus = Products("AntiVirusProduct")),
            T("firewall products", () => f.Firewalls = Products("FirewallProduct")),
            T("defender", () => ReadDefender(f)),
            T("threats", () => f.Threats = ReadThreats()),
            T("firewall", () => f.FirewallProfiles = ReadFirewall()),
            T("windows", () => f.Windows = ReadWindows()),
            T("updates", () => ReadUpdates(f)),
            T("activation", () => f.LicenseStatus = ReadLicense()),
            T("accounts", () => ReadAccounts(f)),
            T("admins", () => f.Admins = ReadAdmins()),
            T("passwords", () => f.Passwords = ReadPasswordPolicy()),
            T("bitlocker", () => f.BitLocker = ReadBitLocker(f.IsAdmin)),
            T("tpm", () => f.Tpm = ReadTpm(f.IsAdmin)),
            T("device guard", () => ReadDeviceGuard(f)),
            T("features", () => ReadFeatures(f)),
            T("smb", () => f.Smb1Server = ReadSmbServer()),
            T("ports", () => f.Ports = ReadPorts()),
            T("registry", () => ReadRegistry(f)));
        Run("browsers", () => f.Browsers = ReadBrowsers(userHive, f.IsSystem));
        Run("autoplay", () => ReadAutoplay(f, userHive));
        f.Now = DateTime.Now;
        return f;
    }

    // ---------- helpers ----------

    private static List<ManagementBaseObject> Wmi(string scope, string query)
    {
        using var s = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query), new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(20), ReturnImmediately = false });
        return s.Get().Cast<ManagementBaseObject>().ToList();
    }

    private static DateTime? CimDate(object? v)
    {
        if (v is not string s || s.Length < 14 || s.StartsWith("16010101")) return null;
        try { return ManagementDateTimeConverter.ToDateTime(s); } catch { return null; }
    }

    private static object? Reg(RegistryKey root, string path, string name)
    {
        using var k = root.OpenSubKey(path);
        return k?.GetValue(name);
    }

    private static object? Lm(string path, string name) => Reg(Registry.LocalMachine, path, name);

    private static int? Int(object? v) => v switch
    {
        int i => i,
        long l => (int)l,
        string s when int.TryParse(s, out var i) => i,
        _ => null,
    };

    /// <summary>
    /// Who is signed in and their registry hive. Run as SYSTEM (a remote tool), HKCU is SYSTEM's own, so the signed-in
    /// user's hive is under HKEY_USERS\SID (the same as pxd Report).
    /// </summary>
    private static (string User, string? Hive) SignedInUser(bool isSystem)
    {
        var user = "";
        try { user = Wmi(@"root\cimv2", "SELECT UserName FROM Win32_ComputerSystem").FirstOrDefault()?["UserName"] as string ?? ""; } catch { }
        if (!isSystem) return (user.Length > 0 ? user : Environment.UserDomainName + "\\" + Environment.UserName, null);
        if (user.Length == 0)
        {
            try
            {
                foreach (ManagementObject p in Wmi(@"root\cimv2", "SELECT * FROM Win32_Process WHERE Name='explorer.exe'"))
                {
                    var o = p.InvokeMethod("GetOwner", null, null);
                    if (o?["User"] is string u && u.Length > 0) { user = $"{o["Domain"]}\\{u}"; break; }
                }
            }
            catch { }
        }

        if (user.Length == 0) return ("", null);
        try
        {
            var sid = new NTAccount(user).Translate(typeof(SecurityIdentifier)).Value;
            using var k = Registry.Users.OpenSubKey(sid);
            return (user, k is null ? null : sid);
        }
        catch
        {
            return (user, null);
        }
    }

    /// <summary>HKCU, or the signed-in user's hive when running as SYSTEM (null: nobody signed in).</summary>
    private static RegistryKey? UserRoot(string? hive, bool isSystem) => !isSystem ? Registry.CurrentUser : hive is null ? null : Registry.Users.OpenSubKey(hive);

    // ---------- protection ----------

    private static List<SecProduct> Products(string cls) =>
        Wmi(@"root\SecurityCenter2", $"SELECT displayName, productState FROM {cls}")
            .Select(o => new SecProduct(o["displayName"] as string ?? "?", Convert.ToUInt32(o["productState"] ?? 0u))).ToList();

    private static void ReadDefender(Facts f)
    {
        var o = Wmi(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus").FirstOrDefault();
        if (o is null) return;
        f.Defender = new DefenderInfo
        {
            AntivirusEnabled = o["AntivirusEnabled"] as bool? ?? false,
            RealTime = o["RealTimeProtectionEnabled"] as bool? ?? false,
            Tamper = o["IsTamperProtected"] as bool? ?? false,
            SignaturesUpdated = CimDate(o["AntivirusSignatureLastUpdated"]),
            QuickScanEnd = CimDate(o["QuickScanEndTime"]),
            FullScanEnd = CimDate(o["FullScanEndTime"]),
            RunningMode = o["AMRunningMode"] as string ?? "",
        };
    }

    private static List<ThreatInfo> ReadThreats()
    {
        const string ns = @"root\Microsoft\Windows\Defender";
        var names = new Dictionary<long, string>();
        foreach (var t in Wmi(ns, "SELECT ThreatID, ThreatName FROM MSFT_MpThreat"))
            names[Convert.ToInt64(t["ThreatID"])] = t["ThreatName"] as string ?? "";
        var list = new List<ThreatInfo>();
        foreach (var d in Wmi(ns, "SELECT ThreatID, InitialDetectionTime, ThreatStatusID FROM MSFT_MpThreatDetection"))
        {
            var id = Convert.ToInt64(d["ThreatID"]);
            var when = CimDate(d["InitialDetectionTime"]);
            if (when is null) continue;
            list.Add(new ThreatInfo(names.TryGetValue(id, out var n) && n.Length > 0 ? n : $"Threat {id}", when.Value, Convert.ToInt32(d["ThreatStatusID"] ?? 0)));
        }

        return list;
    }

    private static List<(string, bool)> ReadFirewall()
    {
        // Enabled is a GpoBoolean: 0 False, 1 True, 2 NotConfigured (which means on), as Get-NetFirewallProfile reads it.
        var order = new[] { "Domain", "Private", "Public" };
        return Wmi(@"root\StandardCimv2", "SELECT Name, Enabled FROM MSFT_NetFirewallProfile")
            .Select(o => (Name: o["Name"] as string ?? "?", On: Convert.ToInt32(o["Enabled"] ?? 1) != 0))
            .OrderBy(p => Array.IndexOf(order, p.Name)).ToList();
    }

    // ---------- updates and support ----------

    private static WindowsInfo ReadWindows()
    {
        const string cv = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        return new WindowsInfo(Int(Lm(cv, "CurrentBuildNumber")) ?? Environment.OSVersion.Version.Build, Int(Lm(cv, "UBR")) ?? 0, Lm(cv, "EditionID") as string ?? "",
            Lm(cv, "DisplayVersion") as string ?? Lm(cv, "ReleaseId") as string ?? "", Lm(cv, "ProductName") as string ?? "", Lm(cv, "InstallationType") as string ?? "");
    }

    private static void ReadUpdates(Facts f)
    {
        f.UpdateServiceDisabled = Int(Lm(@"SYSTEM\CurrentControlSet\Services\wuauserv", "Start")) == 4;
        // Event 19 of the Windows Update client: an update installed (as pxd Report reads it).
        try
        {
            var q = new EventLogQuery("System", PathType.LogName, "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19)]]") { ReverseDirection = true };
            using var r = new EventLogReader(q);
            using var e = r.ReadEvent();
            f.LastUpdate = e?.TimeCreated;
        }
        catch { }

        if (f.LastUpdate is null)
        {
            // No event (log cleared): the newest hotfix's install date.
            foreach (var h in Wmi(@"root\cimv2", "SELECT InstalledOn FROM Win32_QuickFixEngineering"))
                if (DateTime.TryParse(h["InstalledOn"] as string, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) && (f.LastUpdate is null || d > f.LastUpdate))
                    f.LastUpdate = d;
        }
    }

    private static int? ReadLicense() =>
        Wmi(@"root\cimv2", "SELECT LicenseStatus FROM SoftwareLicensingProduct WHERE ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL")
            .Select(o => (int?)Convert.ToInt32(o["LicenseStatus"])).FirstOrDefault();

    private static List<BrowserInfo> ReadBrowsers(string? userHive, bool isSystem)
    {
        var list = new List<BrowserInfo>();
        using var user = UserRoot(userHive, isSystem);
        foreach (var (exe, name) in new[] { ("chrome.exe", "Chrome"), ("msedge.exe", "Edge"), ("firefox.exe", "Firefox") })
        {
            const string ap = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\";
            var path = Reg(Registry.LocalMachine, ap + exe, "") as string;
            if (string.IsNullOrWhiteSpace(path) && user is not null) path = Reg(user, ap + exe, "") as string;
            path = path?.Trim().Trim('"');
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
            var v = FileVersionInfo.GetVersionInfo(path).ProductVersion?.Trim();
            if (!string.IsNullOrEmpty(v)) list.Add(new BrowserInfo(name, v.Split(' ')[0]));
        }

        return list;
    }

    // ---------- accounts ----------

    private static void ReadRegistry(Facts f)
    {
        const string sys = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        f.EnableLua = Int(Lm(sys, "EnableLUA"));
        f.ConsentPromptAdmin = Int(Lm(sys, "ConsentPromptBehaviorAdmin"));
        f.PromptOnSecureDesktop = Int(Lm(sys, "PromptOnSecureDesktop"));

        const string wl = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        f.AutoAdminLogon = Lm(wl, "AutoAdminLogon")?.ToString();
        // Only whether the value exists: the password itself is never read.
        using (var k = Registry.LocalMachine.OpenSubKey(wl))
            f.DefaultPasswordPresent = k?.GetValueNames().Contains("DefaultPassword", StringComparer.OrdinalIgnoreCase) == true;

        f.SmartScreen = Lm(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled") as string;
        f.SmartScreenPolicy = Int(Lm(@"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen"));

        var why = new List<string>();
        using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) if (k is not null) why.Add("Windows components");
        using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) if (k is not null) why.Add("Windows Update");
        f.PendingRestart = why;

        f.SecureBoot = Int(Lm(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"));
        f.HvciRegistry = Int(Lm(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled"));
        f.RunAsPpl = Int(Lm(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"));

        // Remote Desktop: a policy wins over the normal setting.
        const string pol = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
        f.RdpDeny = Int(Lm(pol, "fDenyTSConnections")) ?? Int(Lm(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"));
        f.RdpNla = Int(Lm(pol, "UserAuthentication")) ?? Int(Lm(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"));
        f.NoDriveTypeAutoRun = Int(Lm(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun"));
    }

    private static void ReadAutoplay(Facts f, string? userHive)
    {
        using var user = UserRoot(userHive, f.IsSystem);
        if (user is null) return;
        f.DisableAutoplay = Int(Reg(user, @"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers", "DisableAutoplay"));
        f.NoDriveTypeAutoRun ??= Int(Reg(user, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun"));
    }

    private static void ReadAccounts(Facts f)
    {
        // Local accounts by well-known RID: 500 the built-in Administrator, 501 Guest.
        foreach (var u in Wmi(@"root\cimv2", "SELECT SID, Disabled FROM Win32_UserAccount WHERE LocalAccount=True"))
        {
            var sid = u["SID"] as string ?? "";
            var disabled = u["Disabled"] as bool? ?? true;
            if (sid.EndsWith("-500")) f.BuiltinAdminEnabled = !disabled;
            else if (sid.EndsWith("-501")) f.GuestEnabled = !disabled;
        }
    }

    private static List<string> ReadAdmins()
    {
        var group = new SecurityIdentifier("S-1-5-32-544").Translate(typeof(NTAccount)).Value.Split('\\')[^1];
        var list = new List<string>();
        int rc;
        IntPtr buf;
        nint resume = 0;
        do
        {
            rc = NetLocalGroupGetMembers(null, group, 3, out buf, -1, out var read, out _, ref resume);
            if (rc != 0 && rc != 234) throw new System.ComponentModel.Win32Exception(rc);
            try
            {
                for (var i = 0; i < read; i++)
                {
                    var p = Marshal.ReadIntPtr(buf, i * IntPtr.Size);
                    var name = Marshal.PtrToStringUni(p) ?? "";
                    // Local accounts as just their name; others keep their domain (AzureAD\..., DOMAIN\...).
                    var parts = name.Split('\\');
                    list.Add(parts.Length == 2 && parts[0].Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase) ? parts[1] : name);
                }
            }
            finally
            {
                if (buf != IntPtr.Zero) NetApiBufferFree(buf);
            }
        } while (rc == 234);

        return list;
    }

    private static PasswordPolicy ReadPasswordPolicy()
    {
        var rc = NetUserModalsGet(null, 0, out var b0);
        if (rc != 0) throw new System.ComponentModel.Win32Exception(rc);
        int minLen, maxAge, hist;
        try
        {
            minLen = Marshal.ReadInt32(b0, 0);
            var maxAgeSec = unchecked((uint)Marshal.ReadInt32(b0, 4));
            maxAge = maxAgeSec == 0xFFFFFFFF ? -1 : (int)(maxAgeSec / 86400);
            hist = Marshal.ReadInt32(b0, 16);
        }
        finally
        {
            NetApiBufferFree(b0);
        }

        rc = NetUserModalsGet(null, 3, out var b3);
        if (rc != 0) throw new System.ComponentModel.Win32Exception(rc);
        int threshold;
        try { threshold = Marshal.ReadInt32(b3, 8); }
        finally { NetApiBufferFree(b3); }
        return new PasswordPolicy(minLen, maxAge, hist, threshold);
    }

    // ---------- device security ----------

    private static List<DriveCrypt> ReadBitLocker(bool admin)
    {
        var sysDrive = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\').ToUpperInvariant();
        var fixedDrives = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed).Select(d => d.Name.TrimEnd('\\').ToUpperInvariant()).ToList();
        var list = new List<DriveCrypt>();
        if (admin)
        {
            // As administrator: the BitLocker WMI class (what Get-BitLockerVolume reads).
            foreach (var v in Wmi(@"root\CIMV2\Security\MicrosoftVolumeEncryption", "SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume"))
            {
                var letter = (v["DriveLetter"] as string ?? "").ToUpperInvariant();
                if (letter.Length == 0 || !fixedDrives.Contains(letter)) continue;
                var prot = Convert.ToInt32(v["ProtectionStatus"] ?? 0);
                var conv = Convert.ToInt32(v["ConversionStatus"] ?? 0);
                var state = conv switch
                {
                    2 or 4 => "Encrypting",
                    3 or 5 => "Decrypting",
                    1 => prot == 1 ? "On" : prot == 2 ? "Locked" : "Suspended",
                    _ => "Off",
                };
                list.Add(new DriveCrypt(letter, letter == sysDrive, state));
            }

            if (list.Count > 0) return list.OrderBy(d => d.Drive).ToList();
        }

        // Without administrator: Explorer's System.Volume.BitLockerProtection property, read on an STA thread.
        Exception? error = null;
        var t = new Thread(() =>
        {
            try
            {
                var type = Type.GetTypeFromProgID("Shell.Application") ?? throw new InvalidOperationException("No Shell.Application");
                var shell = Activator.CreateInstance(type)!;
                foreach (var d in fixedDrives)
                {
                    var folder = type.InvokeMember("NameSpace", System.Reflection.BindingFlags.InvokeMethod, null, shell, [d + "\\"]);
                    if (folder is null) continue;
                    var self = folder.GetType().InvokeMember("Self", System.Reflection.BindingFlags.GetProperty, null, folder, null)!;
                    var value = self.GetType().InvokeMember("ExtendedProperty", System.Reflection.BindingFlags.InvokeMethod, null, self, ["System.Volume.BitLockerProtection"]);
                    list.Add(new DriveCrypt(d, d == sysDrive, ShellState(Int(value is null ? null : Convert.ToInt32(value)))));
                }
            }
            catch (Exception ex)
            {
                error = ex;
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
        t.Join(TimeSpan.FromSeconds(20));
        if (error is not null && list.Count == 0) throw error;
        return list.OrderBy(d => d.Drive).ToList();
    }

    /// <summary>System.Volume.BitLockerProtection: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 on (locked), 8 waiting to be turned on.</summary>
    public static string ShellState(int? v) => v switch
    {
        1 => "On", 2 => "Off", 3 => "Encrypting", 4 => "Decrypting", 5 => "Suspended", 6 => "Locked", 8 => "Waiting", _ => "NotAvailable",
    };

    private static TpmInfo ReadTpm(bool admin)
    {
        // Anyone can see the TPM device (ACPI\MSFT0101 is a TPM 2.0); whether it's ready needs administrator.
        var dev = Wmi(@"root\cimv2", "SELECT Name, PNPDeviceID FROM Win32_PnPEntity WHERE Service='TPM'").FirstOrDefault();
        if (dev is null && !admin) return new TpmInfo(false, "", null);
        var version = dev is null ? "" : (dev["PNPDeviceID"] as string ?? "").Contains("MSFT0101", StringComparison.OrdinalIgnoreCase) || (dev["Name"] as string ?? "").Contains("2.0") ? "2.0" : "1.2";
        bool? ready = null;
        if (admin)
        {
            foreach (ManagementObject t in Wmi(@"root\cimv2\security\microsofttpm", "SELECT * FROM Win32_Tpm"))
            {
                var spec = (t["SpecVersion"] as string ?? "").Split(',')[0].Trim();
                if (spec.Length > 0) version = spec.StartsWith('2') ? "2.0" : spec;
                try { ready = t.InvokeMethod("IsReady", null, null)?["IsReady"] as bool?; } catch { }
                return new TpmInfo(true, version.Length > 0 ? version : "2.0", ready);
            }

            if (dev is null) return new TpmInfo(false, "", null);
        }

        return new TpmInfo(true, version, ready);
    }

    private static void ReadDeviceGuard(Facts f)
    {
        var o = Wmi(@"root\Microsoft\Windows\DeviceGuard", "SELECT SecurityServicesRunning, SecurityServicesConfigured FROM Win32_DeviceGuard").FirstOrDefault();
        if (o is null) return;
        static int[] Ints(object? v) => v is Array a ? a.Cast<object>().Select(Convert.ToInt32).ToArray() : [];
        f.DeviceGuardRunning = Ints(o["SecurityServicesRunning"]);
        f.DeviceGuardConfigured = Ints(o["SecurityServicesConfigured"]);
    }

    private static void ReadFeatures(Facts f)
    {
        foreach (var o in Wmi(@"root\cimv2", "SELECT Name, InstallState FROM Win32_OptionalFeature WHERE Name='SMB1Protocol' OR Name='MicrosoftWindowsPowerShellV2Root'"))
        {
            var state = Convert.ToInt32(o["InstallState"] ?? 0);
            if ((o["Name"] as string) == "SMB1Protocol") f.Smb1Feature = state;
            else f.PsV2 = state;
        }

        f.FeaturesRead = true;
    }

    private static bool? ReadSmbServer()
    {
        // Answers only as administrator; the optional feature decides otherwise.
        var o = Wmi(@"root\Microsoft\Windows\SMB", "SELECT EnableSMB1Protocol FROM MSFT_SmbServerConfiguration").FirstOrDefault();
        return o?["EnableSMB1Protocol"] as bool?;
    }

    // ---------- network ----------

    private static List<ListenPort> ReadPorts()
    {
        var list = new List<ListenPort>();
        var names = new Dictionary<int, string>();
        string Name(int pid)
        {
            if (names.TryGetValue(pid, out var n)) return n;
            try { n = pid == 4 ? "System" : Process.GetProcessById(pid).ProcessName; } catch { n = $"process {pid}"; }
            return names[pid] = n;
        }

        foreach (var (family, rowSize) in new[] { (2, 24), (23, 56) })
        {
            var size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 3, 0);
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(buf, ref size, false, family, 3, 0) != 0) continue;
                var count = Marshal.ReadInt32(buf);
                for (var i = 0; i < count; i++)
                {
                    var row = buf + 4 + i * rowSize;
                    bool any;
                    int portRaw, pid;
                    if (family == 2)
                    {
                        any = Marshal.ReadInt32(row, 4) == 0;
                        portRaw = Marshal.ReadInt32(row, 8);
                        pid = Marshal.ReadInt32(row, 20);
                    }
                    else
                    {
                        any = Enumerable.Range(0, 16).All(b => Marshal.ReadByte(row, b) == 0);
                        portRaw = Marshal.ReadInt32(row, 20);
                        pid = Marshal.ReadInt32(row, 52);
                    }

                    if (!any) continue;
                    var port = ((portRaw & 0xFF) << 8) | ((portRaw >> 8) & 0xFF);
                    list.Add(new ListenPort(port, Name(pid)));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        return list;
    }

    // ---------- native ----------

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetLocalGroupGetMembers(string? server, string group, int level, out IntPtr buf, int prefMax, out int read, out int total, ref nint resume);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserModalsGet(string? server, int level, out IntPtr buf);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buf);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
}
