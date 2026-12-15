// pxd App Standard: the Send feedback window every Avalonia pxd app copies unchanged (namespace pxdStandard).
// - pxdFeedback.Show(owner, appName, icon, diagnostics): a small window to report a problem, ask a question or send an
//   idea. It goes to pxd support (pxdtek.com/api/support/tickets) with the app's name, version and OS,
//   and, when the person leaves it ticked, the app's own diagnostic text (they can read it first).
// - The answer is a ticket number and a link to the ticket's page, where they read answers and write back; both are
//   remembered in feedback.json in pxdChrome.DataDir (with a random install id that groups one install's tickets).
// - PXD_FEEDBACK_URL overrides where tickets go (tests). Needs pxdChrome.Configure first, and pxdStandard.cs.
// Canonical copy: lives in github.com/pxdtek/pxdToolkit docs/standard; apps copy it unchanged.

using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace pxdStandard;

public static class pxdFeedback
{
    public const string DefaultEndpoint = "https://pxdtek.com/api/support/tickets";
    public static string Endpoint => Environment.GetEnvironmentVariable("PXD_FEEDBACK_URL") is { Length: > 0 } u ? u : DefaultEndpoint;

    public static readonly (string Key, string Label)[] Kinds =
    [
        ("bug", "Something's not working"), ("idea", "An idea or feature request"), ("question", "A question"), ("other", "Something else"),
    ];

    public sealed record Request(string App, string AppVersion, string Os, string Kind, string Subject, string Message, string Name, string Email, string Diagnostics, string Install);
    public sealed record Sent(int Number, string Link);

    // ── what's remembered between runs ──

    public sealed class Saved
    {
        public string Install { get; set; } = "";
        public List<SavedTicket> Tickets { get; set; } = [];
    }

    public sealed class SavedTicket
    {
        public int Number { get; set; }
        public string Link { get; set; } = "";
        public string Subject { get; set; } = "";
        public DateTime Utc { get; set; }
    }

    private static string SavedFile => Path.Combine(pxdChrome.DataDir, "feedback.json");

    public static Saved Load()
    {
        try
        {
            if (File.Exists(SavedFile) && JsonSerializer.Deserialize<Saved>(File.ReadAllText(SavedFile)) is { } s) return s;
        }
        catch { /* damaged: start again */ }
        return new Saved();
    }

    private static void Save(Saved s)
    {
        try
        {
            Directory.CreateDirectory(pxdChrome.DataDir);
            File.WriteAllText(SavedFile, JsonSerializer.Serialize(s, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { /* not being able to remember a ticket mustn't lose it */ }
    }

    /// <summary>A random id for this install (made once): lets the developer see two tickets came from the same place.</summary>
    public static string InstallId()
    {
        var s = Load();
        if (s.Install.Length == 0)
        {
            s.Install = Guid.NewGuid().ToString("N")[..16];
            Save(s);
        }
        return s.Install;
    }

    // ── facts about this copy ──

    public static string AppVersion() => pxdUpdate.ThisVersion().ToString(3);

    /// <summary>"Windows 11 (10.0.26100) x64" or "CachyOS, Linux 6.12.4, Wayland, x64".</summary>
    public static string OsName()
    {
        var arch = RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant();
        if (OperatingSystem.IsWindows())
        {
            var v = Environment.OSVersion.Version;
            return $"Windows {(v.Build >= 22000 ? "11" : "10")} ({v.Major}.{v.Minor}.{v.Build}) {arch}";
        }
        if (OperatingSystem.IsLinux())
        {
            var distro = "Linux";
            try
            {
                distro = File.ReadLines("/etc/os-release").FirstOrDefault(l => l.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))?[12..].Trim('"') ?? distro;
            }
            catch { /* no os-release */ }
            var kernel = Environment.OSVersion.Version;
            var session = Environment.GetEnvironmentVariable("XDG_SESSION_TYPE") is { Length: > 0 } st ? $", {char.ToUpperInvariant(st[0])}{st[1..]}" : "";
            return $"{distro}, Linux {kernel.Major}.{kernel.Minor}.{kernel.Build}{session}, {arch}";
        }
        return $"{RuntimeInformation.OSDescription} {arch}";
    }

    /// <summary>The standard block every ticket's diagnostics start with, then the app's own text.</summary>
    public static string Diagnostics(string app, Func<string>? extra)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"App: {app} {AppVersion()}");
        sb.AppendLine($"OS: {OsName()}");
        sb.AppendLine($".NET: {RuntimeInformation.FrameworkDescription}");
        sb.AppendLine($"Started: {DateTime.Now - System.Diagnostics.Process.GetCurrentProcess().StartTime:d\\.hh\\:mm} ago");
        if (extra is not null)
        {
            sb.AppendLine();
            try { sb.AppendLine(extra()); }
            catch (Exception ex) { sb.AppendLine($"(the app's own diagnostics failed: {ex.Message})"); }
        }
        return sb.ToString();
    }

    // ── sending ──

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(25) };
    private sealed record Answer([property: JsonPropertyName("number")] int Number, [property: JsonPropertyName("link")] string? Link, [property: JsonPropertyName("error")] string? Error);

    /// <summary>Opens the ticket. Throws InvalidOperationException with a reason to show the person when it doesn't go.</summary>
    public static async Task<Sent> SendAsync(Request r, CancellationToken ct = default)
    {
        using var msg = new HttpRequestMessage(HttpMethod.Post, Endpoint)
        {
            Content = JsonContent.Create(new
            {
                app = r.App, appVersion = r.AppVersion, os = r.Os, kind = r.Kind, subject = r.Subject, message = r.Message,
                name = r.Name, email = r.Email, diagnostics = r.Diagnostics, install = r.Install,
            }),
        };
        // X-Pax: the site's guard for every change; X-Pxd-App: from an app, not the web form.
        msg.Headers.Add("X-Pax", "1");
        msg.Headers.Add("X-Pxd-App", "1");
        msg.Headers.UserAgent.ParseAdd($"pxdFeedback/1 ({r.App.Replace(' ', '-')}/{r.AppVersion})");
        HttpResponseMessage res;
        try { res = await Http.SendAsync(msg, ct); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new InvalidOperationException("Couldn't reach pxd support. Check your internet connection and try again.");
        }
        using (res)
        {
            Answer? a = null;
            try { a = await res.Content.ReadFromJsonAsync<Answer>(ct); } catch { /* not JSON */ }
            if (!res.IsSuccessStatusCode || a is null || a.Number <= 0)
                throw new InvalidOperationException(a?.Error ?? $"pxd support didn't take it ({(int)res.StatusCode}). Try again in a little while.");
            var link = a.Link ?? "";
            var saved = Load();
            saved.Tickets.Insert(0, new SavedTicket { Number = a.Number, Link = link, Subject = r.Subject.Length > 0 ? r.Subject : FirstLine(r.Message), Utc = DateTime.UtcNow });
            if (saved.Tickets.Count > 30) saved.Tickets.RemoveRange(30, saved.Tickets.Count - 30);
            Save(saved);
            return new Sent(a.Number, link);
        }
    }

    private static string FirstLine(string s)
    {
        var line = s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
        return line.Length > 80 ? line[..79] + "…" : line;
    }

    // ── the window ──

    private static readonly IBrush Muted = new SolidColorBrush(Color.Parse("#8A92A6"));
    private static readonly IBrush Bad = new SolidColorBrush(Color.Parse("#F2666A"));
    private static readonly IBrush Card = new SolidColorBrush(Color.Parse("#161922"));
    private static readonly IBrush Edge = new SolidColorBrush(Color.Parse("#272C39"));

    /// <summary>Shows the Send feedback window (on top of <paramref name="owner"/> when there is one).</summary>
    /// <param name="diagnostics">The app's own diagnostic text (settings, devices, recent errors), read only if they leave it ticked.</param>
    public static Window Show(Window? owner, string appName, IImage? icon, Func<string>? diagnostics = null, WindowIcon? windowIcon = null)
    {
        var w = Build(appName, icon, diagnostics, windowIcon);
        if (owner is { IsVisible: true }) w.Show(owner);
        else w.Show();
        w.Activate();
        return w;
    }

    public static Window Build(string appName, IImage? icon, Func<string>? diagnostics = null, WindowIcon? windowIcon = null)
    {
        var w = new Window
        {
            Title = $"Send feedback · {appName}", Width = 500, Height = 640, MinWidth = 420, MinHeight = 520,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
        };
        if (windowIcon is not null) w.Icon = windowIcon;
        var host = new ContentControl();
        w.Content = pxdChrome.Wrap(w, host, $"Send feedback · {appName}", icon, resizable: true);
        host.Content = Form(w, host, appName, diagnostics);
        return w;
    }

    private static TextBlock Label(string text) => new() { Text = text, FontSize = 12, FontWeight = FontWeight.SemiBold, Foreground = Muted, Margin = new Thickness(0, 6, 0, 0) };

    private static Control Form(Window w, ContentControl host, string appName, Func<string>? diagnostics)
    {
        var kind = new ComboBox { ItemsSource = Kinds.Select(k => k.Label).ToList(), SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch, MinHeight = 34 };
        var subject = new TextBox { MaxLength = 140, PlaceholderText = "A few words (optional)" };
        var message = new TextBox
        {
            AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MaxLength = 8000, Height = 150,
            PlaceholderText = "What happened, what you expected, and the steps to see it again",
        };
        var name = new TextBox { MaxLength = 100, PlaceholderText = "Optional" };
        var email = new TextBox { MaxLength = 200, PlaceholderText = "Optional, for answers" };
        var include = new CheckBox { Content = "Include diagnostic info (app version, system and settings)", IsChecked = true };
        var peek = new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap, FontFamily = new FontFamily("Consolas,Cascadia Mono,DejaVu Sans Mono,monospace"), FontSize = 11, Height = 140, IsVisible = false };
        var peekButton = new Button { Content = "See what's sent", Padding = new Thickness(10, 3), FontSize = 12, Background = Brushes.Transparent };
        peekButton.Click += (_, _) =>
        {
            peek.IsVisible = !peek.IsVisible;
            if (peek.IsVisible) peek.Text = Diagnostics(appName, diagnostics);
            peekButton.Content = peek.IsVisible ? "Hide" : "See what's sent";
        };
        var error = new TextBlock { Foreground = Bad, TextWrapping = TextWrapping.Wrap, IsVisible = false };
        var send = new Button { Content = "Send", MinWidth = 96, MinHeight = 34, HorizontalContentAlignment = HorizontalAlignment.Center, IsDefault = true };
        send.Classes.Add("accent");
        var cancel = new Button { Content = "Cancel", MinWidth = 86, MinHeight = 34, HorizontalContentAlignment = HorizontalAlignment.Center, IsCancel = true };
        cancel.Click += (_, _) => w.Close();

        var who = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), ColumnSpacing = 12 };
        var left = new StackPanel { Spacing = 4, Children = { Label("Your name"), name } };
        var right = new StackPanel { Spacing = 4, Children = { Label("Your email"), email } };
        Grid.SetColumn(right, 1);
        who.Children.Add(left);
        who.Children.Add(right);

        var panel = new StackPanel
        {
            Spacing = 4,
            Children =
            {
                new TextBlock { Text = "Report a problem, ask a question or suggest something. It goes straight to the developer, and you get a ticket to follow.", TextWrapping = TextWrapping.Wrap, Foreground = Muted, FontSize = 12.5 },
                Label("What's it about?"), kind,
                Label("Subject"), subject,
                Label("Message"), message,
                who,
                new Border { Height = 1, Background = Edge, Margin = new Thickness(0, 10, 0, 4) },
                new DockPanel { Children = { DockRight(peekButton), include } },
                peek,
                new TextBlock { Text = "Sent securely to pxd support. Your email is only used to answer you.", Foreground = Muted, FontSize = 11, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) },
                error,
            },
        };
        var earlier = Load().Tickets.Take(5).ToList();
        if (earlier.Count > 0)
        {
            var list = new WrapPanel { Orientation = Orientation.Horizontal };
            foreach (var t in earlier.Where(t => t.Link.Length > 0))
            {
                var b = new Button { Content = $"#{t.Number}", Padding = new Thickness(8, 2), FontSize = 12, Margin = new Thickness(0, 0, 6, 4), Background = Brushes.Transparent };
                ToolTip.SetTip(b, t.Subject);
                b.Click += (_, _) => OpenLink(w, t.Link);
                list.Children.Add(b);
            }
            panel.Children.Add(new StackPanel { Spacing = 2, Margin = new Thickness(0, 6, 0, 0), Children = { new TextBlock { Text = "Your earlier tickets", FontSize = 11, Foreground = Muted }, list } });
        }

        send.Click += async (_, _) =>
        {
            error.IsVisible = false;
            var text = message.Text?.Trim() ?? "";
            if (text.Length < 5)
            {
                ShowError(error, "Please say a little about what happened or what you'd like.");
                message.Focus();
                return;
            }
            send.IsEnabled = false;
            send.Content = "Sending…";
            try
            {
                var r = new Request(appName, AppVersion(), OsName(), Kinds[Math.Max(0, kind.SelectedIndex)].Key, subject.Text?.Trim() ?? "", text,
                    name.Text?.Trim() ?? "", email.Text?.Trim() ?? "", include.IsChecked == true ? Diagnostics(appName, diagnostics) : "", InstallId());
                var sent = await SendAsync(r);
                host.Content = Thanks(w, sent, r.Email.Length > 0);
            }
            catch (InvalidOperationException ex)
            {
                ShowError(error, ex.Message);
                send.IsEnabled = true;
                send.Content = "Send";
            }
        };

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0), Children = { cancel, send } };
        var root = new DockPanel { Margin = new Thickness(20, 14, 20, 16) };
        DockPanel.SetDock(buttons, Dock.Bottom);
        root.Children.Add(buttons);
        root.Children.Add(new ScrollViewer { Content = new Border { Padding = new Thickness(0, 0, 12, 0), Child = panel } });
        w.Opened += (_, _) => message.Focus();
        return root;
    }

    private static Control DockRight(Control c)
    {
        DockPanel.SetDock(c, Dock.Right);
        return c;
    }

    private static void ShowError(TextBlock error, string text)
    {
        error.Text = text;
        error.IsVisible = true;
    }

    private static Control Thanks(Window w, Sent sent, bool emailed)
    {
        var link = new TextBox { Text = sent.Link, IsReadOnly = true, FontSize = 12 };
        var open = new Button { Content = "Open my ticket", MinHeight = 34, IsDefault = true };
        open.Classes.Add("accent");
        open.Click += (_, _) => OpenLink(w, sent.Link);
        var close = new Button { Content = "Close", MinHeight = 34, MinWidth = 86, HorizontalContentAlignment = HorizontalAlignment.Center, IsCancel = true };
        close.Click += (_, _) => w.Close();
        return new Border
        {
            Margin = new Thickness(20), Padding = new Thickness(22), CornerRadius = new CornerRadius(12), Background = Card, BorderBrush = Edge, BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    new TextBlock { Text = "Thanks, it's sent", FontSize = 18, FontWeight = FontWeight.SemiBold, HorizontalAlignment = HorizontalAlignment.Center },
                    new TextBlock { Text = $"#{sent.Number}", FontSize = 34, FontWeight = FontWeight.Bold, Foreground = new SolidColorBrush(Color.Parse("#19F58C")), HorizontalAlignment = HorizontalAlignment.Center },
                    new TextBlock
                    {
                        Text = emailed ? "You'll get an email when there's an answer. You can also read and add to your ticket on its page:" : "Answers appear on your ticket's page. Keep the link; this app remembers it too.",
                        TextWrapping = TextWrapping.Wrap, Foreground = Muted, TextAlignment = TextAlignment.Center,
                    },
                    link,
                    new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Center, Children = { open, close } },
                },
            },
        };
    }

    private static async void OpenLink(Window w, string link)
    {
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http")) return;
        try { await w.Launcher.LaunchUriAsync(uri); }
        catch { /* no browser: the link is on screen to copy */ }
    }
}
