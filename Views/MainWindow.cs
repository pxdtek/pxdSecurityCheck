using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using pxdSecurityCheck.Core;

namespace pxdSecurityCheck.Views;

/// <summary>
/// The whole app on one page: the score ring and counts, then every check grouped by category, each with its
/// Pass / Warn / Fail, the plain-English reason, how to fix it and (where there is one) a button that opens the right
/// Settings page. Nothing here changes a setting. Built in code, pxd neon theme.
/// </summary>
public sealed class MainWindow : Window
{
    internal static IBrush Brush(string c) => new SolidColorBrush(Color.Parse(c));
    internal static readonly IBrush Muted = Brush("#8A92A6");
    internal static readonly IBrush TextB = Brush("#E8EAF0");
    internal static readonly FontFamily Mono = new("Cascadia Mono, Consolas, monospace");

    /// <summary>Opens a Settings page. The self-test swaps it for a recorder, so nothing ever opens during a test.</summary>
    public static Action<string> OpenSetting { get; set; } = uri =>
    {
        if (!uri.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase)) return;
        try { Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true })?.Dispose(); } catch { }
    };

    /// <summary>Asks for administrator rights; the self-test swaps it out.</summary>
    public static Func<string?> Elevate { get; set; } = Program.RestartElevated;

    private readonly Border _notice = new() { Classes = { "notice" }, IsVisible = false, Margin = new Thickness(0, 0, 0, 12) };
    private readonly TextBlock _noticeText = new() { TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
    private readonly Button _noticeAction = new() { Classes = { "primary" }, MinHeight = 28, Padding = new Thickness(12, 2), Margin = new Thickness(8, 0, 0, 0), IsVisible = false };
    private Action? _noticeDo;
    private readonly TextBlock _status = new() { Classes = { "muted" }, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly ProgressBar _progress = new() { Width = 200, IsIndeterminate = true, IsVisible = false, VerticalAlignment = VerticalAlignment.Center };
    private readonly Arc _ring = new() { StrokeThickness = 9, StrokeLineCap = PenLineCap.Round, StartAngle = -90, SweepAngle = 0, Width = 104, Height = 104 };
    private readonly TextBlock _scoreText = new() { FontSize = 34, FontWeight = FontWeight.Bold, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Text = "…" };
    private readonly TextBlock _grade = new() { FontSize = 24, FontWeight = FontWeight.Bold, Text = "Checking this PC…" };
    private readonly TextBlock _counts = new() { Classes = { "muted" }, FontSize = 13, Margin = new Thickness(0, 4, 0, 0) };
    private readonly TextBlock _about = new() { Classes = { "muted" }, FontSize = 12, Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap };
    private readonly StackPanel _pills = new() { Orientation = Orientation.Horizontal, Spacing = 6, Margin = new Thickness(0, 10, 0, 0) };
    private readonly StackPanel _list = new() { Spacing = 8 };
    private readonly ToggleSwitch _problemsOnly = new() { OnContent = "Problems only", OffContent = "Problems only", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
    private readonly Button _again = new() { Content = "Check again", Classes = { "primary" } };
    private readonly Button _copy = new() { Content = "Copy report" };
    private readonly Button _save = new() { Content = "Save report…" };
    private readonly ScrollViewer _scroll = new() { HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
    private bool _busy;

    public bool SelfTestMode { get; set; }
    public Facts? Facts { get; private set; }
    public List<CheckResult> Results { get; private set; } = [];
    public Score? Score { get; private set; }
    public bool Busy => _busy;
    public bool NoticeShowing => _notice.IsVisible;
    public string NoticeText => _noticeText.Text ?? "";
    /// <summary>Check cards shown now (after the Problems only filter).</summary>
    public int Shown { get; private set; }
    /// <summary>The "Open the setting" buttons now on the page, by check id.</summary>
    public Dictionary<string, Button> SettingButtons { get; } = [];
    public Button NoticeButton => _noticeAction;

    public bool ProblemsOnly
    {
        get => _problemsOnly.IsChecked == true;
        set => _problemsOnly.IsChecked = value;
    }

    public MainWindow() : this(null)
    {
    }

    /// <param name="facts">Fixed facts (self-test, screenshots); null reads this PC.</param>
    public MainWindow(Facts? facts)
    {
        Title = "pxd Security Check";
        Icon = BrandIcon.Window();
        Width = 1080;
        Height = 860;
        MinWidth = 820;
        MinHeight = 560;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var main = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto"), Margin = new Thickness(22, 16, 22, 10) };
        main.Children.Add(BuildHeader());

        var ng = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto") };
        ng.Children.Add(_noticeText);
        _noticeAction.Click += (_, _) =>
        {
            var act = _noticeDo;
            _notice.IsVisible = false;
            act?.Invoke();
        };
        Grid.SetColumn(_noticeAction, 1);
        ng.Children.Add(_noticeAction);
        var dismiss = new Button { Content = "Dismiss", Classes = { "ghost" }, MinHeight = 28, Padding = new Thickness(10, 2), Margin = new Thickness(8, 0, 0, 0) };
        dismiss.Click += (_, _) => _notice.IsVisible = false;
        Grid.SetColumn(dismiss, 2);
        ng.Children.Add(dismiss);
        _notice.Child = ng;
        Grid.SetRow(_notice, 1);
        main.Children.Add(_notice);

        _scroll.Content = _list;
        _list.Margin = new Thickness(0, 0, 10, 0);
        Grid.SetRow(_scroll, 2);
        main.Children.Add(_scroll);

        var bar = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"), Margin = new Thickness(0, 10, 0, 0) };
        bar.Children.Add(_status);
        Grid.SetColumn(_progress, 1);
        bar.Children.Add(_progress);
        var feedback = new Button { Content = "Send feedback", Classes = { "ghost" }, MinHeight = 28, Padding = new Thickness(12, 2), Margin = new Thickness(8, 0, 0, 0) };
        ToolTip.SetTip(feedback, "Report a problem, ask a question or suggest an idea. You get a ticket to follow.");
        feedback.Click += (_, _) => Feedback.Show(this);
        Grid.SetColumn(feedback, 2);
        bar.Children.Add(feedback);
        Grid.SetRow(bar, 3);
        main.Children.Add(bar);

        Content = pxdStandard.pxdChrome.Wrap(this, main, Title, BrandIcon.Render(36));
        KeyDown += (_, e) =>
        {
            if (e.Key == Key.F5 && !_busy && !SelfTestMode) _ = LoadAsync();
        };
        _problemsOnly.IsCheckedChanged += (_, _) => ShowList();
        _again.Click += async (_, _) => await LoadAsync();
        _copy.Click += async (_, _) => await CopyAsync();
        _save.Click += async (_, _) => await SaveAsync();

        if (facts is not null)
            Show(facts);
        else
            Opened += async (_, _) => await LoadAsync();
    }

    private Control BuildHeader()
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), Margin = new Thickness(0, 4, 0, 16) };
        var ring = new Grid { Width = 104, Height = 104, Margin = new Thickness(0, 0, 20, 0) };
        ring.Children.Add(new Ellipse { Stroke = Brush("#1E2430"), StrokeThickness = 9 });
        ring.Children.Add(_ring);
        var inner = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        inner.Children.Add(_scoreText);
        inner.Children.Add(new TextBlock { Text = "SCORE", Classes = { "label" }, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, -4, 0, 0) });
        ring.Children.Add(inner);
        g.Children.Add(ring);

        var mid = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        mid.Children.Add(new TextBlock { Text = "PXD SECURITY CHECK", FontSize = 12, FontWeight = FontWeight.Bold, LetterSpacing = 1.4, Classes = { "neon" } });
        mid.Children.Add(_grade);
        mid.Children.Add(_counts);
        mid.Children.Add(_about);
        mid.Children.Add(_pills);
        Grid.SetColumn(mid, 1);
        g.Children.Add(mid);

        var right = new StackPanel { Spacing = 8, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right };
        var row1 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
        row1.Children.Add(_copy);
        row1.Children.Add(_save);
        row1.Children.Add(_again);
        right.Children.Add(row1);
        ToolTip.SetTip(_problemsOnly, "Show only the checks that warned or failed.");
        _problemsOnly.HorizontalAlignment = HorizontalAlignment.Right;
        right.Children.Add(_problemsOnly);
        ToolTip.SetTip(_again, "Run every check again (F5).");
        ToolTip.SetTip(_copy, "Copy the results as plain text.");
        ToolTip.SetTip(_save, "Save the results as a text file.");
        Grid.SetColumn(right, 2);
        g.Children.Add(right);
        return g;
    }

    public async Task LoadAsync()
    {
        if (_busy) return;
        _busy = true;
        _again.IsEnabled = false;
        _progress.IsVisible = true;
        _status.Text = "Checking this PC… (read only: nothing is changed)";
        try
        {
            var facts = await Reader.ReadAsync();
            Show(facts);
        }
        catch (Exception ex)
        {
            _status.Text = "Couldn't finish the checks: " + ex.Message;
        }
        finally
        {
            _busy = false;
            _again.IsEnabled = true;
            _progress.IsVisible = false;
        }
    }

    /// <summary>Evaluates the facts and shows the results.</summary>
    public void Show(Facts facts)
    {
        Facts = facts;
        Results = Rules.Evaluate(facts);
        var s = Score = Rules.ScoreOf(Results);
        var color = s.Percent >= 90 ? "#19F58C" : s.Percent >= 75 ? "#A3E635" : s.Percent >= 50 ? "#F5B14C" : "#F2666A";
        _ring.Stroke = Brush(color);
        _ring.SweepAngle = 360.0 * s.Percent / 100;
        _ring.Effect = new DropShadowEffect { Color = Color.Parse(color), BlurRadius = 16, OffsetX = 0, OffsetY = 0, Opacity = 0.6 };
        _scoreText.Text = s.Percent.ToString();
        _scoreText.Foreground = Brush(color);
        _grade.Text = s.Grade;
        _counts.Text = $"{s.Pass} passed  ·  {s.Warn} warning{(s.Warn == 1 ? "" : "s")}  ·  {s.Fail} failed" + (s.Other > 0 ? $"  ·  {s.Other} not scored" : "");
        var win = Results.FirstOrDefault(r => r.Id == "support")?.Details.FirstOrDefault() ?? "";
        _about.Text = string.Join("  ·  ", new[] { facts.Computer, win, $"checked {facts.Now:yyyy-MM-dd HH:mm}", facts.IsSystem ? "run as SYSTEM" : facts.IsAdmin ? "as administrator" : "as a standard user" }.Where(x => x.Length > 0));
        _pills.Children.Clear();
        foreach (var cat in Rules.Categories)
        {
            var rs = Results.Where(r => r.Category == cat).ToList();
            var kind = rs.Any(r => r.Status == Status.Fail) ? "bad" : rs.Any(r => r.Status == Status.Warn) ? "warn" : "good";
            _pills.Children.Add(new Border { Classes = { "pill", kind }, Child = new TextBlock { Text = cat } });
        }

        // Without administrator rights: say which checks were limited, and offer the restart.
        var limited = Results.Where(r => r.Status == Status.Admin || r.AdminNote is not null).Select(r => r.Title).ToList();
        if (!facts.IsAdmin && limited.Count > 0)
            ShowNotice($"Running without administrator rights, so these were read in a limited way: {string.Join(", ", limited)}. Everything else is complete.",
                "Restart as administrator", () =>
                {
                    if (Elevate() is { } why) ShowNotice("Still running without administrator rights: " + why);
                    else Close();
                });
        else
            _notice.IsVisible = false;

        ShowList();
        _status.Text = $"Checked {Results.Count} things in {Rules.Categories.Length} groups. Read only: nothing on this PC was changed.";
    }

    public void ShowNotice(string text, string? action = null, Action? act = null)
    {
        _noticeText.Text = text;
        _noticeAction.Content = action;
        _noticeAction.IsVisible = action is not null;
        _noticeDo = act;
        _notice.IsVisible = true;
    }

    private void ShowList()
    {
        _list.Children.Clear();
        SettingButtons.Clear();
        Shown = 0;
        var problems = ProblemsOnly;
        foreach (var cat in Rules.Categories)
        {
            var rs = Results.Where(r => r.Category == cat && (!problems || r.Status is Status.Warn or Status.Fail))
                .OrderBy(r => r.Status switch { Status.Fail => 0, Status.Warn => 1, Status.Admin => 2, Status.Unknown => 3, Status.Pass => 4, _ => 5 }).ToList();
            if (rs.Count == 0) continue;
            _list.Children.Add(new TextBlock { Text = cat.ToUpperInvariant(), Classes = { "label" }, Margin = new Thickness(2, Shown == 0 ? 0 : 12, 0, 2) });
            foreach (var r in rs)
            {
                _list.Children.Add(Card(r));
                Shown++;
            }
        }

        if (Shown == 0)
            _list.Children.Add(new TextBlock { Text = problems ? "No problems found. Nice." : "Nothing to show yet.", Classes = { "muted" }, Margin = new Thickness(4, 20), HorizontalAlignment = HorizontalAlignment.Center });
    }

    public static (string Kind, string Text, string Color) Look(Status s) => s switch
    {
        Status.Pass => ("good", "PASS", "#19F58C"),
        Status.Warn => ("warn", "WARN", "#F5B14C"),
        Status.Fail => ("bad", "FAIL", "#F2666A"),
        Status.Admin => ("info", "ADMIN", "#00C8FF"),
        Status.Info => ("info", "INFO", "#00C8FF"),
        _ => ("", "?", "#8A92A6"),
    };

    private Control Card(CheckResult r)
    {
        var (kind, text, color) = Look(r.Status);
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("70,*,Auto") };
        var pill = new Border { Classes = { "pill" }, Child = new TextBlock { Text = text }, VerticalAlignment = VerticalAlignment.Top, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 2, 0, 0) };
        if (kind.Length > 0) pill.Classes.Add(kind);
        g.Children.Add(pill);

        var body = new StackPanel { Spacing = 3 };
        var head = new TextBlock { TextWrapping = TextWrapping.Wrap };
        head.Inlines!.Add(new Avalonia.Controls.Documents.Run(r.Title) { FontWeight = FontWeight.SemiBold, FontSize = 14 });
        head.Inlines.Add(new Avalonia.Controls.Documents.Run("   " + r.Value) { Foreground = Brush(color), FontSize = 13 });
        body.Children.Add(head);
        body.Children.Add(new TextBlock { Text = r.Reason, TextWrapping = TextWrapping.Wrap, Foreground = Brush("#C3C8D4") });
        if (r.Fix.Length > 0)
        {
            var fix = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 0) };
            fix.Inlines!.Add(new Avalonia.Controls.Documents.Run("How to fix: ") { FontWeight = FontWeight.SemiBold, Foreground = Brush(color) });
            fix.Inlines.Add(new Avalonia.Controls.Documents.Run(r.Fix) { Foreground = TextB });
            body.Children.Add(fix);
        }

        if (r.AdminNote is { } note)
            body.Children.Add(new TextBlock { Text = "ⓘ " + note, TextWrapping = TextWrapping.Wrap, Foreground = Brush("#00C8FF"), FontSize = 12 });
        if (r.Details.Count > 0)
        {
            var lines = new TextBlock { Text = string.Join("\n", r.Details), FontFamily = Mono, FontSize = 12, Foreground = Muted, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 2, 0, 2) };
            if (r.Details.Count <= 5)
                body.Children.Add(lines);
            else
                body.Children.Add(new Expander { Header = $"Details ({r.Details.Count})", Content = lines, HorizontalAlignment = HorizontalAlignment.Stretch, Margin = new Thickness(0, 4, 0, 0), Padding = new Thickness(10, 6) });
        }

        Grid.SetColumn(body, 1);
        g.Children.Add(body);

        if (r.Setting is { } uri && r.Status is Status.Warn or Status.Fail)
        {
            var open = new Button { Content = "Open the setting", VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(14, 0, 0, 0), MinHeight = 32, Padding = new Thickness(12, 4) };
            ToolTip.SetTip(open, "Opens the Windows Settings page where you can change this yourself. Nothing is changed for you.");
            open.Click += (_, _) => OpenSetting(uri);
            SettingButtons[r.Id] = open;
            Grid.SetColumn(open, 2);
            g.Children.Add(open);
        }

        return new Border { Classes = { "card" }, Padding = new Thickness(16, 12), Child = g, BorderBrush = r.Status is Status.Fail ? Brush("#5A2A2E") : null };
    }

    private string Text() => Facts is null ? "" : ReportText.Build(Facts, Results, Program.Version);

    private async Task CopyAsync()
    {
        if (Facts is null || SelfTestMode) return;
        try
        {
            if (Clipboard is { } cb)
            {
                await Avalonia.Input.Platform.ClipboardExtensions.SetTextAsync(cb, Text());
                _status.Text = "Report copied.";
            }
        }
        catch (Exception ex)
        {
            _status.Text = "Couldn't copy: " + ex.Message;
        }
    }

    private async Task SaveAsync()
    {
        if (Facts is null || SelfTestMode) return;
        try
        {
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Save report",
                SuggestedFileName = $"Security check {Facts.Computer} {Facts.Now:yyyy-MM-dd}.txt",
                FileTypeChoices = [new FilePickerFileType("Text") { Patterns = ["*.txt"] }],
            });
            if (file?.TryGetLocalPath() is not { } path) return;
            await File.WriteAllTextAsync(path, Text());
            _status.Text = "Report saved to " + path;
        }
        catch (Exception ex)
        {
            _status.Text = "Couldn't save the report: " + ex.Message;
        }
    }
}
