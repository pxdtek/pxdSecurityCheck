using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using pxdStandard;

namespace pxdSecurityCheck;

/// <summary>
/// "Send feedback" (pxd App Standard rule 7): the shared window from pxdFeedback.cs, one at a time, with this app's
/// diagnostics: whether it runs as administrator, and its settings. They go only if the person leaves "Include diagnostic info" ticked, and they can read them first.
/// </summary>
internal static class Feedback
{
    public const string AppName = "pxd Security Check";
    private static Window? _open;

    /// <summary>More of the app's own diagnostics, set by the part of the app that knows them.</summary>
    public static Func<string>? More { get; set; }

    public static void Show(Window? owner)
    {
        if (_open is not null)
        {
            if (_open.WindowState == WindowState.Minimized) _open.WindowState = WindowState.Normal;
            _open.Activate();
            return;
        }
        _open = pxdFeedback.Show(owner, AppName, BrandIcon.Render(36), Diagnostics, BrandIcon.Window());
        _open.Closed += (_, _) => _open = null;
    }

    public static string Diagnostics()
    {
        var sb = new StringBuilder();
        if (OperatingSystem.IsWindows())
            sb.AppendLine($"Running as administrator: {(new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator) ? "yes" : "no")}");
        if (More is not null)
        {
            try { sb.AppendLine(More()); }
            catch (Exception ex) { sb.AppendLine($"({ex.Message})"); }
        }
        // The app's own settings files, with anything that looks like a key or password blanked out.
        try
        {
            if (Directory.Exists(pxdChrome.DataDir))
                foreach (var file in Directory.GetFiles(pxdChrome.DataDir, "*.json").Order())
                {
                    var name = Path.GetFileName(file);
                    if (!name.Contains("settings", StringComparison.OrdinalIgnoreCase) && !name.Contains("config", StringComparison.OrdinalIgnoreCase)) continue;
                    sb.AppendLine();
                    sb.AppendLine(name + ":");
                    sb.AppendLine(Redacted(File.ReadAllText(file)));
                }
        }
        catch (Exception ex) { sb.AppendLine($"(settings not read: {ex.Message})"); }
        return sb.ToString().TrimEnd();
    }

    private static readonly Regex Secret = new("key|token|secret|password|passwd|pwd|auth|cookie|credential", RegexOptions.IgnoreCase);

    /// <summary>The JSON with every value under a key-, token- or password-like name replaced by "(hidden)"; cut at 6000 characters.</summary>
    public static string Redacted(string json)
    {
        string text;
        try
        {
            var node = JsonNode.Parse(json);
            Hide(node);
            text = node?.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) ?? "";
        }
        catch { text = "(not valid JSON, left out)"; }
        return text.Length > 6000 ? text[..6000] + "\n…" : text;
    }

    private static void Hide(JsonNode? n)
    {
        switch (n)
        {
            case JsonObject o:
                foreach (var key in o.Select(p => p.Key).ToList())
                {
                    if (Secret.IsMatch(key) && o[key] is JsonValue) o[key] = "(hidden)";
                    else Hide(o[key]);
                }
                break;
            case JsonArray a:
                foreach (var item in a) Hide(item);
                break;
        }
    }

    /// <summary>
    /// Self-test: draws the window to feedback.png in <paramref name="dir"/>, then sends a ticket to a stand-in support
    /// desk on this computer (never the real one) and checks what arrived: the app's name, version, the two headers and
    /// the diagnostics, and that the ticket was remembered. <paramref name="drawWindow"/> needs Avalonia set up.
    /// </summary>
    public static (bool Ok, string Detail) SelfTest(string dir, bool drawWindow = true)
    {
        if (drawWindow)
        {
            try
            {
                var window = pxdFeedback.Build(AppName, BrandIcon.Render(36), Diagnostics);
                window.WindowStartupLocation = WindowStartupLocation.Manual;
                window.Position = new PixelPoint(-30000, -30000);
                window.ShowActivated = false;
                window.ShowInTaskbar = false;
                window.Show();
                window.UpdateLayout();
                using (var bmp = new RenderTargetBitmap(new PixelSize(500, 640)))
                {
                    bmp.Render(window);
                    bmp.Save(Path.Combine(dir, "feedback.png"), PngBitmapEncoderOptions.Default);
                }
                window.Close();
            }
            catch (Exception ex) { return (false, "window: " + ex.Message); }
        }

        var desk = new TcpListener(IPAddress.Loopback, 0);
        desk.Start();
        var port = ((IPEndPoint)desk.LocalEndpoint).Port;
        var served = Task.Run(() => StandInDesk(desk, port));
        var before = Environment.GetEnvironmentVariable("PXD_FEEDBACK_URL");
        Environment.SetEnvironmentVariable("PXD_FEEDBACK_URL", $"http://127.0.0.1:{port}/api/support/tickets");
        try
        {
            var redacted = Redacted("""{"ApiKey":"abc","Nested":{"Password":"x","Size":3}}""");
            var req = new pxdFeedback.Request(AppName, pxdFeedback.AppVersion(), pxdFeedback.OsName(), "bug", "Self-test", "A self-test ticket.", "", "",
                pxdFeedback.Diagnostics(AppName, Diagnostics), pxdFeedback.InstallId());
            var sent = Task.Run(() => pxdFeedback.SendAsync(req)).GetAwaiter().GetResult();
            var (headers, body) = served.Wait(5000) ? served.Result : ("", "");
            var ok = sent.Number == 1001 && headers == "1/1" && body.Contains($"\"app\":\"{AppName}\"") && body.Contains(pxdFeedback.AppVersion())
                && pxdFeedback.Load().Tickets.Any(t => t.Number == 1001) && !redacted.Contains("abc") && !redacted.Contains("\"x\"") && redacted.Contains("3");
            return (ok, $"ticket #{sent.Number} sent to a stand-in desk, OS reads \"{req.Os}\"" + (ok ? "" : $"; headers {headers}, body {body[..Math.Min(200, body.Length)]}"));
        }
        catch (Exception ex) { return (false, ex.Message); }
        finally
        {
            Environment.SetEnvironmentVariable("PXD_FEEDBACK_URL", before);
            desk.Stop();
        }
    }

    /// <summary>Answers one POST the way pxd support does: {"number":1001,"key":…,"link":…}.</summary>
    private static async Task<(string Headers, string Body)> StandInDesk(TcpListener desk, int port)
    {
        using var client = await desk.AcceptTcpClientAsync();
        var stream = client.GetStream();
        var buffer = new List<byte>();
        var chunk = new byte[8192];
        int headerEnd = -1, length = 0;
        var chunked = false;
        while (true)
        {
            var n = await stream.ReadAsync(chunk);
            if (n == 0) break;
            buffer.AddRange(chunk.AsSpan(0, n).ToArray());
            var all = Encoding.Latin1.GetString(buffer.ToArray());
            if (headerEnd < 0 && (headerEnd = all.IndexOf("\r\n\r\n", StringComparison.Ordinal)) >= 0)
            {
                var m = Regex.Match(all[..headerEnd], @"(?im)^content-length:\s*(\d+)");
                length = m.Success ? int.Parse(m.Groups[1].Value) : 0;
                chunked = Regex.IsMatch(all[..headerEnd], @"(?im)^transfer-encoding:\s*chunked");
            }
            if (headerEnd < 0) continue;
            if (chunked ? all.EndsWith("\r\n0\r\n\r\n", StringComparison.Ordinal) : buffer.Count >= headerEnd + 4 + length) break;
        }
        var raw = buffer.ToArray();
        var head = Encoding.Latin1.GetString(raw, 0, headerEnd < 0 ? raw.Length : headerEnd);
        var body = headerEnd < 0 ? [] : raw[(headerEnd + 4)..];
        if (chunked)
        {
            var plain = new List<byte>();
            var i = 0;
            while (i < body.Length)
            {
                var eol = Array.IndexOf(body, (byte)'\n', i);
                if (eol < 0) break;
                var size = Convert.ToInt32(Encoding.ASCII.GetString(body, i, eol - i).Trim().Split(';')[0], 16);
                if (size == 0) break;
                plain.AddRange(body.AsSpan(eol + 1, size).ToArray());
                i = eol + 1 + size + 2;
            }
            body = [.. plain];
        }
        string Header(string name) => Regex.Match(head, $@"(?im)^{name}:\s*(\S+)") is { Success: true } h ? h.Groups[1].Value : "";
        var answer = Encoding.UTF8.GetBytes($$"""{"number":1001,"key":"k","link":"http://127.0.0.1:{{port}}/support/1001#k"}""");
        var reply = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {answer.Length}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(reply);
        await stream.WriteAsync(answer);
        return ($"{Header("X-Pax")}/{Header("X-Pxd-App")}", Encoding.UTF8.GetString(body));
    }
}
