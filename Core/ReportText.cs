using System.Text;

namespace pxdSecurityCheck.Core;

/// <summary>The results as plain text (Copy report, Save report, the self-test).</summary>
public static class ReportText
{
    public static string Label(Status s) => s switch
    {
        Status.Pass => "PASS", Status.Warn => "WARN", Status.Fail => "FAIL", Status.Info => "INFO", Status.Admin => "ADMIN", _ => "????",
    };

    public static string Build(Facts f, IReadOnlyList<CheckResult> results, string version)
    {
        var score = Rules.ScoreOf(results);
        var sb = new StringBuilder();
        sb.AppendLine($"pxd Security Check {version}");
        sb.AppendLine($"Computer: {f.Computer}    Checked: {f.Now:yyyy-MM-dd HH:mm}");
        if (f.SignedIn.Length > 0) sb.AppendLine($"Signed in: {f.SignedIn}");
        sb.AppendLine("Run as: " + (f.IsSystem ? "SYSTEM" : f.IsAdmin ? "administrator" : "standard user (some checks are limited)"));
        sb.AppendLine($"Score: {score.Percent}/100 ({score.Grade}): {score.Pass} passed, {score.Warn} warnings, {score.Fail} failed, {score.Other} not scored");
        foreach (var cat in Rules.Categories)
        {
            sb.AppendLine();
            sb.AppendLine("== " + cat + " ==");
            foreach (var r in results.Where(r => r.Category == cat))
            {
                sb.AppendLine($"[{Label(r.Status)}] {r.Title}: {r.Value}");
                sb.AppendLine("       " + r.Reason);
                if (r.Fix.Length > 0) sb.AppendLine("       Fix: " + r.Fix);
                if (r.AdminNote is not null) sb.AppendLine("       Note: " + r.AdminNote);
                foreach (var d in r.Details) sb.AppendLine("         - " + d);
            }
        }

        return sb.ToString();
    }
}
