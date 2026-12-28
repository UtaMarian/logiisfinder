using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace IISLogFinder.Core;

/// <summary>
/// Search criteria. Fields combine with AND. Inside a field, commas mean OR and a leading ! excludes.
/// Text terms: plain = contains, * and ? = wildcards for the whole value, ="..." = exact, re:... = regular expression.
/// </summary>
public sealed record LogFilter
{
    public string? Site { get; init; }
    public DateTime? FromUtc { get; init; }
    public DateTime? ToUtc { get; init; }
    public string Text { get; init; } = "";
    public string Status { get; init; } = "";
    public string Method { get; init; } = "";
    public string Ip { get; init; } = "";
    public string Url { get; init; } = "";
    public string Query { get; init; } = "";
    public string Agent { get; init; } = "";
    public string User { get; init; } = "";
    public string Host { get; init; } = "";
    public string Reason { get; init; } = "";
    public long? MinTimeMs { get; init; }
    public Tag Tags { get; init; }
    /// <summary>null = everything, false = IIS only, true = HTTPERR only.</summary>
    public bool? HttpErr { get; init; }

    public static string Exact(string? v) => v is null ? "=\"\"" : "=\"" + v.Replace("\"", "\"\"") + "\"";

    public (string Sql, List<object?> Args) Build()
    {
        var w = new List<string>();
        var a = new List<object?>();
        if (Site is not null) { w.Add("site = ?"); a.Add(Site); }
        if (FromUtc is { } f) { w.Add("ts >= ?"); a.Add(f); }
        if (ToUtc is { } t) { w.Add("ts < ?"); a.Add(t); }
        if (HttpErr is { } h) w.Add(h ? "httperr" : "NOT httperr");
        if (MinTimeMs is { } m) { w.Add("time_taken >= ?"); a.Add(m); }
        if (Tags != Tag.None) w.Add($"(tags & {(int)Tags}) <> 0");
        Terms(Status, "Status", StatusTerm);
        Terms(Ip, "Client IP", IpTerm);
        Terms(Method, "Method", (x, q) => TextTerm("method", x, q, exact: true));
        Terms(Url, "URL", (x, q) => TextTerm("uri_stem", x, q));
        Terms(Query, "Query", (x, q) => TextTerm("uri_query", x, q));
        // IIS stores spaces in user agents as '+'.
        Terms(Agent, "User agent", (x, q) => TextTerm("user_agent", x.StartsWith("re:") ? x : x.Replace(' ', '+'), q));
        Terms(User, "User", (x, q) => TextTerm("username", x, q));
        Terms(Host, "Host", (x, q) => TextTerm("host", x, q));
        Terms(Reason, "Reason", (x, q) => TextTerm("reason", x, q));
        if (Text.Trim().Length > 0)
        {
            var like = "%" + Like(Text.Trim()) + "%";
            string[] cols = ["uri_stem", "uri_query", "client_ip", "c_ip", "forwarded", "username", "host", "referer", "reason", "extra"];
            w.Add("(" + string.Join(" OR ", cols.Select(c => $"{c} ILIKE ? ESCAPE '\\'")) + " OR user_agent ILIKE ? ESCAPE '\\')");
            foreach (var _ in cols) a.Add(like);
            a.Add(like.Replace(' ', '+'));
        }
        return (w.Count == 0 ? "true" : string.Join(" AND ", w), a);

        void Terms(string input, string name, Func<string, bool, (string, object?[])> build)
        {
            List<string> any = [], none = [];
            List<object?> anyArgs = [], noneArgs = [];
            foreach (var (text, not, quoted) in Split(input))
            {
                (string Sql, object?[] Args) x;
                try { x = build(text, quoted); }
                catch (FormatException e) { throw new FormatException($"{name}: {e.Message}"); }
                if (not) { none.Add($"NOT coalesce({x.Sql}, false)"); noneArgs.AddRange(x.Args); }
                else { any.Add(x.Sql); anyArgs.AddRange(x.Args); }
            }
            if (any.Count > 0) { w.Add("(" + string.Join(" OR ", any) + ")"); a.AddRange(anyArgs); }
            if (none.Count > 0) { w.AddRange(none); a.AddRange(noneArgs); }
        }
    }

    /// <summary>Splits on commas outside quotes. A re: term runs to the end, because expressions often contain commas.</summary>
    internal static IEnumerable<(string Text, bool Not, bool Quoted)> Split(string s)
    {
        var i = 0;
        while (i < s.Length)
        {
            while (i < s.Length && (char.IsWhiteSpace(s[i]) || s[i] == ',')) i++;
            if (i >= s.Length) yield break;
            var not = s[i] == '!';
            if (not) i++;
            if (string.CompareOrdinal(s, i, "re:", 0, 3) == 0) { yield return (s[i..].Trim(), not, false); yield break; }
            var q = i;
            if (q < s.Length && s[q] == '=') q++;
            if (q < s.Length && s[q] == '"')
            {
                var sb = new StringBuilder();
                var closed = false;
                for (i = q + 1; i < s.Length; i++)
                {
                    if (s[i] != '"') { sb.Append(s[i]); continue; }
                    if (i + 1 < s.Length && s[i + 1] == '"') { sb.Append('"'); i++; continue; }
                    i++; closed = true; break;
                }
                if (!closed) throw new FormatException("A quote is not closed.");
                yield return (sb.ToString(), not, true);
                continue;
            }
            var e = s.IndexOf(',', i);
            if (e < 0) e = s.Length;
            var t = s[i..e].Trim();
            i = e;
            if (t.Length > 0) yield return (t, not, false);
        }
    }

    static string Like(string s) => s.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    static (string, object?[]) TextTerm(string col, string t, bool quoted, bool exact = false)
    {
        if (quoted) return t.Length == 0 ? ($"{col} IS NULL", []) : ($"{col} = ?", [t]);
        if (t.StartsWith("re:"))
        {
            var p = t[3..].Trim();
            if (p.Length == 0) throw new FormatException("the regular expression is empty.");
            return ($"regexp_matches({col}, ?, 'i')", [p]);
        }
        if (t.StartsWith('=')) return ($"lower({col}) = lower(?)", [t[1..]]);
        if (t.Contains('*') || t.Contains('?')) return ($"{col} ILIKE ? ESCAPE '\\'", [Like(t).Replace('*', '%').Replace('?', '_')]);
        return exact ? ($"upper({col}) = upper(?)", [t]) : ($"{col} ILIKE ? ESCAPE '\\'", ["%" + Like(t) + "%"]);
    }

    static (string, object?[]) StatusTerm(string t, bool quoted)
    {
        if (quoted && t.Length == 0) return ("status IS NULL", []);
        if (Regex.Match(t, @"^([1-5])xx$", RegexOptions.IgnoreCase) is { Success: true } c)
        {
            var b = (c.Groups[1].Value[0] - '0') * 100;
            return ($"status BETWEEN {b} AND {b + 99}", []);
        }
        if (Regex.Match(t, @"^(\d{3})\s*-\s*(\d{3})$") is { Success: true } r) return ($"status BETWEEN {r.Groups[1].Value} AND {r.Groups[2].Value}", []);
        if (Regex.Match(t, @"^(\d{3})(?:\.(\d{1,4}))?$") is { Success: true } s)
            return s.Groups[2].Success ? ($"(status = {s.Groups[1].Value} AND substatus = {s.Groups[2].Value})", []) : ($"status = {s.Groups[1].Value}", []);
        throw new FormatException($"'{t}' is not a status. Try 404, 5xx, 500-503 or 401.1.");
    }

    static (string, object?[]) IpTerm(string t, bool quoted)
    {
        if (quoted) return t.Length == 0 ? ("client_ip IS NULL", []) : ("client_ip = ?", [t]);
        var slash = t.IndexOf('/');
        if (slash > 0)
        {
            if (!IPAddress.TryParse(t.AsSpan(0, slash), out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
                || !int.TryParse(t.AsSpan(slash + 1), out var bits) || bits is < 0 or > 32)
                throw new FormatException($"'{t}' is not a valid IPv4 range such as 10.0.0.0/8.");
            var b = ip.GetAddressBytes();
            var v = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            var mask = bits == 0 ? 0u : uint.MaxValue << (32 - bits);
            const string num = "(try_cast(split_part(client_ip,'.',1) AS UBIGINT)*16777216+try_cast(split_part(client_ip,'.',2) AS UBIGINT)*65536+try_cast(split_part(client_ip,'.',3) AS UBIGINT)*256+try_cast(split_part(client_ip,'.',4) AS UBIGINT))";
            return ($"{num} BETWEEN {v & mask} AND {(v & mask) | ~mask}", []);
        }
        if (t.Contains('*') || t.Contains('?')) return ("client_ip ILIKE ? ESCAPE '\\'", [Like(t).Replace('*', '%').Replace('?', '_')]);
        return t.EndsWith('.') || t.EndsWith(':') ? ("starts_with(client_ip, ?)", [t]) : ("client_ip = ?", [t]);
    }
}
