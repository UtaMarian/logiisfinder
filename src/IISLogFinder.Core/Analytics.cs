using DuckDB.NET.Data;

namespace IISLogFinder.Core;

public sealed record RowView(long RowId, DateTime Ts, bool HttpErr, string Site, string? ClientIp, Via Via, string? CIp, string? Forwarded,
    string? Method, string? Stem, string? Query, int? Status, int? SubStatus, uint? Win32, long? TimeTaken, long? ScBytes, long? CsBytes,
    string? Host, string? Agent, string? Referer, string? User, string? SIp, int? Port, string? Protocol, string? Server, string? Reason,
    string? Extra, Tag Tags, int Severity, string? Rules, string SourceFile)
{
    public string StatusFull => Status is null ? "" : SubStatus is > 0 ? $"{Status}.{SubStatus}" : $"{Status}";
    public string StatusMeaning => StatusText.Describe(Status, SubStatus);
}

public sealed record Summary(long Requests, long Clients, long Errors4, long Errors5, double? AvgMs, double? P50, double? P95, double? P99, long BytesOut, long BytesIn, long HttpErr);
public sealed record Bucket(DateTime Start, long S2, long S3, long S4, long S5, double? P95)
{
    public long Total => S2 + S3 + S4 + S5;
}
public sealed record TopItem(string? Value, long Count, long Errors4, long Errors5, double? AvgMs, double? P95, double? P99, long Bytes);

public enum FindingKind { SqlInjection, PathTraversal, Scanner, BruteForce }
public sealed record Finding(FindingKind Kind, int Severity, string Site, string? ClientIp, bool HiddenByWaf, string? Agent, long Count,
    DateTime First, DateTime Last, string Reason, string Evidence, string Outcome, LogFilter Drill)
{
    public string Actor => HiddenByWaf ? $"Hidden behind WAF {ClientIp}" : ClientIp ?? "unknown";
}

public sealed record Spike(string Site, bool Server, DateTime Start, DateTime End, long Errors, long Requests, long PeakErrors, double Normal, LogFilter Drill)
{
    public string Kind => Server ? "5xx server errors" : "4xx client errors";
    public double Rate => Requests == 0 ? 0 : 100.0 * Errors / Requests;
    public string TopUrls { get; init; } = "";
}

public sealed class DetectionOptions
{
    public int LoginPosts { get; set; } = 20;
    public int AuthFailures { get; set; } = 10;
    public int DistinctNotFound { get; set; } = 30;
    /// <summary>When the real address is unknown many people share one key, so more evidence is required.</summary>
    public int HiddenFactor { get; set; } = 3;
    public int SpikeMinErrors { get; set; } = 20;
}

public sealed class Analytics(Store store, AppSettings settings, RuleSet rules)
{
    public DetectionOptions Options { get; } = new();

    const string Cols = "r.rowid, ts, httperr, r.site, client_ip, via, c_ip, forwarded, method, uri_stem, uri_query, status, substatus, win32, time_taken, sc_bytes, cs_bytes, host, user_agent, referer, username, s_ip, s_port, protocol, server, reason, extra, tags, severity, rule, (SELECT any_value(f.path) FROM files f WHERE f.id = r.file_id)";

    public static readonly IReadOnlyDictionary<string, string> Sorts = new Dictionary<string, string>
    {
        ["Newest first"] = "ts DESC", ["Oldest first"] = "ts", ["Slowest first"] = "time_taken DESC NULLS LAST",
        ["Largest response first"] = "sc_bytes DESC NULLS LAST", ["Highest severity first"] = "severity DESC, ts DESC",
    };

    static string? S(DuckDBDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    // DuckDB returns sum() of integers as a 128-bit value.
    static long L(DuckDBDataReader r, int i) => r.IsDBNull(i) ? 0 : r.GetValue(i) switch
    {
        Int128 x => (long)x, System.Numerics.BigInteger x => (long)x, var x => Convert.ToInt64(x),
    };
    static long? Ln(DuckDBDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToInt64(r.GetValue(i));
    static double? D(DuckDBDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToDouble(r.GetValue(i));

    public List<RowView> Search(LogFilter f, string sort, int limit, long offset, CancellationToken ct = default)
    {
        var (w, a) = f.Build();
        // Find the matching row ids first, then read the wide columns only for the page shown.
        var sql = $"SELECT {Cols} FROM req r WHERE r.rowid IN (SELECT rowid FROM req WHERE {w} ORDER BY {Sorts[sort]}, rowid LIMIT {limit} OFFSET {offset}) ORDER BY {Sorts[sort]}, r.rowid";
        return store.Query(sql, a, r => new RowView(r.GetInt64(0), r.GetDateTime(1), r.GetBoolean(2), r.GetString(3), S(r, 4), (Via)r.GetByte(5), S(r, 6), S(r, 7),
            S(r, 8), S(r, 9), S(r, 10), (int?)Ln(r, 11), (int?)Ln(r, 12), (uint?)Ln(r, 13), Ln(r, 14), Ln(r, 15), Ln(r, 16), S(r, 17), S(r, 18), S(r, 19),
            S(r, 20), S(r, 21), (int?)Ln(r, 22), S(r, 23), S(r, 24), S(r, 25), S(r, 26), (Tag)r.GetByte(27), r.GetByte(28), S(r, 29), S(r, 30) ?? ""), ct);
    }

    public long Count(LogFilter f, CancellationToken ct = default)
    {
        var (w, a) = f.Build();
        return store.Scalar<long>($"SELECT count(*) FROM req WHERE {w}", a, ct);
    }

    public Summary Summarize(LogFilter f, CancellationToken ct = default)
    {
        var (w, a) = f.Build();
        return store.Query($"""
            SELECT count(*) FILTER (NOT httperr), approx_count_distinct(client_ip) FILTER (NOT httperr),
              count(*) FILTER (NOT httperr AND status BETWEEN 400 AND 499), count(*) FILTER (NOT httperr AND status >= 500),
              avg(time_taken), approx_quantile(time_taken, 0.5), approx_quantile(time_taken, 0.95), approx_quantile(time_taken, 0.99),
              coalesce(sum(sc_bytes), 0), coalesce(sum(cs_bytes), 0), count(*) FILTER (httperr)
            FROM req WHERE {w}
            """, a, r => new Summary(L(r, 0), L(r, 1), L(r, 2), L(r, 3), D(r, 4), D(r, 5), D(r, 6), D(r, 7), L(r, 8), L(r, 9), L(r, 10)), ct)[0];
    }

    static readonly int[] Steps = [60, 300, 900, 3600, 3 * 3600, 6 * 3600, 86400, 7 * 86400, 30 * 86400];
    public static TimeSpan StepFor(TimeSpan range) =>
        TimeSpan.FromSeconds(Steps.FirstOrDefault(s => range.TotalSeconds / s <= 100, Steps[^1]));

    /// <summary>Requests per time step, including empty steps. Day-sized steps start at midnight of the given offset.</summary>
    public (TimeSpan Step, List<Bucket> Buckets) Series(LogFilter f, DateTime from, DateTime to, TimeSpan displayOffset, CancellationToken ct = default)
    {
        var step = StepFor(to - from);
        var secs = (long)step.TotalSeconds;
        var shift = (long)displayOffset.TotalSeconds;
        var (w, a) = (f with { FromUtc = from, ToUtc = to, HttpErr = false }).Build();
        var got = store.Query($"""
            SELECT ((epoch(ts)::BIGINT + {shift}) // {secs}) * {secs} - {shift} b,
              count(*) FILTER (status < 300), count(*) FILTER (status BETWEEN 300 AND 399),
              count(*) FILTER (status BETWEEN 400 AND 499), count(*) FILTER (status >= 500), approx_quantile(time_taken, 0.95)
            FROM req WHERE {w} GROUP BY b
            """, a, r => new Bucket(DateTime.UnixEpoch.AddSeconds(r.GetInt64(0)), L(r, 1), L(r, 2), L(r, 3), L(r, 4), D(r, 5)), ct)
            .ToDictionary(b => b.Start);
        var list = new List<Bucket>();
        var t0 = new DateTimeOffset(DateTime.SpecifyKind(from, DateTimeKind.Utc)).ToUnixTimeSeconds();
        for (var t = DateTime.UnixEpoch.AddSeconds((long)Math.Floor((t0 + shift) / (double)secs) * secs - shift); t < to; t += step)
            list.Add(got.GetValueOrDefault(t) ?? new Bucket(t, 0, 0, 0, 0, null));
        return (step, list);
    }

    public static readonly IReadOnlyDictionary<string, string> Dimensions = new Dictionary<string, string>
    {
        ["URL"] = "uri_stem", ["Client IP"] = "client_ip", ["Status"] = "status::VARCHAR || CASE WHEN substatus > 0 THEN '.' || substatus ELSE '' END",
        ["Method"] = "method", ["User agent"] = "user_agent", ["Host"] = "host", ["User"] = "username", ["Referer"] = "referer", ["Site"] = "site",
        ["HTTPERR reason"] = "reason",
    };
    public static readonly IReadOnlyDictionary<string, string> TopOrders = new Dictionary<string, string>
    {
        ["Most requests"] = "n DESC", ["Slowest (P95)"] = "p95 DESC NULLS LAST", ["Most 5xx errors"] = "e5 DESC, n DESC", ["Most 4xx errors"] = "e4 DESC, n DESC", ["Most data sent"] = "b DESC",
    };

    public List<TopItem> Top(LogFilter f, string dimension, string order = "Most requests", int limit = 100, CancellationToken ct = default)
    {
        var (w, a) = (f with { HttpErr = dimension == "HTTPERR reason" }).Build();
        var dim = Dimensions[dimension];
        const string sums = "count(*) n, count(*) FILTER (status BETWEEN 400 AND 499) e4, count(*) FILTER (status >= 500) e5, avg(time_taken) av, coalesce(sum(sc_bytes), 0) b";
        const string quant = "approx_quantile(time_taken, 0.95) p95, approx_quantile(time_taken, 0.99) p99";
        // Percentiles are expensive per group, so they are calculated only for the groups shown, unless they decide the order.
        var byP95 = TopOrders[order].StartsWith("p95");
        var sql = byP95
            ? $"SELECT v, n, e4, e5, av, p95, p99, b FROM (SELECT {dim} v, {sums}, {quant} FROM req WHERE {w} GROUP BY v) ORDER BY {TopOrders[order]}, v LIMIT {limit}"
            : $"""
              WITH t AS (SELECT {dim} v, {sums} FROM req WHERE {w} GROUP BY v ORDER BY {TopOrders[order]}, v LIMIT {limit}),
              q AS (SELECT {dim} v, {quant} FROM req WHERE {w} AND ({dim} IN (SELECT v FROM t WHERE v IS NOT NULL) OR {dim} IS NULL) GROUP BY v)
              SELECT t.v, n, e4, e5, av, p95, p99, b FROM t LEFT JOIN q ON t.v IS NOT DISTINCT FROM q.v ORDER BY {TopOrders[order]}, t.v
              """;
        return store.Query(sql, byP95 ? a : [.. a, .. a], r => new TopItem(S(r, 0), L(r, 1), L(r, 2), L(r, 3), D(r, 4), D(r, 5), D(r, 6), L(r, 7)), ct);
    }

    // ---------------------------------------------------------------- security

    const string Who = "site, client_ip, via, CASE WHEN via = 2 THEN user_agent END AS ag";
    const string LoginPattern = @"/(log-?in|sign-?in|log-?on|authenticate)(\.\w{2,5})?/?$|/wp-login\.php$|/xmlrpc\.php$|/auth\.owa$";

    public List<Finding> Security(LogFilter f, CancellationToken ct = default)
    {
        var list = new List<Finding>();
        list.AddRange(Tagged(f, Tag.Sqli, FindingKind.SqlInjection, "sqli", ct));
        list.AddRange(Tagged(f, Tag.Traversal, FindingKind.PathTraversal, "traversal", ct));
        list.AddRange(MergeScanners(Tagged(f, Tag.Scanner, FindingKind.Scanner, "scanner", ct), NotFoundSweeps(f, ct)));
        list.AddRange(BruteForce(f, ct));
        return [.. list.OrderByDescending(x => x.Severity).ThenByDescending(x => x.Count)];
    }

    static LogFilter Drill(LogFilter f, string site, string? ip, bool hidden, string? agent) => f with
    {
        Site = site, Ip = LogFilter.Exact(ip), Agent = hidden ? LogFilter.Exact(agent) : f.Agent,
    };

    List<Finding> Tagged(LogFilter f, Tag tag, FindingKind kind, string category, CancellationToken ct)
    {
        var (w, a) = f.Build();
        return store.Query($"""
            SELECT {Who}, count(*) n, min(ts), max(ts), count(DISTINCT uri_stem), string_agg(DISTINCT rule, ','),
              count(*) FILTER (status BETWEEN 200 AND 299), count(*) FILTER (status >= 500),
              arg_max(coalesce(uri_stem, '') || coalesce('?' || uri_query, ''), severity), any_value(user_agent), max(severity)
            FROM req WHERE {w} AND (tags & {(int)tag}) <> 0 GROUP BY ALL ORDER BY max(severity) DESC, n DESC LIMIT 500
            """, a, r =>
        {
            var hidden = r.GetByte(2) == (byte)Via.Hidden;
            var defs = (S(r, 8) ?? "").Split(',').Distinct().Select(x => rules.Defs.GetValueOrDefault(x)).Where(x => x?.Category == category).Select(x => x!)
                .OrderByDescending(x => x.Severity).ToList();
            var sev = defs.Count == 0 ? Math.Max(1, (int)r.GetByte(13)) : defs[0].Severity;
            // One weak hint is not worth an alert on its own level.
            var ok = L(r, 9);
            var err = L(r, 10);
            var outcome = err > 0 && kind == FindingKind.SqlInjection ? $"{err:N0} caused a server error: check these first"
                : ok > 0 ? $"{ok:N0} returned 2xx: check whether data was exposed" : "None returned 2xx";
            var reason = defs.Count == 0 ? "Matched a rule that has since been removed" : string.Join("; ", defs.Select(d => d.Name));
            var tool = kind == FindingKind.Scanner && defs.Any(d => d.Target == "agent") ? $" Agent: {S(r, 12)}" : "";
            return new Finding(kind, sev, r.GetString(0), S(r, 1), hidden, S(r, 3), L(r, 4), r.GetDateTime(5), r.GetDateTime(6),
                reason + $" ({L(r, 7):N0} URL{(L(r, 7) == 1 ? "" : "s")})", (S(r, 11) ?? "") + tool, outcome,
                Drill(f, r.GetString(0), S(r, 1), hidden, S(r, 3)) with { Tags = tag });
        }, ct);
    }

    List<Finding> NotFoundSweeps(LogFilter f, CancellationToken ct)
    {
        var (w, a) = (f with { HttpErr = false }).Build();
        return store.Query($"""
            WITH m AS (SELECT {Who}, time_bucket(INTERVAL 10 MINUTE, ts) b, count(DISTINCT uri_stem) d, count(*) n404, min(ts) t0, max(ts) t1, any_value(uri_stem) u
                       FROM req WHERE {w} AND status = 404 GROUP BY ALL
                       HAVING count(DISTINCT uri_stem) >= {Options.DistinctNotFound} * CASE WHEN via = 2 THEN {Options.HiddenFactor} ELSE 1 END),
            t AS (SELECT {Who}, time_bucket(INTERVAL 10 MINUTE, ts) b, count(*) n FROM req WHERE {w} AND client_ip IN (SELECT client_ip FROM m) GROUP BY ALL)
            SELECT m.site, m.client_ip, m.via, m.ag, sum(m.n404), min(m.t0), max(m.t1), max(m.d), any_value(m.u)
            FROM m JOIN t ON m.site = t.site AND m.client_ip = t.client_ip AND m.via = t.via AND m.ag IS NOT DISTINCT FROM t.ag AND m.b = t.b
            WHERE m.n404 * 2 >= t.n GROUP BY ALL ORDER BY 5 DESC LIMIT 500
            """, [.. a, .. a], r =>
        {
            var hidden = r.GetByte(2) == (byte)Via.Hidden;
            return new Finding(FindingKind.Scanner, 2, r.GetString(0), S(r, 1), hidden, S(r, 3), L(r, 4), r.GetDateTime(5), r.GetDateTime(6),
                $"Requested up to {L(r, 7):N0} different missing URLs within 10 minutes", S(r, 8) ?? "", "Missing pages only",
                Drill(f, r.GetString(0), S(r, 1), hidden, S(r, 3)) with { Status = "404" });
        }, ct);
    }

    static IEnumerable<Finding> MergeScanners(List<Finding> tagged, List<Finding> sweeps)
    {
        var bySource = sweeps.ToDictionary(s => (s.Site, s.ClientIp, s.HiddenByWaf, s.Agent));
        foreach (var t in tagged)
        {
            if (bySource.Remove((t.Site, t.ClientIp, t.HiddenByWaf, t.Agent), out var s))
                yield return t with
                {
                    Severity = Math.Max(t.Severity, s.Severity), Count = Math.Max(t.Count, s.Count), First = t.First < s.First ? t.First : s.First,
                    Last = t.Last > s.Last ? t.Last : s.Last, Reason = t.Reason + "; " + s.Reason, Drill = t.Drill with { Tags = Tag.None },
                };
            else yield return t;
        }
        foreach (var s in bySource.Values) yield return s;
    }

    List<Finding> BruteForce(LogFilter f, CancellationToken ct)
    {
        var (w, a) = (f with { HttpErr = false }).Build();
        var login = new List<string>();
        var loginArgs = new List<object?>();
        foreach (var (site, s) in settings.Sites)
            foreach (var u in s.LoginUrls.Where(u => u.Trim().Length > 0))
            {
                login.Add("(site = ? AND lower(uri_stem) = lower(?))");
                loginArgs.Add(site); loginArgs.Add(u.Trim());
            }
        var isLogin = "(regexp_matches(uri_stem, ?, 'i')" + string.Concat(login.Select(x => " OR " + x)) + ")";
        // 401 with 2148074254 is the normal first step of Windows sign-in, not a wrong password.
        var fail = "(status = 401 AND substatus = 1 AND coalesce(win32, 0) <> 2148074254)";
        var hid = $"CASE WHEN via = 2 THEN {Options.HiddenFactor} ELSE 1 END";
        List<object?> args = [.. a, LoginPattern, .. loginArgs];
        return store.Query($"""
            WITH e AS (SELECT {Who}, ts, uri_stem, status, CASE WHEN {fail} THEN 1 ELSE 0 END fail FROM req
                       WHERE {w} AND ({fail} OR (method = 'POST' AND {isLogin}))),
            b AS (SELECT site, client_ip, via, ag, uri_stem, fail, time_bucket(INTERVAL 5 MINUTE, ts) k, count(*) n, min(ts) t0, max(ts) t1,
                    count(*) FILTER (status IN (301, 302, 303)) redirects
                  FROM e GROUP BY ALL
                  HAVING count(*) >= (CASE WHEN fail = 1 THEN {Options.AuthFailures} ELSE {Options.LoginPosts} END) * ({hid}))
            SELECT site, client_ip, via, ag, uri_stem, fail, sum(n), min(t0), max(t1), max(n), sum(redirects) FROM b GROUP BY ALL ORDER BY 7 DESC LIMIT 500
            """, args, r =>
        {
            var hidden = r.GetByte(2) == (byte)Via.Hidden;
            var failed = L(r, 5) == 1;
            var url = S(r, 4);
            var sev = hidden ? 1 : failed ? 3 : 2;
            return new Finding(FindingKind.BruteForce, sev, r.GetString(0), S(r, 1), hidden, S(r, 3), L(r, 6), r.GetDateTime(7), r.GetDateTime(8),
                failed ? $"Up to {L(r, 9):N0} failed sign-ins in 5 minutes" : $"Up to {L(r, 9):N0} login form posts in 5 minutes", url ?? "",
                failed ? "All were rejected (401.1)" : L(r, 10) > 0 ? $"{L(r, 10):N0} were redirected, which can mean a successful login" : "IIS does not record whether form logins succeed",
                Drill(f, r.GetString(0), S(r, 1), hidden, S(r, 3)) with { Url = LogFilter.Exact(url), Status = failed ? "401.1" : f.Status, Method = failed ? f.Method : "POST" });
        }, ct);
    }

    // ---------------------------------------------------------------- spikes

    /// <summary>
    /// Compares 5-minute error counts with the median for the same site over the selected period.
    /// The median and its deviation are used because the spikes themselves would distort an average.
    /// </summary>
    public List<Spike> Spikes(LogFilter f, DateTime from, DateTime to, CancellationToken ct = default)
    {
        const int step = 300;
        var (w, a) = (f with { FromUtc = from, ToUtc = to, HttpErr = false }).Build();
        var rows = store.Query($"""
            SELECT site, (epoch(ts)::BIGINT // {step}) b, count(*), count(*) FILTER (status BETWEEN 400 AND 499 AND status <> 401), count(*) FILTER (status >= 500)
            FROM req WHERE {w} GROUP BY ALL
            """, a, r => (Site: r.GetString(0), B: r.GetInt64(1), N: L(r, 2), E4: L(r, 3), E5: L(r, 4)), ct);
        var result = new List<Spike>();
        foreach (var site in rows.GroupBy(r => r.Site))
        {
            var byTime = site.ToDictionary(x => x.B);
            long b0 = byTime.Keys.Min(), b1 = byTime.Keys.Max();
            var span = (int)(b1 - b0 + 1);
            foreach (var server in new[] { true, false })
            {
                long Err(long b) => byTime.TryGetValue(b, out var x) ? server ? x.E5 : x.E4 : 0;
                var counts = new long[span];
                for (var i = 0; i < span; i++) counts[i] = Err(b0 + i);
                var limit = Threshold(counts, Options.SpikeMinErrors, out var median);
                long total = site.Sum(x => x.N), errs = counts.Sum();
                var usualRate = total == 0 ? 0 : (double)errs / total;
                for (var i = 0; i < span; i++)
                {
                    if (!Hot(i)) continue;
                    var j = i;
                    // Bridge a single quiet interval so one incident is not reported twice.
                    while (j + 1 < span && (Hot(j + 1) || (j + 2 < span && Hot(j + 2)))) j++;
                    long e = 0, n = 0, peak = 0;
                    for (var k = i; k <= j; k++) { e += counts[k]; peak = Math.Max(peak, counts[k]); if (byTime.TryGetValue(b0 + k, out var x)) n += x.N; }
                    var s = DateTime.UnixEpoch.AddSeconds((b0 + i) * step);
                    var t = DateTime.UnixEpoch.AddSeconds((b0 + j + 1) * step);
                    result.Add(new Spike(site.Key, server, s, t, e, n, peak, median, f with
                    {
                        Site = site.Key, FromUtc = s < from ? from : s, ToUtc = t > to ? to : t, Status = server ? "5xx" : "4xx, !401",
                    }));
                    i = j;
                }

                // More traffic alone also raises error counts, so the error share must rise too.
                bool Hot(int i) => counts[i] >= limit && byTime.TryGetValue(b0 + i, out var x) && (double)counts[i] / x.N >= Math.Min(0.5, usualRate * 1.2);
            }
        }
        var top = result.OrderByDescending(s => s.Server).ThenByDescending(s => s.Errors).Take(100).ToList();
        for (var i = 0; i < top.Count; i++)
        {
            if (i >= 25) break;
            var (dw, da) = top[i].Drill.Build();
            var urls = store.Query($"SELECT uri_stem, status, count(*) n FROM req WHERE {dw} GROUP BY ALL ORDER BY n DESC LIMIT 3", da,
                r => $"{S(r, 0)} ({L(r, 1)}, {L(r, 2):N0}×)", ct);
            top[i] = top[i] with { TopUrls = string.Join("   ", urls) };
        }
        return top;
    }

    internal static double Threshold(long[] counts, int min, out double median)
    {
        var s = counts.Order().ToArray();
        median = Mid(s);
        var m = median;
        var mad = Mid([.. s.Select(x => (long)Math.Abs(x - m)).Order()]);
        return Math.Max(min, Math.Max(median * 3, median + 6 * 1.4826 * mad));
        static double Mid(long[] x) => x.Length == 0 ? 0 : x.Length % 2 == 1 ? x[x.Length / 2] : (x[x.Length / 2 - 1] + x[x.Length / 2]) / 2.0;
    }

    // ---------------------------------------------------------------- WAF

    public sealed record WafHint(string Site, long Requests, List<(string Ip, double Share)> Top, bool ForwardedLogged);

    /// <summary>Sites where at most three addresses send 95% of requests, or where a forwarded address is logged.</summary>
    public List<WafHint> SuggestWaf(CancellationToken ct = default)
    {
        var rows = store.Query("""
            WITH g AS (SELECT site, c_ip, count(*) n, count(forwarded) f FROM req WHERE NOT httperr AND c_ip IS NOT NULL GROUP BY ALL),
            r AS (SELECT *, sum(n) OVER (PARTITION BY site) t, sum(f) OVER (PARTITION BY site) ft, row_number() OVER (PARTITION BY site ORDER BY n DESC) k FROM g)
            SELECT site, c_ip, n, t, ft FROM r WHERE k <= 3 ORDER BY site, k
            """, [], r => (Site: r.GetString(0), Ip: r.GetString(1), N: L(r, 2), T: L(r, 3), F: L(r, 4)), ct);
        return [.. rows.GroupBy(r => r.Site).Where(g => !(settings.Sites.GetValueOrDefault(g.Key)?.BehindWaf ?? false))
            .Where(g => g.First().T >= 1000 && g.Sum(x => x.N) >= 0.95 * g.First().T)
            .Select(g => new WafHint(g.Key, g.First().T, [.. g.Where(x => x.N >= 0.02 * x.T).Select(x => (x.Ip, 100.0 * x.N / x.T))], g.First().F * 2 > g.First().T))];
    }
}
