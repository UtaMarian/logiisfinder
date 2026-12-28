using System.IO.Compression;
using System.Text;
using System.Text.Json;
using IISLogFinder.Core;
using Xunit;

namespace IISLogFinder.Tests;

public sealed class Env : IDisposable
{
    public readonly string Dir = Directory.CreateTempSubdirectory("iislf").FullName;
    public readonly Store Store;
    public readonly AppSettings Settings = new();
    public readonly RuleSet Rules = RuleSet.Parse(RuleSet.DefaultJson());
    public Env() => Store = new Store(Path.Combine(Dir, "db"), 2, 512);
    public Analytics Analytics => new(Store, Settings, Rules);

    public const string Head = "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-03-01 00:00:00\r\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n";
    public const string HeadXff = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For\r\n";

    public static string Row(string time, string method = "GET", string stem = "/", string query = "-", string ip = "1.2.3.4", string ua = "Mozilla/5.0", string status = "200 0 0", int ms = 10, string user = "-") =>
        $"2026-03-01 {time} 10.0.0.1 {method} {stem} {query} 443 {user} {ip} {ua} - {status} {ms}\r\n";
    public static string RowX(string time, string xff, string ip = "10.9.9.9", string ua = "Mozilla/5.0", string stem = "/", string status = "200 0 0", string method = "GET") =>
        $"2026-03-01 {time} 10.0.0.1 {method} {stem} - 443 - {ip} {ua} {status} 5 {xff}\r\n";

    public string Write(string name, string text)
    {
        var p = Path.Combine(Dir, name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, text, new UTF8Encoding(false));
        return p;
    }

    public List<ImportResult> Import(params string[] paths)
    {
        var p = new ImportProgress();
        var denied = new List<string>();
        new Importer(Store, Settings, Rules).Run(LogSources.Expand(paths, denied), "default", p, default);
        Assert.Empty(denied);
        Assert.Equal(p.FilesTotal, p.FilesDone);
        Assert.Equal(p.BytesTotal, p.BytesDone);
        return [.. p.Results];
    }
    public long Count(LogFilter? f = null) => Analytics.Count(f ?? new LogFilter());
    public void Dispose() { Store.Dispose(); try { Directory.Delete(Dir, true); } catch (IOException) { } }
}

public class ImportTests
{
    [Fact]
    public void Imports_values_and_keeps_utc()
    {
        using var e = new Env();
        e.Import(e.Write("W3SVC7/u_ex260301.log", Env.Head + Env.Row("23:59:58", stem: "/a.aspx", query: "id=1", status: "404 7 2", ms: 123, user: @"DOM\bob")));
        var r = Assert.Single(e.Analytics.Search(new(), "Newest first", 10, 0));
        Assert.Equal(new DateTime(2026, 3, 1, 23, 59, 58), r.Ts);
        Assert.Equal(("W3SVC7", "/a.aspx", "id=1", 404, 7, 123L, @"DOM\bob", "1.2.3.4"), (r.Site, r.Stem, r.Query, r.Status, r.SubStatus, r.TimeTaken, r.User, r.ClientIp));
        Assert.Equal("404.7", r.StatusFull);
        Assert.Equal("Blocked file extension", r.StatusMeaning);
        Assert.Null(r.Referer);
        Assert.Equal(1, e.Count(new() { FromUtc = new(2026, 3, 1, 23, 59, 58, DateTimeKind.Utc), ToUtc = new(2026, 3, 2, 0, 0, 0, DateTimeKind.Utc) }));
        Assert.Equal(0, e.Count(new() { ToUtc = new(2026, 3, 1, 23, 59, 58, DateTimeKind.Utc) }));
    }

    [Fact]
    public void Follows_field_changes_and_drops_cookies()
    {
        using var e = new Env();
        var r = Assert.Single(e.Import(e.Write("a.log", Env.Head + Env.Row("00:00:01") +
            "#Fields: date time c-ip cs-uri-stem cs(Cookie) sc-status X-Custom\r\n2026-03-01 00:00:02 9.9.9.9 /new SESSION=secret 500 abc\r\nbroken line\r\n")));
        Assert.Equal((2, 1), (r.Rows, r.Skipped));
        var n = e.Analytics.Search(new() { Url = "/new" }, "Newest first", 10, 0).Single();
        Assert.Equal(("9.9.9.9", 500, "X-Custom=abc"), (n.ClientIp, n.Status, n.Extra));
    }

    [Fact]
    public void Growing_file_imports_only_new_lines()
    {
        using var e = new Env();
        var first = Env.Head + Env.Row("00:00:01") + Env.Row("00:00:02");
        var p = e.Write("g.log", first);
        Assert.Equal(ImportStatus.Imported, e.Import(p)[0].Status);
        Assert.Equal(ImportStatus.Duplicate, e.Import(p)[0].Status);
        // Unfinished last line of a log in use must wait.
        File.AppendAllText(p, Env.Row("00:00:03") + "2026-03-01 00:00:04 10.0.0.1 GET /par");
        Assert.Equal(1, e.Import(p)[0].Rows);
        File.AppendAllText(p, "tial - 443 - 1.1.1.1 UA - 200 0 0 5\r\n");
        var r = e.Import(p)[0];
        Assert.Equal((ImportStatus.Continued, 1L), (r.Status, r.Rows));
        Assert.Equal(1, e.Count(new() { Url = "=/partial" }));
        // Grow well past the 4 KB fingerprint, then check again.
        File.AppendAllText(p, string.Concat(Enumerable.Range(0, 200).Select(i => Env.Row($"01:00:{i % 60:00}"))));
        Assert.Equal(200, e.Import(p)[0].Rows);
        Assert.Equal(ImportStatus.Duplicate, e.Import(p)[0].Status);
        Assert.Equal(204, e.Count());
        Assert.Single(e.Store.Files());
    }

    [Theory]
    [InlineData(2)]
    [InlineData(300)]
    public void Archive_copy_is_a_duplicate_and_a_longer_archive_continues(int rows)
    {
        using var e = new Env();
        var text = Env.Head + string.Concat(Enumerable.Range(0, rows).Select(i => Env.Row($"02:{i / 60:00}:{i % 60:00}")));
        e.Import(e.Write("z.log", text));
        string Gz(string n, string t) { var g = Path.Combine(e.Dir, n); using var s = new GZipStream(File.Create(g), CompressionLevel.Fastest); s.Write(Encoding.UTF8.GetBytes(t)); return g; }
        Assert.Equal(ImportStatus.Duplicate, e.Import(Gz("same.gz", text))[0].Status);
        var more = e.Import(Gz("more.gz", text + Env.Row("03:00:00")))[0];
        Assert.Equal((ImportStatus.Continued, 1L), (more.Status, more.Rows));
        Assert.Equal(ImportStatus.Duplicate, e.Import(Gz("again.gz", text + Env.Row("03:00:00")))[0].Status);
        Assert.Equal(rows + 1, e.Count());
    }

    [Fact]
    public void Same_file_twice_in_one_batch_and_zip_sites()
    {
        using var e = new Env();
        var t = Env.Head + string.Concat(Enumerable.Range(0, 100).Select(i => Env.Row($"02:00:{i % 60:00}")));
        var a = e.Write("x/a.log", t); e.Write("x/b.log", t);
        var res = e.Import(Path.Combine(e.Dir, "x"));
        Assert.Equal([ImportStatus.Imported, ImportStatus.Duplicate], res.Select(r => r.Status).Order());
        var zip = Path.Combine(e.Dir, "logs.zip");
        using (var z = ZipFile.Open(zip, ZipArchiveMode.Create))
            using (var w = new StreamWriter(z.CreateEntry("W3SVC2/u.log").Open())) w.Write(Env.Head + Env.Row("05:00:00", stem: "/zip"));
        e.Import(zip);
        Assert.Equal(1, e.Count(new() { Site = "W3SVC2" }));
        Assert.Equal(101, e.Count());
    }

    [Fact]
    public void Short_logs_with_the_same_start_from_different_sites_are_both_kept()
    {
        using var e = new Env();
        e.Import(e.Write("W3SVC1/u.log", Env.Head + Env.Row("00:00:01")));
        e.Import(e.Write("W3SVC2/u.log", Env.Head + Env.Row("00:00:01")));
        Assert.Equal(2, e.Count());
    }

    [Fact]
    public void Null_padding_and_open_files_are_handled()
    {
        using var e = new Env();
        var p = Path.Combine(e.Dir, "n.log");
        using var f = new FileStream(p, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
        f.Write(Encoding.UTF8.GetBytes(Env.Head + Env.Row("00:00:01"))); f.Write(new byte[5000]); f.Flush();
        Assert.Equal(1, e.Import(p)[0].Rows);
        f.Write(Encoding.UTF8.GetBytes(Env.Row("00:00:02"))); f.Flush();
        Assert.Equal(1, e.Import(p)[0].Rows);
        Assert.Equal(2, e.Count());
    }

    [Fact]
    public void Failed_files_leave_nothing_behind()
    {
        using var e = new Env();
        Assert.Equal(ImportStatus.Failed, e.Import(e.Write("no.log", "hello\r\nworld\r\n"))[0].Status);
        Assert.Equal(ImportStatus.Failed, e.Import(e.Write("long.log", Env.Head + Env.Row("00:00:01") + new string('x', 5 << 20)))[0].Status);
        Assert.Equal(0, e.Count());
        Assert.Empty(e.Store.Files());
    }

    [Fact]
    public void Cancel_rolls_back()
    {
        using var e = new Env();
        var p = e.Write("c.log", Env.Head + string.Concat(Enumerable.Repeat(Env.Row("00:00:01"), 50_000)));
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => new Importer(e.Store, e.Settings, e.Rules).Run(LogSources.Expand([p], []), "d", new(), cts.Token));
        Assert.Equal(0, e.Count());
    }

    [Fact]
    public void HttpErr_log()
    {
        using var e = new Env();
        e.Import(e.Write("httperr1.log", "#Software: Microsoft HTTP API 2.0\r\n#Version: 1.0\r\n#Date: 2026-03-01 10:00:00\r\n#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename\r\n" +
            "2026-03-01 10:00:01 5.5.5.5 50000 10.0.0.1 443 HTTP/1.1 GET /..%5c../win.ini?x=1 - 400 3 URL DefaultAppPool\r\n2026-03-01 10:00:02 5.5.5.5 50000 10.0.0.1 443 - - - - - - Timer_ConnectionIdle -\r\n"));
        Assert.Equal(2, e.Count(new() { HttpErr = true }));
        var r = e.Analytics.Search(new() { Reason = "=URL" }, "Newest first", 5, 0).Single();
        Assert.Equal(("W3SVC3", "x=1", Tag.Traversal), (r.Site, r.Query, r.Tags));
        Assert.Equal(0, e.Analytics.Summarize(new()).Requests);
    }

    [Fact]
    public void Retention_deletes_old_rows_without_reimport()
    {
        using var e = new Env();
        var p = e.Write("r.log", Env.Head + Env.Row("00:00:01") + Env.Row("10:00:00"));
        e.Import(p);
        Assert.Equal(1, e.Store.DeleteBefore(new DateTime(2026, 3, 1, 5, 0, 0, DateTimeKind.Utc)));
        e.Import(p);
        Assert.Equal(1, e.Count());
        e.Store.Clear(null);
        Assert.Equal(2, e.Import(p)[0].Rows);
    }
}

public class ClientIpTests
{
    static ClientIpResolver R(params string[] p) => new(new SiteSettings { BehindWaf = true, Proxies = [.. p] });

    [Theory]
    [InlineData("10.9.9.9", "8.8.8.8", "8.8.8.8", Via.Resolved)]
    [InlineData("10.9.9.9", "6.6.6.6,+8.8.8.8", "8.8.8.8", Via.Resolved)]           // the left entry can be forged
    [InlineData("10.9.9.9", "8.8.8.8,+10.9.1.1", "8.8.8.8", Via.Resolved)]          // two trusted hops
    [InlineData("10.9.9.9", "8.8.8.8:51234", "8.8.8.8", Via.Resolved)]
    [InlineData("10.9.9.9", "[2001:db8::1]:443", "2001:db8::1", Via.Resolved)]
    [InlineData("10.9.9.9", "2001:db8::1", "2001:db8::1", Via.Resolved)]
    [InlineData("10.9.9.9", null, "10.9.9.9", Via.Hidden)]
    [InlineData("10.9.9.9", "unknown", "10.9.9.9", Via.Hidden)]
    [InlineData("7.7.7.7", "8.8.8.8", "7.7.7.7", Via.Direct)]                       // untrusted peer sends the header
    public void Resolves(string c, string? xff, string ip, Via via) => Assert.Equal((ip, via), R("10.9.0.0/16").Resolve(c, xff));

    [Fact] public void Off_by_default() => Assert.Equal(("10.9.9.9", Via.Direct), new ClientIpResolver(null).Resolve("10.9.9.9", "8.8.8.8"));
    [Theory] [InlineData("10.0.0.0/33")] [InlineData("abc")] [InlineData("10.0.0.0/x")]
    public void Rejects_bad_ranges(string s) => Assert.Throws<FormatException>(() => R(s));

    [Fact]
    public void Changing_waf_settings_updates_existing_rows()
    {
        using var e = new Env();
        e.Import(e.Write("W3SVC1/x.log", Env.HeadXff + Env.RowX("00:00:01", "8.8.8.8") + Env.RowX("00:00:02", "-") + Env.RowX("00:00:03", "9.9.9.9", ip: "7.7.7.7")));
        var s = new SiteSettings { BehindWaf = true, Proxies = ["10.9.9.9"] };
        Assert.Equal(2, Reprocess.ClientIps(e.Store, "W3SVC1", s));
        Assert.Equal(["7.7.7.7", "10.9.9.9", "8.8.8.8"], e.Analytics.Search(new(), "Newest first", 9, 0).Select(r => r.ClientIp));
        Assert.Equal(0, Reprocess.ClientIps(e.Store, "W3SVC1", s));
        Reprocess.ClientIps(e.Store, "W3SVC1", new SiteSettings());
        Assert.Equal(2, e.Count(new() { Ip = "10.9.9.9" }));
    }
}

public class DetectorTests
{
    static readonly RuleSet Rules = RuleSet.Parse(RuleSet.DefaultJson());

    [Theory]
    [InlineData("/p", "id=1'+OR+'1'='1", Tag.Sqli)]
    [InlineData("/p", "id=1%27%20or%201%3D1--", Tag.Sqli)]
    [InlineData("/p", "id=1%2527%2520or%25201%253D1", Tag.Sqli)]
    [InlineData("/p", "id=-1+UNION/**/ALL/**/SELECT+null,null", Tag.Sqli)]
    [InlineData("/p", "id=1;WAITFOR+DELAY+'0:0:5'", Tag.Sqli)]
    [InlineData("/p", "id=1;exec+xp_cmdshell('dir')", Tag.Sqli)]
    [InlineData("/p", "q=1+and+1=1", Tag.Sqli)]
    [InlineData("/p", "f=..%2f..%2f..%2fetc%2fpasswd", Tag.Traversal)]
    [InlineData("/p", "f=..%255c..%255cwindows", Tag.Traversal)]
    [InlineData("/scripts/..%c0%af../winnt", null, Tag.Traversal)]
    [InlineData("/.env", null, Tag.Scanner)]
    [InlineData("/.git/config", null, Tag.Scanner)]
    public void Detects(string stem, string? q, Tag tag) => Assert.True(new Detector(Rules).Inspect(stem, q, null).Tags.HasFlag(tag));

    [Theory]
    [InlineData("/search", "q=credit+union+select+account")]
    [InlineData("/search", "q=O'Brien+and+Sons")]
    [InlineData("/search", "q=drop+table+lamps;color=red")]
    [InlineData("/products/select-union.html", "sort=price&order=desc")]
    [InlineData("/environment/index.html", "a=1&b=2")]
    [InlineData("/news/hydration", "q=sleep+better")]
    [InlineData("/api", "filter=name+eq+'x'")]
    [InlineData("/x", "date=2026-01-01&v=1.2..3")]
    public void Ignores_normal_requests(string stem, string q) =>
        Assert.Equal(Tag.None, new Detector(Rules).Inspect(stem, q, "Mozilla/5.0+(Windows+NT+10.0)+Chrome/140").Tags);

    [Fact] public void Finds_scanner_agent() => Assert.Equal((Tag.Scanner, (byte)3), new Detector(Rules).Inspect("/", null, "sqlmap/1.8#stable") is var v ? (v.Tags, v.Severity) : default);

    [Theory]
    [InlineData("""{"rules":[]}""")]
    [InlineData("""{"rules":[{"id":"a","category":"sqli","any":["x"],"pattern":"("}]}""")]
    [InlineData("""{"rules":[{"id":"a","category":"nope","any":["x"],"pattern":"x"}]}""")]
    [InlineData("""{"rules":[{"id":"a","category":"sqli","any":[],"pattern":"x"}]}""")]
    public void Bad_rule_files_are_rejected(string json) => Assert.Throws<FormatException>(() => RuleSet.Parse(json));

    [Fact]
    public void Rules_can_be_reapplied()
    {
        using var e = new Env();
        e.Import(e.Write("a.log", Env.Head + Env.Row("00:00:01", stem: "/special") + Env.Row("00:00:02", stem: "/.env")));
        var r = RuleSet.Parse("""{"rules":[{"id":"mine","category":"scanner","severity":2,"target":"path","name":"Mine","any":["special"],"pattern":"special"}]}""");
        Assert.Equal(2, Reprocess.Rules(e.Store, r));
        Assert.Equal("/special", e.Analytics.Search(new() { Tags = Tag.Scanner }, "Newest first", 9, 0).Single().Stem);
    }
}

public class FilterTests
{
    static Env Data()
    {
        var e = new Env();
        e.Import(e.Write("f.log", Env.Head + Env.Row("00:00:01", stem: "/Home/Index", ip: "10.0.0.5", status: "200 0 0") + Env.Row("00:00:02", stem: "/a_b", ip: "10.0.1.5", status: "401 1 1326", ms: 900)
            + Env.Row("00:00:03", "POST", "/axb", "q=50%", "192.168.1.77", "My+Agent/1.0", "404 0 2") + Env.Row("00:00:04", stem: "/it's,here", ip: "2001:db8::5", status: "503 0 0")));
        return e;
    }

    [Theory]
    [InlineData("Status", "4xx", 2)] [InlineData("Status", "401.1", 1)] [InlineData("Status", "4xx,!404", 1)] [InlineData("Status", "500-599, 200", 2)] [InlineData("Status", "!200", 3)]
    [InlineData("Url", "home", 1)] [InlineData("Url", "a_b", 1)] [InlineData("Url", "/a?b", 2)] [InlineData("Url", "/a*", 2)] [InlineData("Url", "re:^/a(_|x)b$", 2)] [InlineData("Url", "=/home/index", 1)]
    [InlineData("Url", "=\"/it's,here\"", 1)] [InlineData("Url", "'; DROP TABLE req; --", 0)] [InlineData("Query", "50%", 1)] [InlineData("Query", "=\"\"", 3)] [InlineData("Query", "!50%", 3)]
    [InlineData("Ip", "10.0.", 2)] [InlineData("Ip", "10.0.0.0/24", 1)] [InlineData("Ip", "10.0.0.0/8,2001:db8::5", 3)] [InlineData("Ip", "192.168.1.64/27", 1)] [InlineData("Ip", "!10.0.0.0/8", 2)] [InlineData("Ip", "*.5", 2)]
    [InlineData("Agent", "my agent", 1)] [InlineData("Method", "post", 1)] [InlineData("Text", "my agent", 1)] [InlineData("Text", "a_b", 1)]
    public void Filters(string field, string value, int expected)
    {
        using var e = Data();
        var f = field switch
        {
            "Status" => new LogFilter { Status = value }, "Url" => new() { Url = value }, "Query" => new() { Query = value }, "Ip" => new() { Ip = value },
            "Agent" => new() { Agent = value }, "Method" => new() { Method = value }, _ => new LogFilter { Text = value },
        };
        Assert.Equal(expected, e.Count(f));
        Assert.Equal(expected, e.Analytics.Search(f, "Slowest first", 100, 0).Count);
        Assert.Equal(4, e.Count());
    }

    [Theory] [InlineData("abc")] [InlineData("4x")] [InlineData("99")]
    public void Bad_status_explains(string s) => Assert.Contains("is not a status", Assert.Throws<FormatException>(() => new LogFilter { Status = s }.Build()).Message);

    [Fact]
    public void Paging_covers_every_row_once()
    {
        using var e = new Env();
        e.Import(e.Write("p.log", Env.Head + string.Concat(Enumerable.Range(0, 250).Select(i => Env.Row("00:00:01", stem: $"/{i}")))));
        var all = Enumerable.Range(0, 3).SelectMany(p => e.Analytics.Search(new(), "Newest first", 100, p * 100)).Select(r => r.RowId).ToList();
        Assert.Equal(250, all.Distinct().Count());
        Assert.Equal(250, all.Count);
    }
}

public class AnalyticsTests
{
    [Fact]
    public void Summary_series_and_top()
    {
        using var e = new Env();
        e.Import(e.Write("s.log", Env.Head + Env.Row("00:00:01", ms: 100) + Env.Row("00:59:59", status: "302 0 0") + Env.Row("02:00:00", status: "500 0 0", ip: "2.2.2.2", stem: "/bad")));
        var s = e.Analytics.Summarize(new());
        Assert.Equal((3, 2, 0, 1), (s.Requests, s.Clients, s.Errors4, s.Errors5));
        var d = new DateTime(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc);
        var (step, b) = e.Analytics.Series(new(), d, d.AddHours(72), TimeSpan.FromHours(2));
        Assert.Equal(TimeSpan.FromHours(1), step);
        Assert.Equal(72, b.Count);
        Assert.Equal((2, 0, 1), (b[0].Total, b[1].Total, b[2].S5));
        var day = e.Analytics.Series(new(), d, d.AddDays(90), TimeSpan.FromHours(2)).Buckets;
        Assert.Equal(d.AddHours(-2), day[0].Start);
        Assert.Equal(3, day.Sum(x => x.Total));
        Assert.Equal("/bad", e.Analytics.Top(new(), "URL", "Most 5xx errors")[0].Value);
        foreach (var dim in Analytics.Dimensions.Keys) foreach (var o in Analytics.TopOrders.Keys) e.Analytics.Top(new(), dim, o);
    }

    [Fact]
    public void Security_findings()
    {
        using var e = new Env();
        var t = new StringBuilder(Env.Head);
        t.Append(Env.Row("01:00:00", stem: "/p", query: "id=1'+or+'1'='1", ip: "6.6.6.6", status: "500 0 0"));
        for (var i = 0; i < 40; i++) t.Append(Env.Row($"02:00:{i:00}", stem: $"/old{i}", ip: "7.7.7.7", status: "404 0 2"));
        for (var i = 0; i < 12; i++) t.Append(Env.Row($"03:00:{i:00}", stem: "/secure", ip: "8.8.8.8", status: "401 1 1326"));
        for (var i = 0; i < 25; i++) t.Append(Env.Row($"04:00:{i:00}", "POST", "/account/login", ip: "9.9.9.9", status: "302 0 0"));
        // Normal traffic that must stay silent: Windows sign-in handshakes, a page with a few broken links, a user logging in.
        for (var i = 0; i < 50; i++) t.Append(Env.Row($"05:00:{i:00}", stem: "/intranet", ip: "10.1.1.1", status: i % 2 == 0 ? "401 2 5" : "401 1 2148074254"));
        for (var i = 0; i < 50; i++) t.Append(Env.Row($"06:00:{i:00}", stem: "/missing.png", ip: "10.1.1.2", status: "404 0 2"));
        for (var i = 0; i < 3; i++) t.Append(Env.Row($"07:00:{i:00}", "POST", "/account/login", ip: "10.1.1.3"));
        e.Import(e.Write("W3SVC1/s.log", t.ToString()));
        var f = e.Analytics.Security(new());
        Assert.Equal([(FindingKind.SqlInjection, "6.6.6.6"), (FindingKind.Scanner, "7.7.7.7"), (FindingKind.BruteForce, "8.8.8.8"), (FindingKind.BruteForce, "9.9.9.9")],
            f.Select(x => (x.Kind, x.ClientIp!)).OrderBy(x => x.Item2));
        Assert.All(f, x => Assert.Equal(x.Count, e.Count(x.Drill)));
        Assert.Contains("server error", f.Single(x => x.Kind == FindingKind.SqlInjection).Outcome);
    }

    [Fact]
    public void Hidden_clients_are_split_by_agent_and_marked()
    {
        using var e = new Env();
        e.Settings.Sites["W3SVC1"] = new() { BehindWaf = true, Proxies = ["10.9.9.9"] };
        var t = new StringBuilder(Env.HeadXff);
        for (var i = 0; i < 59; i++) t.Append(Env.RowX($"01:00:{i:00}", "-", ua: "attacker", stem: "/login", method: "POST")).Append(Env.RowX($"01:01:{i:00}", "-", ua: "attacker", stem: "/login", method: "POST"));
        for (var i = 0; i < 30; i++) t.Append(Env.RowX($"01:00:{i:00}", "-", ua: "browser", stem: "/login", method: "POST"));
        e.Import(e.Write("W3SVC1/h.log", t.ToString()));
        var f = Assert.Single(e.Analytics.Security(new()));
        Assert.True(f.HiddenByWaf);
        Assert.Equal(("attacker", 1, 118L), (f.Agent, f.Severity, e.Count(f.Drill)));
    }

    [Fact]
    public void Spikes_find_the_incident_only()
    {
        using var e = new Env();
        var t = new StringBuilder(Env.Head);
        for (var m = 0; m < 600; m++)
        {
            var bad = m is >= 300 and < 315;
            for (var i = 0; i < 10; i++) t.Append(Env.Row($"{m / 60:00}:{m % 60:00}:{i:00}", stem: bad ? "/checkout" : "/", status: bad && i < 8 ? "500 0 0" : i == 0 && m % 7 == 0 ? "404 0 2" : "200 0 0"));
        }
        e.Import(e.Write("k.log", t.ToString()));
        var d = new DateTime(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc);
        var s = Assert.Single(e.Analytics.Spikes(new(), d, d.AddDays(1)));
        Assert.True(s.Server);
        Assert.Equal((d.AddHours(5), 120L), (s.Start, s.Errors));
        Assert.Contains("/checkout", s.TopUrls);
        Assert.Equal(120, e.Count(s.Drill));
    }

    [Fact]
    public void Suggests_waf()
    {
        using var e = new Env();
        e.Import(e.Write("W3SVC1/w.log", Env.HeadXff + string.Concat(Enumerable.Repeat(Env.RowX("00:00:01", "8.8.8.8"), 1200))));
        e.Import(e.Write("W3SVC2/w.log", Env.Head + string.Concat(Enumerable.Range(0, 1200).Select(i => Env.Row("00:00:01", ip: $"5.5.{i % 40}.1")))));
        var h = Assert.Single(e.Analytics.SuggestWaf());
        Assert.Equal(("W3SVC1", "10.9.9.9", true), (h.Site, h.Top[0].Ip, h.ForwardedLogged));
    }
}

public class ExportTests
{
    static string[] All => [.. Exporter.Columns.Select(c => c.Name)];
    static Env Data()
    {
        var e = new Env();
        e.Import(e.Write("e.log", Env.Head + Env.Row("00:00:01", stem: "/a,b", query: "token=abc&x=1", ip: "1.2.3.4", user: "bob") + Env.Row("00:00:02", stem: "/é\u0001", query: "=cmd|calc", ip: "2001:db8::5", ua: "\"q\"")));
        return e;
    }
    static string Run(Env e, ExportFormat f, bool mask, string[]? cols = null)
    {
        var p = Path.Combine(e.Dir, "out." + f);
        Assert.Equal(2, Exporter.Run(e.Store, new(), cols ?? All, f, mask, p));
        Assert.False(File.Exists(p + ".partial"));
        return p;
    }

    [Fact]
    public void Csv_quotes_and_blocks_formulas()
    {
        using var e = Data();
        var l = File.ReadAllLines(Run(e, ExportFormat.Csv, false, ["time_utc", "url", "query", "user_agent", "status"]));
        Assert.Equal("time_utc,url,query,status,user_agent", l[0]);
        Assert.Equal("2026-03-01 00:00:01,\"/a,b\",token=abc&x=1,200,Mozilla/5.0", l[1]);
        Assert.Contains(",'=cmd|calc,200,\"\"\"q\"\"\"", l[2]);
    }

    [Fact]
    public void Json_is_valid()
    {
        using var e = Data();
        using var d = JsonDocument.Parse(File.ReadAllText(Run(e, ExportFormat.Json, false)));
        Assert.Equal(("2026-03-01T00:00:01Z", 200), (d.RootElement[0].GetProperty("time_utc").GetString(), d.RootElement[0].GetProperty("status").GetInt32()));
        var lines = File.ReadAllLines(Run(e, ExportFormat.NdJson, false));
        Assert.Equal(2, lines.Length);
        Assert.All(lines, x => JsonDocument.Parse(x).Dispose());
    }

    [Theory] [InlineData(ExportFormat.Csv)] [InlineData(ExportFormat.NdJson)]
    public void Masking_removes_personal_data(ExportFormat f)
    {
        using var e = Data();
        var t = File.ReadAllText(Run(e, f, true));
        foreach (var secret in new[] { "1.2.3.4", "abc", "bob", "db8::5", "cmd" }) Assert.DoesNotContain(secret, t);
        Assert.Contains("1.2.3.x", t);
        Assert.Contains("token=***", t);
    }

    [Fact]
    public void Excel_and_parquet_open()
    {
        using var e = Data();
        using (var z = ZipFile.OpenRead(Run(e, ExportFormat.Excel, false)))
            foreach (var x in z.Entries) { using var s = x.Open(); System.Xml.Linq.XDocument.Load(s); }
        var p = Run(e, ExportFormat.Parquet, true);
        Assert.Equal(2, e.Store.Scalar<long>($"SELECT count(*) FROM read_parquet('{p}') WHERE client_ip LIKE '%x'", []));
    }
}
