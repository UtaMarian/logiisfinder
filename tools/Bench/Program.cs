using System.Diagnostics;
using System.Text;
using IISLogFinder.Core;

// Usage: Bench gen <folder> <files> <MB per file>   |   Bench run <log folder> <data folder>
if (args.Length < 3) { Console.WriteLine("gen <folder> <files> <MB> | sample <file> <MB> | run <logs> <data>"); return; }
if (args[0] == "sample") { Sample.Write(args[1], int.Parse(args[2])); return; }
if (args[0] == "gen") { Gen(args[1], int.Parse(args[2]), int.Parse(args[3])); return; }

var data = args[2];
using var store = new Store(data);
var settings = new AppSettings();
var rules = RuleSet.Parse(RuleSet.DefaultJson());
var src = LogSources.Expand([args[1]], []);
var bytes = src.Sum(s => s.Length);
var p = new ImportProgress();
var sw = Stopwatch.StartNew();
new Importer(store, settings, rules).Run(src, "default", p, default);
var t = sw.Elapsed.TotalSeconds;
Console.WriteLine($"import   {bytes / 1048576.0,8:N0} MB {p.Rows,12:N0} rows in {t:N1}s = {bytes / 1048576.0 / t:N0} MB/s, {p.Rows / t:N0} rows/s; failed {p.Results.Count(r => r.Status == ImportStatus.Failed)}; skipped {p.Results.Sum(r => r.Skipped)}");
Console.WriteLine($"database {store.SizeOnDisk() / 1048576.0,8:N0} MB = {100.0 * store.SizeOnDisk() / Math.Max(1, bytes):N0}% of the logs; peak memory {Process.GetCurrentProcess().PeakWorkingSet64 / 1048576:N0} MB");
var a = new Analytics(store, settings, rules);
var (min, max, _) = store.Extent()!.Value;
void Time(string name, Func<object> f) { sw.Restart(); var r = f(); Console.WriteLine($"{name,-34}{sw.Elapsed.TotalMilliseconds,8:N0} ms   {r}"); }
Time("page of newest", () => a.Search(new(), "Newest first", 500, 0).Count);
Time("page of slowest", () => a.Search(new(), "Slowest first", 500, 0).Count);
Time("count status 5xx", () => a.Count(new() { Status = "5xx" }));
Time("search one IP", () => a.Count(new() { Ip = "20.7.7.7" }));
Time("url contains", () => a.Count(new() { Url = "checkout" }));
Time("free text, all columns", () => a.Count(new() { Text = "promo77" }));
Time("url regex", () => a.Count(new() { Url = "re:/api/v\\d+/orders/\\d+7$" }));
Time("dashboard summary", () => a.Summarize(new()).Requests);
Time("dashboard series", () => a.Series(new(), min, max.AddSeconds(1), default).Buckets.Count);
Time("top URLs", () => a.Top(new(), "URL").Count);
Time("top IPs", () => a.Top(new(), "Client IP").Count);
Time("security", () => string.Join(", ", a.Security(new()).GroupBy(x => x.Kind).Select(g => $"{g.Key} {g.Count()}")));
Time("spikes", () => a.Spikes(new(), min, max.AddSeconds(1)).Count);
if (args.Contains("--list"))
{
    foreach (var f in a.Security(new())) Console.WriteLine($"  {f.Severity} {f.Kind,-14}{f.Actor,-17}{f.Count,6}  {f.First:MM-dd HH:mm}  {f.Reason}; {f.Outcome}");
    foreach (var s in a.Spikes(new(), min, max.AddSeconds(1))) Console.WriteLine($"  {s.Kind} {s.Start:MM-dd HH:mm}-{s.End:HH:mm} {s.Errors,6}  {s.TopUrls}");
}
Time("WAF hint", () => a.SuggestWaf().Count);

static void Gen(string dir, int files, int mb)
{
    string[] uas = [.. Enumerable.Range(0, 60).Select(i => $"Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/{80 + i}.0.{i * 37 % 9999}.0+Safari/537.36")];
    Parallel.For(0, files, new ParallelOptions { MaxDegreeOfParallelism = 4 }, f =>
    {
        var r = new Random(1000 + f);
        var day = new DateTime(2026, 1, 1).AddDays(f / 2);
        var folder = Path.Combine(dir, "W3SVC" + (f % 2 + 1));
        Directory.CreateDirectory(folder);
        using var w = new StreamWriter(Path.Combine(folder, $"u_ex{day:yyMMdd}.log"), false, new UTF8Encoding(false), 1 << 20);
        w.Write($"#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: {day:yyyy-MM-dd} 00:00:00\r\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) cs-host sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\r\n");
        long target = (long)mb << 20, n = 0;
        var estimate = target / 330;
        for (long i = 0; n < target; i++)
        {
            var sec = Math.Min(86399, i * 86400 / estimate);
            var k = r.Next(100);
            var stem = k < 35 ? $"/static/js/app{r.Next(40)}.js" : k < 60 ? $"/api/v{r.Next(1, 3)}/orders/{r.Next(200000)}" : k < 80 ? $"/products/item-{r.Next(5000)}" : k < 82 ? "/checkout" : "/";
            var q = k is >= 60 and < 80 ? $"utm=promo{r.Next(100)}&sid={r.Next():x8}" : "-";
            var st = r.Next(1000) switch { < 900 => "200 0 0", < 950 => "304 0 0", < 980 => "404 0 2", < 995 => "302 0 0", _ => "500 0 0" };
            if (sec is > 43200 and < 43800 && stem == "/checkout") st = "500 0 64";
            var ip = $"20.{r.Next(20)}.{r.Next(50)}.{r.Next(1, 100)}";
            if (r.Next(100_000) == 0) { ip = "66.6.6.6"; stem = "/products"; q = "id=1%27%20or%201=1--"; }
            var line = $"{day:yyyy-MM-dd} {sec / 3600:00}:{sec / 60 % 60:00}:{sec % 60:00} 10.0.0.5 {(k > 95 ? "POST" : "GET")} {stem} {q} 443 - {ip} {uas[r.Next(uas.Length)]} https://www.example.test/products/item-{r.Next(500)} www.example.test {st} {r.Next(300, 90000)} {r.Next(300, 2000)} {(int)(-Math.Log(1 - r.NextDouble()) * 80)}\r\n";
            w.Write(line); n += line.Length;
        }
    });
}
