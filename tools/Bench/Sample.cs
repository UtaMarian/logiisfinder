using System.Text;

/// <summary>Writes one W3C log with a week of made-up traffic plus known attacks and outages (UTC).</summary>
static class Sample
{
    public static void Write(string path, int mb)
    {
        var r = new Random(42);
        var start = new DateTime(2026, 12, 19);
        const int seconds = 7 * 86400;
        string[] agents = [.. Enumerable.Range(0, 40).Select(i => $"Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/{105 + i}.0.0.0+Safari/537.36"),
            "Mozilla/5.0+(iPhone;+CPU+iPhone+OS+18_5+like+Mac+OS+X)+AppleWebKit/605.1.15+(KHTML,+like+Gecko)+Version/18.5+Mobile/15E148+Safari/604.1",
            "Mozilla/5.0+(X11;+Linux+x86_64;+rv:140.0)+Gecko/20100101+Firefox/140.0", "Mozilla/5.0+(compatible;+Googlebot/2.1;++http://www.google.com/bot.html)"];
        const string attacker = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+Firefox/128.0";
        var extra = new List<(int T, string Line)>();
        string Line(int t, string method, string url, string query, string ip, string ua, string status, int sent, int ms, string user = "-", string referer = "-") =>
            $"{start.AddSeconds(t):yyyy-MM-dd HH:mm:ss} 10.0.0.10 {method} {url} {query} 443 {user} {ip} {ua} {referer} www.example.test {status} {sent} {r.Next(300, 1800)} {ms}\r\n";
        int At(int day, int h, int m) => day * 86400 + h * 3600 + m * 60;
        void Add(int t, string m, string u, string q, string ip, string ua, string st, int ms = 20) => extra.Add((t, Line(t, m, u, q, ip, ua, st, 1245, ms)));

        string[] sqli = ["id=1%27%20OR%20%271%27=%271", "id=1+UNION+ALL+SELECT+NULL,NULL,@@version--", "id=1;WAITFOR+DELAY+%270:0:5%27--", "id=1+AND+1=1", "id=-1%27+UNION+SELECT+table_name,2+FROM+information_schema.tables--"];
        for (var i = 0; i < 400; i++) Add(At(2, 2, 10) + i, "GET", "/products/details.aspx", sqli[i % sqli.Length], "203.0.113.50", "sqlmap/1.8.4#stable+(https://sqlmap.org)", i % 4 == 0 ? "500 0 0" : "404 0 0", i % 5 == 2 ? 5020 : 30);
        for (var i = 0; i < 25; i++) Add(At(4, 16, 20) + i * 9, "GET", "/products/details.aspx", sqli[i % sqli.Length], "203.0.113.51", attacker, i is 12 or 17 ? "200 0 0" : "500 0 0");
        string[] trav = ["file=..%2f..%2f..%2f..%2fwindows%2fwin.ini", "file=..%255c..%255cweb.config", "file=../../../../etc/passwd"];
        for (var i = 0; i < 40; i++) Add(At(4, 23, 5) + i * 3, "GET", "/download.ashx", trav[i % 3], "198.51.100.23", attacker, "403 0 5");
        string[] probes = ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/index.php", "/actuator/env", "/cgi-bin/test.cgi", "/shell.aspx"];
        for (var i = 0; i < 600; i++) Add(At(5, 3, 30) + i / 2, "GET", i < probes.Length ? probes[i] : $"/backup{i}.zip", "-", "198.51.100.77", attacker, "404 0 2");
        for (var i = 0; i < 500; i++) Add(At(5, 20, 0) + i, "POST", "/account/login", "-", "203.0.113.99", attacker, i == 499 ? "302 0 0" : "200 0 0", 140);
        for (var i = 0; i < 80; i++) Add(At(6, 11, 0) + i * 3, "GET", "/secure/", "-", "198.51.100.140", attacker, "401 1 1326");
        extra.Sort((a, b) => a.T.CompareTo(b.T));

        string Normal(int t)
        {
            var ip = $"100.{r.Next(64, 128)}.{r.Next(40)}.{r.Next(1, 255)}";
            var ua = agents[r.Next(agents.Length)];
            var k = r.Next(1000);
            var ms = (int)(-Math.Log(1 - r.NextDouble()) * 60) + 1;
            var (m, u, q) = k switch
            {
                < 380 => ("GET", $"/content/{(k % 2 == 0 ? "js" : "css")}/bundle{r.Next(30)}.{(k % 2 == 0 ? "js" : "css")}", "-"),
                < 620 => ("GET", $"/products/item-{r.Next(4000)}", "-"),
                < 740 => ("GET", "/search", $"q=term{r.Next(3000)}&page={r.Next(1, 6)}"),
                < 860 => ("GET", $"/api/v{r.Next(1, 3)}/orders/{r.Next(50000)}", "-"),
                < 940 => ("GET", "/", "-"), < 975 => ("POST", "/checkout", "-"), < 990 => ("POST", "/account/login", "-"),
                < 996 => ("GET", "/reports/export.aspx", $"month={r.Next(1, 13)}"), _ => ("GET", "/intranet/default.aspx", "-"),
            };
            if (u.StartsWith("/reports")) ms = ms * 40 + 2000;
            var s = r.Next(1000);
            var st = u.StartsWith("/intranet") ? (s % 3) switch { 0 => "401 2 5", 1 => "401 1 2148074254", _ => "200 0 0" }
                : m == "POST" && u.StartsWith("/account") ? "302 0 0" : s < 880 ? "200 0 0" : s < 960 ? "304 0 0" : s < 978 ? "301 0 0" : s < 998 ? "404 0 2" : "500 0 0";
            if (u == "/checkout" && t >= At(1, 10, 15) && t < At(1, 10, 35)) { st = "500 0 0"; ms = 30000 + r.Next(500); }
            if (t >= At(3, 14, 0) && t < At(3, 14, 10) && s % 10 < 6) { st = "503 0 0"; ms = 1; }
            return Line(t, m, u, q, ip, ua, st, r.Next(200, 80000), ms, st == "200 0 0" && u.StartsWith("/intranet") ? $"EXAMPLE\\user{r.Next(60)}" : "-", $"https://www.example.test/products/item-{r.Next(4000)}");
        }

        var average = Enumerable.Range(0, 20000).Average(_ => Normal(0).Length);
        var perSecond = ((long)mb << 20) / average / seconds;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using var w = new StreamWriter(path, false, new UTF8Encoding(false), 1 << 20);
        w.Write("#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-12-19 00:00:00\r\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) cs-host sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\r\n");
        double due = 0;
        var next = 0;
        for (var t = 0; t < seconds; t++)
        {
            // Quiet at night, busiest in the afternoon; averages to 1 over a day.
            due += perSecond * (1 - 0.7 * Math.Cos(2 * Math.PI * (t % 86400 / 86400.0 - 0.1)));
            for (; due >= 1; due--) w.Write(Normal(t));
            for (; next < extra.Count && extra[next].T <= t; next++) w.Write(extra[next].Line);
        }
    }
}
