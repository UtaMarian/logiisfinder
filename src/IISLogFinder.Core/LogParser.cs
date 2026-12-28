using System.Buffers.Text;
using System.Text;

namespace IISLogFinder.Core;

public sealed class LogRow
{
    public DateTime Ts;
    public bool HttpErr;
    public string? Site, CIp, Forwarded, Method, Stem, Query, Host, Agent, Referer, User, SIp, Protocol, Server, Reason, Extra;
    public ushort? Status, SubStatus, Port;
    public uint? Win32;
    public long? TimeTaken, ScBytes, CsBytes;
}

public enum LineResult { Row, Directive, Skipped, NoFields }

/// <summary>Parses W3C extended log lines (IIS and HTTPERR), following #Fields changes inside a file.</summary>
public sealed class LogParser
{
    enum Col : byte
    {
        Ignore, Date, Time, Site, Server, SIp, Method, Stem, Query, Port, User, CIp, Protocol, Agent, Referer, Host,
        Status, SubStatus, Win32, ScBytes, CsBytes, TimeTaken, Forwarded, Uri, SiteId, Reason, Extra,
    }

    readonly HashSet<string> _realIp;
    readonly ByteStringCache _cache = new();
    Col[] _cols = [];
    string[] _names = [];
    DateTime _headerDate;
    readonly byte[] _lastDate = new byte[10];
    DateTime _lastDateValue;
    bool _httpErr;

    public string? Fields { get; private set; }

    public LogParser(IEnumerable<string> realIpFields) =>
        _realIp = new HashSet<string>(realIpFields, StringComparer.OrdinalIgnoreCase);

    public void SetFields(string list)
    {
        Fields = list;
        _names = list.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        _httpErr = _names.Contains("s-reason", StringComparer.OrdinalIgnoreCase);
        _cols = [.. _names.Select(Map)];
        // Only one column may feed the forwarded address; the settings order does not matter for typical logs.
        var seen = false;
        for (var i = 0; i < _cols.Length; i++)
            if (_cols[i] == Col.Forwarded) { if (seen) _cols[i] = Col.Extra; seen = true; }
    }

    Col Map(string name)
    {
        var n = name.ToLowerInvariant();
        var c = n switch
        {
            "date" => Col.Date, "time" => Col.Time, "s-sitename" => Col.Site, "s-computername" => Col.Server,
            "s-ip" => Col.SIp, "cs-method" => Col.Method, "cs-uri-stem" => Col.Stem, "cs-uri-query" => Col.Query,
            "s-port" => Col.Port, "cs-username" => Col.User, "c-ip" => Col.CIp, "cs-version" => Col.Protocol,
            "cs(user-agent)" => Col.Agent, "cs(referer)" => Col.Referer, "cs-host" => Col.Host,
            "sc-status" => Col.Status, "sc-substatus" => Col.SubStatus, "sc-win32-status" => Col.Win32,
            "sc-bytes" => Col.ScBytes, "cs-bytes" => Col.CsBytes, "time-taken" => Col.TimeTaken,
            "cs-uri" => Col.Uri, "s-siteid" => Col.SiteId, "s-reason" => Col.Reason,
            // Cookies carry session secrets, so they are never stored.
            "cs(cookie)" or "cookie" => Col.Ignore,
            "c-port" or "streamid" or "streamid_ex" => Col.Ignore,
            _ => Col.Extra,
        };
        if (c != Col.Extra) return c;
        var bare = n.StartsWith("cs(") && n.EndsWith(')') ? n[3..^1] : n;
        if (_realIp.Contains(bare)) return Col.Forwarded;
        return bare.Contains("cookie") || bare.Contains("authorization") ? Col.Ignore : Col.Extra;
    }

    public LineResult Parse(ReadOnlySpan<byte> line, LogRow row)
    {
        line = line.Trim("\0\r"u8);
        if (line.Length >= 3 && line[0] == 0xEF && line[1] == 0xBB && line[2] == 0xBF) line = line[3..];
        if (line.Length == 0) return LineResult.Directive;
        if (line[0] == '#') { Directive(line); return LineResult.Directive; }
        if (_cols.Length == 0) return LineResult.NoFields;

        row.Site = row.CIp = row.Forwarded = row.Method = row.Stem = row.Query = row.Host = row.Agent = row.Referer = null;
        row.User = row.SIp = row.Protocol = row.Server = row.Reason = row.Extra = null;
        row.Status = row.SubStatus = row.Port = null;
        row.Win32 = null;
        row.TimeTaken = row.ScBytes = row.CsBytes = null;
        row.HttpErr = _httpErr;

        var date = _headerDate;
        var time = TimeSpan.Zero;
        var haveTime = false;
        var i = 0;
        while (line.Length > 0)
        {
            var sp = line.IndexOf((byte)' ');
            var f = sp < 0 ? line : line[..sp];
            line = sp < 0 ? default : line[(sp + 1)..];
            if (i >= _cols.Length) return LineResult.Skipped;
            var col = _cols[i++];
            if (f.Length == 0 || (f.Length == 1 && f[0] == '-')) continue;
            switch (col)
            {
                case Col.Date: if (!TryDate(f, out date)) return LineResult.Skipped; break;
                case Col.Time: if (!TryTime(f, out time)) return LineResult.Skipped; haveTime = true; break;
                case Col.Site: row.Site = _cache.Get(f); break;
                case Col.Server: row.Server = _cache.Get(f); break;
                case Col.SIp: row.SIp = _cache.Get(f); break;
                case Col.Method: row.Method = _cache.Get(f); break;
                case Col.Stem: row.Stem = _cache.Get(f); break;
                case Col.Query: row.Query = Encoding.UTF8.GetString(f); break;
                case Col.Uri:
                    var q = f.IndexOf((byte)'?');
                    row.Stem = _cache.Get(q < 0 ? f : f[..q]);
                    if (q >= 0 && q + 1 < f.Length) row.Query = Encoding.UTF8.GetString(f[(q + 1)..]);
                    break;
                case Col.Port: row.Port = (ushort?)Num(f, ushort.MaxValue); break;
                case Col.User: row.User = _cache.Get(f); break;
                case Col.CIp: row.CIp = _cache.Get(f); break;
                case Col.Forwarded: row.Forwarded = _cache.Get(f); break;
                case Col.Protocol: row.Protocol = _cache.Get(f); break;
                case Col.Agent: row.Agent = _cache.Get(f); break;
                case Col.Referer: row.Referer = _cache.Get(f); break;
                case Col.Host: row.Host = _cache.Get(f); break;
                case Col.Status:
                    // A non-numeric status means the columns are shifted: do not store a wrong row.
                    if (Num(f, 999) is not { } st) return LineResult.Skipped;
                    row.Status = (ushort)st; break;
                case Col.SubStatus: row.SubStatus = (ushort?)Num(f, ushort.MaxValue); break;
                case Col.Win32: row.Win32 = (uint?)Num(f, uint.MaxValue); break;
                case Col.ScBytes: row.ScBytes = Num(f, long.MaxValue); break;
                case Col.CsBytes: row.CsBytes = Num(f, long.MaxValue); break;
                case Col.TimeTaken: row.TimeTaken = Num(f, uint.MaxValue); break;
                case Col.SiteId: row.Site = _cache.Get(f) is var id && id.All(char.IsAsciiDigit) ? "W3SVC" + id : id; break;
                case Col.Reason: row.Reason = _cache.Get(f); break;
                case Col.Extra:
                    var e = _names[i - 1] + "=" + Encoding.UTF8.GetString(f);
                    row.Extra = row.Extra is null ? e : row.Extra + "; " + e;
                    break;
            }
        }
        if (i != _cols.Length || !haveTime || date == default) return LineResult.Skipped;
        row.Ts = date + time;
        return LineResult.Row;
    }

    void Directive(ReadOnlySpan<byte> line)
    {
        if (line.StartsWith("#Fields:"u8)) SetFields(Encoding.UTF8.GetString(line[8..]).Trim());
        else if (line.StartsWith("#Date:"u8))
        {
            var d = line[6..].TrimStart((byte)' ');
            if (d.Length >= 10 && TryDate(d[..10], out var v)) _headerDate = v;
        }
    }

    static long? Num(ReadOnlySpan<byte> f, long max) =>
        Utf8Parser.TryParse(f, out long v, out var used) && used == f.Length && v >= 0 && v <= max ? v : null;

    bool TryDate(ReadOnlySpan<byte> f, out DateTime d)
    {
        if (f.Length == 10 && _lastDateValue != default && f.SequenceEqual(_lastDate)) { d = _lastDateValue; return true; }
        d = default;
        if (f.Length != 10 || f[4] != '-' || f[7] != '-') return false;
        if (Num(f[..4], 9999) is not { } y || Num(f[5..7], 12) is not { } m || Num(f[8..], 31) is not { } day) return false;
        if (y < 1990 || m < 1 || day < 1 || day > DateTime.DaysInMonth((int)y, (int)m)) return false;
        d = new DateTime((int)y, (int)m, (int)day, 0, 0, 0, DateTimeKind.Utc);
        f.CopyTo(_lastDate); _lastDateValue = d;
        return true;
    }

    static bool TryTime(ReadOnlySpan<byte> f, out TimeSpan t)
    {
        t = default;
        if (f.Length < 8 || f[2] != ':' || f[5] != ':') return false;
        if (Num(f[..2], 23) is not { } h || Num(f[3..5], 59) is not { } m || Num(f[6..8], 59) is not { } s) return false;
        t = new TimeSpan((int)h, (int)m, (int)s);
        return true;
    }
}

/// <summary>Avoids allocating the same string again for values that repeat (hosts, URLs, user agents).</summary>
sealed class ByteStringCache
{
    const int Size = 1 << 15;
    readonly (byte[] Raw, string Text)[] _slots = new (byte[], string)[Size];

    public string Get(ReadOnlySpan<byte> f)
    {
        var h = new HashCode();
        h.AddBytes(f);
        ref var s = ref _slots[h.ToHashCode() & (Size - 1)];
        if (s.Raw is not null && f.SequenceEqual(s.Raw)) return s.Text;
        s = (f.ToArray(), Encoding.UTF8.GetString(f));
        return s.Text;
    }
}
