using System.Net;

namespace IISLogFinder.Core;

public enum Via : byte { Direct = 0, Resolved = 1, Hidden = 2 }

/// <summary>A set of IP addresses and CIDR ranges.</summary>
public sealed class IpSet
{
    readonly HashSet<IPAddress> _single = [];
    readonly List<IPNetwork> _nets = [];

    public IpSet(IEnumerable<string> entries)
    {
        foreach (var e in entries)
        {
            var t = e.Trim();
            if (t.Length == 0) continue;
            if (!TryAdd(t)) throw new FormatException($"'{t}' is not a valid IP address or CIDR range.");
        }
    }

    bool TryAdd(string t)
    {
        var slash = t.IndexOf('/');
        if (slash < 0)
        {
            if (!IPAddress.TryParse(t, out var ip)) return false;
            _single.Add(Normalize(ip));
            return true;
        }
        if (!IPAddress.TryParse(t.AsSpan(0, slash), out var b) || !int.TryParse(t.AsSpan(slash + 1), out var len)) return false;
        var bytes = b.GetAddressBytes();
        if (len < 0 || len > bytes.Length * 8) return false;
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(len - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        _nets.Add(new IPNetwork(new IPAddress(bytes), len));
        return true;
    }

    public static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public bool Contains(IPAddress ip)
    {
        ip = Normalize(ip);
        if (_single.Contains(ip)) return true;
        foreach (var n in _nets) if (n.Contains(ip)) return true;
        return false;
    }
}

/// <summary>
/// Finds the real client address. A forwarded header is only believed when the connection came from a trusted
/// proxy, and it is read right to left, because everything left of the first untrusted hop can be forged.
/// </summary>
public sealed class ClientIpResolver
{
    readonly IpSet? _trusted;
    readonly Dictionary<(string, string?), (string, Via)> _cache = [];

    public ClientIpResolver(SiteSettings? site) =>
        _trusted = site is { BehindWaf: true } ? new IpSet(site.Proxies) : null;

    public (string? Ip, Via Via) Resolve(string? cIp, string? forwarded)
    {
        if (_trusted is null || cIp is null) return (cIp, Via.Direct);
        if (_cache.TryGetValue((cIp, forwarded), out var hit)) return hit;
        if (_cache.Count > 100_000) _cache.Clear();
        return _cache[(cIp, forwarded)] = Compute(cIp, forwarded);
    }

    (string, Via) Compute(string cIp, string? forwarded)
    {
        if (!IPAddress.TryParse(cIp, out var peer) || !_trusted!.Contains(peer)) return (cIp, Via.Direct);
        if (forwarded is null) return (cIp, Via.Hidden);
        IPAddress? last = null;
        var parts = forwarded.Split(',');
        for (var i = parts.Length - 1; i >= 0; i--)
        {
            if (!TryParseHop(parts[i], out var hop)) return (cIp, Via.Hidden);
            last = hop;
            if (!_trusted.Contains(hop)) return (hop.ToString(), Via.Resolved);
        }
        return last is null ? (cIp, Via.Hidden) : (last.ToString(), Via.Resolved);
    }

    internal static bool TryParseHop(string raw, out IPAddress ip)
    {
        // IIS writes spaces as '+'. Some proxies append a port.
        var t = raw.AsSpan().Trim(" +\"");
        ip = IPAddress.None;
        if (t.Length == 0) return false;
        if (t[0] == '[')
        {
            var end = t.IndexOf(']');
            if (end < 0) return false;
            t = t[1..end];
        }
        else if (t.Count(':') == 1) t = t[..t.IndexOf(':')];
        // IPAddress.Parse accepts "1" and "0x7f.1"; require a normal-looking address.
        if (!t.Contains(':') && t.Count('.') != 3) return false;
        if (!IPAddress.TryParse(t, out var p)) return false;
        ip = IpSet.Normalize(p);
        return true;
    }
}
