using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IISLogFinder.Core;

[Flags]
public enum Tag : byte { None = 0, Sqli = 1, Traversal = 2, Scanner = 4 }

public sealed class RuleDef
{
    public string Id { get; set; } = "";
    public string Category { get; set; } = "";
    public int Severity { get; set; } = 1;
    /// <summary>request (path and query), path, or agent.</summary>
    public string Target { get; set; } = "request";
    public string Name { get; set; } = "";
    /// <summary>At least one of these literals must be present before the pattern is tried.</summary>
    public string[] Any { get; set; } = [];
    public string Pattern { get; set; } = "";
}

public sealed class RuleSet
{
    public sealed record Rule(RuleDef Def, Tag Tag, Regex Regex, SearchValues<string> Literals);

    public required IReadOnlyList<Rule> Request { get; init; }
    public required IReadOnlyList<Rule> Path { get; init; }
    public required IReadOnlyList<Rule> Agent { get; init; }
    public required SearchValues<string> RequestGate { get; init; }
    public required SearchValues<string> PathGate { get; init; }
    public required SearchValues<string> AgentGate { get; init; }
    public required IReadOnlyDictionary<string, RuleDef> Defs { get; init; }

    static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };
    sealed class FileModel { public int Version { get; set; } public List<RuleDef> Rules { get; set; } = []; }

    public static string DefaultJson()
    {
        using var s = typeof(RuleSet).Assembly.GetManifestResourceStream("rules.json")!;
        return new StreamReader(s).ReadToEnd();
    }

    public static RuleSet Parse(string json)
    {
        var file = JsonSerializer.Deserialize<FileModel>(json, Json);
        if (file is null || file.Rules.Count == 0) throw new FormatException("The rules file contains no rules.");
        List<Rule> req = [], path = [], agent = [];
        var defs = new Dictionary<string, RuleDef>();
        foreach (var d in file.Rules)
        {
            if (d.Id.Length == 0 || d.Any.Length == 0 || d.Any.Any(string.IsNullOrEmpty))
                throw new FormatException($"Rule '{d.Id}' needs an id and at least one non-empty 'any' text.");
            if (d.Severity is < 1 or > 3) throw new FormatException($"Rule '{d.Id}': severity must be 1, 2 or 3.");
            if (!defs.TryAdd(d.Id, d)) throw new FormatException($"Rule id '{d.Id}' is used twice.");
            var tag = d.Category switch
            {
                "sqli" => Tag.Sqli, "traversal" => Tag.Traversal, "scanner" => Tag.Scanner,
                _ => throw new FormatException($"Rule '{d.Id}': unknown category '{d.Category}'."),
            };
            Regex rx;
            // NonBacktracking keeps matching linear: log content is attacker-controlled.
            try { rx = new Regex(d.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase); }
            catch (Exception e) when (e is ArgumentException or NotSupportedException)
            { throw new FormatException($"Rule '{d.Id}': {e.Message}"); }
            var rule = new Rule(d, tag, rx, SearchValues.Create(d.Any, StringComparison.OrdinalIgnoreCase));
            (d.Target switch
            {
                "request" => req, "path" => path, "agent" => agent,
                _ => throw new FormatException($"Rule '{d.Id}': unknown target '{d.Target}'."),
            }).Add(rule);
        }
        static SearchValues<string> Gate(List<Rule> r) =>
            SearchValues.Create([.. r.SelectMany(x => x.Def.Any).Distinct()], StringComparison.OrdinalIgnoreCase);
        return new RuleSet
        {
            Request = req, Path = path, Agent = agent, Defs = defs,
            RequestGate = Gate(req), PathGate = Gate(path), AgentGate = Gate(agent),
        };
    }
}

/// <summary>Rules holds every matching rule id, separated by commas.</summary>
public readonly record struct Verdict(Tag Tags, byte Severity, string? Rules)
{
    public Verdict Merge(Verdict o) => o.Rules is null ? this : Rules is null ? o
        : new(Tags | o.Tags, Math.Max(Severity, o.Severity), Rules == o.Rules ? Rules : string.Join(',', Rules.Split(',').Union(o.Rules.Split(','))));
}

/// <summary>Tags single requests. Not thread-safe: use one per import worker.</summary>
public sealed class Detector(RuleSet rules)
{
    readonly Dictionary<string, Verdict> _stems = [], _agents = [];

    public Verdict Inspect(string? stem, string? query, string? agent)
    {
        var v = default(Verdict);
        if (stem is not null)
        {
            if (!_stems.TryGetValue(stem, out var s))
            {
                if (_stems.Count > 50_000) _stems.Clear();
                var text = Decode(stem, false);
                s = Run(text, rules.PathGate, rules.Path).Merge(Run(text, rules.RequestGate, rules.Request));
                _stems[stem] = s;
            }
            v = s;
        }
        if (query is not null) v = v.Merge(Run(Decode(query, true), rules.RequestGate, rules.Request));
        if (agent is not null)
        {
            if (!_agents.TryGetValue(agent, out var a))
            {
                if (_agents.Count > 50_000) _agents.Clear();
                _agents[agent] = a = Run(agent.Replace('+', ' '), rules.AgentGate, rules.Agent);
            }
            v = v.Merge(a);
        }
        return v;
    }

    static Verdict Run(string text, SearchValues<string> gate, IReadOnlyList<RuleSet.Rule> list)
    {
        var v = default(Verdict);
        if (text.AsSpan().IndexOfAny(gate) < 0) return v;
        foreach (var r in list)
            if (text.AsSpan().IndexOfAny(r.Literals) >= 0 && r.Regex.IsMatch(text))
                v = v.Merge(new Verdict(r.Tag, (byte)r.Def.Severity, r.Def.Id));
        return v;
    }

    /// <summary>Undoes up to three layers of URL encoding and removes inline SQL comments used to hide keywords.</summary>
    internal static string Decode(string s, bool plusIsSpace)
    {
        if (plusIsSpace && s.Contains('+')) s = s.Replace('+', ' ');
        for (var i = 0; i < 3 && s.Contains('%'); i++)
        {
            var d = DecodeOnce(s);
            if (d == s) break;
            s = d;
            if (plusIsSpace && s.Contains('+')) s = s.Replace('+', ' ');
        }
        if (s.Contains("/*", StringComparison.Ordinal))
        {
            var sb = new StringBuilder(s.Length);
            var pos = 0;
            while (true)
            {
                var a = s.IndexOf("/*", pos, StringComparison.Ordinal);
                var b = a < 0 ? -1 : s.IndexOf("*/", a + 2, StringComparison.Ordinal);
                if (b < 0) { sb.Append(s, pos, s.Length - pos); break; }
                sb.Append(s, pos, a - pos).Append(' ');
                pos = b + 2;
            }
            s = sb.ToString();
        }
        return s;
    }

    static string DecodeOnce(string s)
    {
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '%')
            {
                if (i + 5 < s.Length && s[i + 1] is 'u' or 'U' && TryHex(s, i + 2, 4, out var u)) { sb.Append((char)u); i += 5; continue; }
                // Bytes above 0x7F stay encoded so overlong sequences such as %c0%af remain visible to the rules.
                if (i + 2 < s.Length && TryHex(s, i + 1, 2, out var b) && b < 0x80) { sb.Append((char)b); i += 2; continue; }
            }
            sb.Append(s[i]);
        }
        return sb.ToString();
    }

    static bool TryHex(string s, int at, int n, out int v)
    {
        v = 0;
        if (at + n > s.Length) return false;
        for (var i = at; i < at + n; i++)
        {
            if (!char.IsAsciiHexDigit(s[i])) return false;
            v = v * 16 + Convert.ToInt32(s[i].ToString(), 16);
        }
        return true;
    }
}
