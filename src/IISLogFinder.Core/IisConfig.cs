using System.Xml;
using System.Xml.Linq;

namespace IISLogFinder.Core;

/// <summary>Reads site names and log folders from the local IIS configuration. Never writes to it.</summary>
public static class IisConfig
{
    public sealed record Info(IReadOnlyDictionary<string, string> SiteNames, IReadOnlyList<string> LogFolders);

    public static string ConfigPath => Path.Combine(Environment.SystemDirectory, "inetsrv", "config", "applicationHost.config");

    /// <summary>Returns null when IIS is not installed. Throws UnauthorizedAccessException without administrator rights.</summary>
    public static Info? Read(string? path = null)
    {
        path ??= ConfigPath;
        try
        {
            using var s = File.OpenRead(path);
            using var x = XmlReader.Create(s, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            var sites = XDocument.Load(x).Root?.Element("system.applicationHost")?.Element("sites");
            const string fallback = @"%SystemDrive%\inetpub\logs\LogFiles";
            var def = (string?)sites?.Element("siteDefaults")?.Element("logFile")?.Attribute("directory") ?? fallback;
            var names = new Dictionary<string, string>();
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Environment.ExpandEnvironmentVariables(def) };
            foreach (var e in sites?.Elements("site") ?? [])
            {
                if ((string?)e.Attribute("id") is not { } id || (string?)e.Attribute("name") is not { } name) continue;
                names["W3SVC" + id] = name;
                if ((string?)e.Element("logFile")?.Attribute("directory") is { } d) dirs.Add(Environment.ExpandEnvironmentVariables(d));
            }
            var err = Path.Combine(Environment.SystemDirectory, "LogFiles", "HTTPERR");
            if (Directory.Exists(err)) dirs.Add(err);
            return new Info(names, [.. dirs.Where(Directory.Exists)]);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }
}
