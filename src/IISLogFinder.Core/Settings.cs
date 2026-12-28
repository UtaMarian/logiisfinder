using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace IISLogFinder.Core;

public sealed class SiteSettings
{
    public string DisplayName { get; set; } = "";
    /// <summary>When true, requests from <see cref="Proxies"/> are treated as coming through a WAF or proxy.</summary>
    public bool BehindWaf { get; set; }
    /// <summary>IP addresses or CIDR ranges whose forwarded header may be trusted.</summary>
    public List<string> Proxies { get; set; } = [];
    /// <summary>Extra login URLs (exact path, case-insensitive) used for brute-force detection.</summary>
    public List<string> LoginUrls { get; set; } = [];
}

public sealed class SavedSearch
{
    public string Name { get; set; } = "";
    public LogFilter Filter { get; set; } = new();
}

public sealed class AppSettings
{
    public Dictionary<string, SiteSettings> Sites { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<SavedSearch> SavedSearches { get; set; } = [];
    public bool ShowUtc { get; set; }
    /// <summary>"light", "dark" or "auto", which follows Windows.</summary>
    public string Theme { get; set; } = "auto";
    /// <summary>0 keeps everything. Nothing is deleted unless the user sets this.</summary>
    public int RetentionDays { get; set; }
    /// <summary>Logged field names that may hold the real client IP.</summary>
    public List<string> RealIpFields { get; set; } =
        ["X-Forwarded-For", "X-Real-IP", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP", "X-Original-Forwarded-For"];

    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public SiteSettings Site(string key)
    {
        if (!Sites.TryGetValue(key, out var s)) Sites[key] = s = new SiteSettings();
        return s;
    }

    public string NameOf(string key) =>
        Sites.TryGetValue(key, out var s) && s.DisplayName.Length > 0 ? $"{s.DisplayName} ({key})" : key;

    public static AppSettings Load(string path)
    {
        if (!File.Exists(path)) return new AppSettings();
        var s = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? new AppSettings();
        s.Sites = new Dictionary<string, SiteSettings>(s.Sites, StringComparer.OrdinalIgnoreCase);
        return s;
    }

    public void Save(string path)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
        File.Move(tmp, path, true);
    }
}

public static class DataFolder
{
    /// <summary>
    /// Portable copies (marked by portable.txt) keep data next to the program; installed copies use the user's profile.
    /// </summary>
    public static string Resolve(string appDir) =>
        File.Exists(Path.Combine(appDir, "portable.txt"))
            ? Path.Combine(appDir, "Data")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IISLogFinder");

    /// <summary>Creates the folder readable only by the current user, administrators and SYSTEM. Returns false if the drive has no ACL support.</summary>
    public static bool Create(string path)
    {
        if (Directory.Exists(path)) return true;
        if (!OperatingSystem.IsWindows()) { Directory.CreateDirectory(path); return true; }
        var info = Directory.CreateDirectory(path);
        try
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in new[]
            {
                WindowsIdentity.GetCurrent().User!,
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            })
                sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            info.SetAccessControl(sec);
            return true;
        }
        catch (Exception e) when (e is SystemException) { return false; }
    }
}
