namespace IISLogFinder.Core;

/// <summary>Plain-language meanings for IIS status, sub-status and common Win32 codes.</summary>
public static class StatusText
{
    static readonly Dictionary<int, string> Main = new()
    {
        [200] = "OK", [201] = "Created", [204] = "No content", [206] = "Partial content", [301] = "Moved permanently", [302] = "Found (redirect)",
        [304] = "Not modified (cached)", [307] = "Temporary redirect", [308] = "Permanent redirect", [400] = "Bad request", [401] = "Unauthorized",
        [403] = "Forbidden", [404] = "Not found", [405] = "Method not allowed", [406] = "Not acceptable", [408] = "Request timed out", [409] = "Conflict",
        [411] = "Length required", [412] = "Precondition failed", [413] = "Request too large", [414] = "URL too long", [415] = "Unsupported media type",
        [429] = "Too many requests", [431] = "Headers too large", [499] = "Client closed the connection", [500] = "Internal server error",
        [501] = "Not implemented", [502] = "Bad gateway", [503] = "Service unavailable", [504] = "Gateway timed out", [505] = "HTTP version not supported",
    };

    static readonly Dictionary<(int, int), string> Sub = new()
    {
        [(400, 1)] = "Invalid Destination header", [(400, 2)] = "Invalid Depth header", [(400, 6)] = "Invalid request body",
        [(401, 1)] = "Sign-in failed", [(401, 2)] = "Sign-in refused by server configuration (normal first step of Windows sign-in)",
        [(401, 3)] = "Denied by file permissions", [(401, 4)] = "Denied by an authorization filter", [(401, 5)] = "Denied by an ISAPI or CGI application",
        [(403, 1)] = "Execute access denied", [(403, 2)] = "Read access denied", [(403, 4)] = "HTTPS required", [(403, 6)] = "IP address rejected",
        [(403, 7)] = "Client certificate required", [(403, 14)] = "Directory listing denied (no default document)", [(403, 16)] = "Client certificate not trusted",
        [(403, 18)] = "Request cannot run in this application pool", [(403, 501)] = "Too many requests at once from this IP", [(403, 502)] = "Too many requests over time from this IP",
        [(404, 2)] = "ISAPI or CGI restriction", [(404, 3)] = "No MIME type for this file extension", [(404, 4)] = "No handler configured",
        [(404, 5)] = "Blocked URL sequence", [(404, 6)] = "Blocked HTTP method", [(404, 7)] = "Blocked file extension", [(404, 8)] = "Hidden folder or file",
        [(404, 10)] = "Request header too long", [(404, 11)] = "Double-encoded URL blocked", [(404, 12)] = "Non-ASCII characters blocked",
        [(404, 13)] = "Content length too large", [(404, 14)] = "URL too long", [(404, 15)] = "Query string too long", [(404, 18)] = "Blocked query string sequence",
        [(404, 19)] = "Blocked by a filtering rule",
        [(500, 11)] = "Application is shutting down", [(500, 12)] = "Application is restarting", [(500, 13)] = "Server too busy", [(500, 19)] = "Invalid web.config",
        [(500, 21)] = "Module not recognized", [(500, 22)] = "Module configuration not valid in integrated mode", [(500, 24)] = "Impersonation setting not valid in integrated mode",
        [(500, 50)] = "URL Rewrite error", [(500, 100)] = "ASP error",
        [(500, 30)] = "ASP.NET Core app failed to start", [(500, 31)] = "ASP.NET Core runtime not found", [(500, 32)] = "ASP.NET Core app failed to load", [(500, 35)] = "Several in-process apps in one pool",
        [(502, 1)] = "CGI application timed out", [(502, 2)] = "CGI application ended early", [(502, 3)] = "ARR could not reach the back-end server", [(502, 4)] = "ARR has no available server",
        [(502, 5)] = "ASP.NET Core process failed to start",
        [(503, 0)] = "Application pool unavailable", [(503, 2)] = "Concurrent request limit reached", [(503, 3)] = "ASP.NET queue full",
    };

    static readonly Dictionary<uint, string> Win = new()
    {
        [2] = "File not found", [3] = "Path not found", [5] = "Access denied", [13] = "Invalid data", [32] = "File in use", [64] = "Client disconnected",
        [121] = "Operation timed out", [995] = "Operation cancelled", [1229] = "Connection no longer exists", [1236] = "Connection aborted", [1326] = "Wrong user name or password",
        [1327] = "Account restriction", [1330] = "Password expired", [1331] = "Account disabled", [1909] = "Account locked out", [2148074248] = "Invalid sign-in token",
        [2148074252] = "Sign-in failed", [2148074254] = "No credentials sent yet (normal first step of Windows sign-in)", [12002] = "Back-end timed out", [12029] = "Back-end connection failed", [12030] = "Back-end connection dropped",
    };

    public static string Describe(int? status, int? sub = null)
    {
        if (status is not { } s) return "";
        if (sub is { } b && Sub.TryGetValue((s, b), out var t)) return t;
        return Main.TryGetValue(s, out t) ? t : (s / 100) switch { 2 => "Success", 3 => "Redirect", 4 => "Client error", 5 => "Server error", _ => "" };
    }

    public static string DescribeWin32(uint? code) => code is not { } c || c == 0 ? "" : Win.GetValueOrDefault(c, "");
}
