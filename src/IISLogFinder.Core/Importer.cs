using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using DuckDB.NET.Data;

namespace IISLogFinder.Core;

/// <summary>One log to read. Open may be called more than once.</summary>
public sealed record LogSource(string Display, string? SiteHint, Func<Stream> Open, long Length, DateTime ModifiedUtc, bool Archived);

public enum ImportStatus { Imported, Continued, Duplicate, NoData, Failed }
public sealed record ImportResult(string File, ImportStatus Status, long Rows, long Skipped, string? Message = null);

public sealed class ImportProgress
{
    public long BytesTotal, BytesDone, Rows;
    public int FilesTotal, FilesDone;
    public readonly ConcurrentQueue<ImportResult> Results = new();
}

public static partial class LogSources
{
    [GeneratedRegex(@"(?:^|[\\/])((?:W3SVC|FTPSVC)\d+)(?:[\\/]|$)", RegexOptions.IgnoreCase)]
    private static partial Regex SiteFolder();

    public static string? SiteFromPath(string path) =>
        SiteFolder().Matches(path) is { Count: > 0 } m ? m[^1].Groups[1].Value.ToUpperInvariant() : null;

    /// <summary>Expands files, folders and archives. Unreadable folders are reported instead of being silently skipped.</summary>
    public static List<LogSource> Expand(IEnumerable<string> paths, List<string> denied)
    {
        var list = new List<LogSource>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in paths)
        {
            var full = Path.GetFullPath(p);
            if (Directory.Exists(full)) Walk(full);
            else if (File.Exists(full)) Add(full);
            else denied.Add(full);
        }
        return list;

        void Walk(string dir)
        {
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir))
                    if (Path.GetExtension(f).ToLowerInvariant() is ".log" or ".zip" or ".gz") Add(f);
                foreach (var d in Directory.EnumerateDirectories(dir))
                    if (!File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint)) Walk(d);
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException) { denied.Add(dir); }
        }

        void Add(string f)
        {
            if (!seen.Add(f)) return;
            try
            {
                var info = new FileInfo(f);
                switch (info.Extension.ToLowerInvariant())
                {
                    case ".zip":
                        using (var zip = new ZipArchive(OpenShared(f), ZipArchiveMode.Read))
                            foreach (var e in zip.Entries)
                                if (e.FullName.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
                                {
                                    var name = e.FullName;
                                    list.Add(new LogSource(f + " > " + name, SiteFromPath(name) ?? SiteFromPath(f),
                                        () => new ZipEntryStream(f, name), e.Length, e.LastWriteTime.UtcDateTime, true));
                                }
                        break;
                    case ".gz":
                        list.Add(new LogSource(f, SiteFromPath(f), () => new GZipStream(OpenShared(f), CompressionMode.Decompress), info.Length, info.LastWriteTimeUtc, true));
                        break;
                    default:
                        list.Add(new LogSource(f, SiteFromPath(f), () => OpenShared(f), info.Length, info.LastWriteTimeUtc, false));
                        break;
                }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException or InvalidDataException) { denied.Add(f); }
        }
    }

    /// <summary>IIS keeps today's log open for writing, so all sharing modes are allowed.</summary>
    static FileStream OpenShared(string f) =>
        new(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan);

    sealed class ZipEntryStream : Stream
    {
        readonly ZipArchive _zip;
        readonly Stream _s;
        public ZipEntryStream(string file, string entry)
        {
            _zip = new ZipArchive(OpenShared(file), ZipArchiveMode.Read);
            _s = _zip.GetEntry(entry)!.Open();
        }
        public override int Read(byte[] b, int o, int c) => _s.Read(b, o, c);
        public override int Read(Span<byte> b) => _s.Read(b);
        protected override void Dispose(bool d) { if (d) { _s.Dispose(); _zip.Dispose(); } base.Dispose(d); }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    }
}

public sealed class Importer(Store store, AppSettings settings, RuleSet rules)
{
    const int HeadMax = 4096;
    const int MaxLine = 4 << 20;
    const long MinFreeDisk = 1L << 30;

    readonly Lock _gate = new();
    List<FileRecord> _known = [];
    readonly HashSet<string> _busy = [];
    int _nextId;

    public int Workers { get; init; } = Math.Clamp(Environment.ProcessorCount / 2, 1, 6);

    public void Run(IReadOnlyList<LogSource> sources, string defaultSite, ImportProgress p, CancellationToken ct)
    {
        _known = store.Files();
        _nextId = _known.Count == 0 ? 1 : _known.Max(f => f.Id) + 1;
        p.FilesTotal = sources.Count;
        p.BytesTotal = sources.Sum(s => s.Length);
        var deferred = new ConcurrentBag<LogSource>();
        try
        {
            // Largest first keeps the workers evenly loaded.
            Parallel.ForEach(Partitioner.Create(sources.OrderByDescending(s => s.Length), EnumerablePartitionerOptions.NoBuffering),
                new ParallelOptions { MaxDegreeOfParallelism = Workers, CancellationToken = ct },
                s => One(s, defaultSite, p, deferred, ct));
            foreach (var s in deferred) One(s, defaultSite, p, null, ct);
        }
        catch (AggregateException e) when (ct.IsCancellationRequested) { throw new OperationCanceledException(e.Message, ct); }
        finally { store.Exec("CHECKPOINT"); }
    }

    void One(LogSource src, string defaultSite, ImportProgress p, ConcurrentBag<LogSource>? deferred, CancellationToken ct)
    {
        long counted = 0;
        ImportResult? result;
        try { result = ImportFile(src, defaultSite, p, deferred, ref counted, ct); }
        catch (OperationCanceledException) { throw; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or DuckDBException)
        { result = new ImportResult(src.Display, ImportStatus.Failed, 0, 0, e.Message); }
        if (result is null) return;
        Interlocked.Add(ref p.BytesDone, src.Length - counted);
        Interlocked.Increment(ref p.FilesDone);
        p.Results.Enqueue(result);
    }

    ImportResult? ImportFile(LogSource src, string defaultSite, ImportProgress p, ConcurrentBag<LogSource>? deferred, ref long counted, CancellationToken ct)
    {
        var site = src.SiteHint ?? defaultSite;
        var stream = src.Open();
        string? headKey = null;
        try
        {
            var head = new byte[HeadMax];
            var headLen = stream.ReadAtLeast(head, HeadMax, false);
            if (headLen == 0) return new ImportResult(src.Display, ImportStatus.NoData, 0, 0, "Empty file");
            if (head.AsSpan(0, headLen).Trim((byte)0).Length == 0) return new ImportResult(src.Display, ImportStatus.NoData, 0, 0, "No log data yet");

            var key = Hash(head.AsSpan(0, headLen));
            FileRecord? prev;
            lock (_gate)
            {
                // The same log found twice in one batch waits until the first copy is finished.
                if (!_busy.Add(key))
                {
                    if (deferred is null) return new ImportResult(src.Display, ImportStatus.Duplicate, 0, 0);
                    deferred.Add(src);
                    return null;
                }
                headKey = key;
                prev = _known.Where(k => k.HeadLen <= headLen && (k.HeadLen == HeadMax || k.Site == site)
                                         && Hash(head.AsSpan(0, k.HeadLen)) == k.Head)
                             .OrderByDescending(k => k.Offset).FirstOrDefault();
            }

            long start = 0;
            byte[] tail = [], rest = [];
            if (prev is not null)
            {
                switch (Resume(stream, head.AsSpan(0, headLen), prev, ct, out var atEnd, out tail, out rest))
                {
                    case true when atEnd: return new ImportResult(src.Display, ImportStatus.Duplicate, 0, 0);
                    case true: start = prev.Offset; break;
                    case false: prev = null; break;
                }
                if (start == 0)
                {
                    stream.Dispose();
                    stream = src.Open();
                    headLen = stream.ReadAtLeast(head, HeadMax, false);
                }
            }
            return Load(src, site, stream, head.AsSpan(0, headLen), prev, start, tail, start > 0 ? rest : head[..headLen], p, ref counted, ct);
        }
        finally
        {
            stream.Dispose();
            if (headKey is not null) lock (_gate) _busy.Remove(headKey);
        }
    }

    /// <summary>
    /// Moves to the point where the previous import stopped and checks that the bytes before it are unchanged.
    /// Returns false when this is a different file that merely starts the same way.
    /// </summary>
    static bool Resume(Stream s, ReadOnlySpan<byte> head, FileRecord prev, CancellationToken ct,
        out bool atEnd, out byte[] tail, out byte[] rest)
    {
        atEnd = false;
        rest = [];
        var last = tail = new byte[prev.TailLen];
        var tailStart = prev.Offset - prev.TailLen;
        if (s.CanSeek)
        {
            if (s.Length < prev.Offset) { atEnd = true; return prev.HeadLen == HeadMax; }
            s.Position = tailStart;
            s.ReadExactly(tail);
            if (Hash(tail) != prev.Tail) return false;
            atEnd = s.Length == prev.Offset;
            return true;
        }
        long pos = 0;
        var buf = new byte[1 << 16];
        Collect(head, ref pos);
        while (pos < prev.Offset)
        {
            ct.ThrowIfCancellationRequested();
            var n = s.Read(buf, 0, (int)Math.Min(buf.Length, prev.Offset - pos));
            if (n == 0) { atEnd = true; return prev.HeadLen == HeadMax; }
            Collect(buf.AsSpan(0, n), ref pos);
        }
        // The first read may already contain new lines after the old end.
        if (pos > prev.Offset) rest = head[(int)prev.Offset..].ToArray();
        return Hash(tail) == prev.Tail;

        void Collect(ReadOnlySpan<byte> b, ref long at)
        {
            var from = Math.Max(at, tailStart);
            var to = Math.Min(at + b.Length, tailStart + last.Length);
            if (to > from) b[(int)(from - at)..(int)(to - at)].CopyTo(last.AsSpan((int)(from - tailStart)));
            at += b.Length;
        }
    }

    ImportResult Load(LogSource src, string site, Stream stream, ReadOnlySpan<byte> head, FileRecord? prev, long start, byte[] seen, byte[] first,
        ImportProgress p, ref long counted, CancellationToken ct)
    {
        var parser = new LogParser(settings.RealIpFields);
        if (prev?.Fields is { } pf) parser.SetFields(pf);
        var detector = new Detector(rules);
        var resolvers = new Dictionary<string, ClientIpResolver>(StringComparer.OrdinalIgnoreCase);
        var row = new LogRow();
        int id;
        if (prev is not null) id = prev.Id; else lock (_gate) id = _nextId++;

        long rows = 0, skipped = 0, noFields = 0, consumed = start, sinceCheck = 0, pendingRows = 0;
        using var conn = store.Open();
        using var tx = conn.BeginTransaction();
        var appender = conn.CreateAppender("req");
        try
        {
            var buf = new byte[1 << 20];
            first.CopyTo(buf, 0);
            var len = first.Length;
            var eof = false;
            var scanFrom = 0;
            // The last bytes before the resume point identify this file next time.
            var tail = new TailBuffer(HeadMax);
            if (start > 0) tail.Add(seen);
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var pos = 0;
                while (true)
                {
                    var nl = buf.AsSpan(scanFrom, len - scanFrom).IndexOf((byte)'\n');
                    if (nl < 0) break;
                    var end = scanFrom + nl;
                    Line(buf.AsSpan(pos, end - pos));
                    pos = end + 1;
                    scanFrom = pos;
                }
                tail.Add(buf.AsSpan(0, pos));
                consumed += pos;
                buf.AsSpan(pos, len - pos).CopyTo(buf);
                len -= pos;
                scanFrom = len;
                if (eof) break;
                if (len == buf.Length)
                {
                    if (buf.Length >= MaxLine) throw new InvalidDataException("A line is longer than 4 MB. This does not look like an IIS log.");
                    Array.Resize(ref buf, buf.Length * 2);
                }
                var n = stream.Read(buf, len, buf.Length - len);
                if (n == 0) { eof = true; continue; }
                len += n;
                sinceCheck += n;
                var add = Math.Min(n, src.Length - counted);
                if (add > 0) { counted += add; Interlocked.Add(ref p.BytesDone, add); }
                if (sinceCheck > 64 << 20)
                {
                    sinceCheck = 0;
                    if (new DriveInfo(Path.GetPathRoot(Path.GetFullPath(store.DbPath))!).AvailableFreeSpace < MinFreeDisk)
                        throw new IOException("Import stopped: less than 1 GB of free disk space is left.");
                }
            }
            // A final line without a line break may still be being written, unless the file is closed.
            if (len > 0 && (src.Archived || src.ModifiedUtc < DateTime.UtcNow.AddMinutes(-10)) && buf.AsSpan(0, len).Trim((byte)0).Length > 0)
            {
                Line(buf.AsSpan(0, len));
                tail.Add(buf.AsSpan(0, len));
                consumed += len;
            }
            appender.Dispose();
            Interlocked.Add(ref p.Rows, pendingRows);

            if (parser.Fields is null)
                return new ImportResult(src.Display, ImportStatus.Failed, 0, 0, "No #Fields line found. Only the W3C log format is supported.");
            var hl = (int)Math.Min(head.Length > 0 ? head.Length : prev!.HeadLen, consumed);
            var rec = prev is not null && start > 0
                ? prev with { Offset = consumed, Tail = Hash(tail.Bytes), TailLen = tail.Bytes.Length, Fields = parser.Fields, Rows = prev.Rows + rows, Skipped = prev.Skipped + skipped + noFields, ImportedAt = DateTime.UtcNow, Path = src.Display }
                : new FileRecord(id, src.Display, site, consumed, Hash(head[..hl]), hl, Hash(tail.Bytes), tail.Bytes.Length, parser.Fields, rows, skipped + noFields, DateTime.UtcNow);
            if (start > 0 && rec.HeadLen < HeadMax && head.Length >= rec.HeadLen)
            {
                // The file has grown past the short head stored earlier: remember a stronger one.
                var h2 = (int)Math.Min(head.Length, consumed);
                rec = rec with { Head = Hash(head[..h2]), HeadLen = h2 };
            }
            Save(conn, rec);
            tx.Commit();
            lock (_gate) { _known.RemoveAll(k => k.Id == rec.Id); _known.Add(rec); }
            if (start > 0 && rows == 0 && skipped == 0) return new ImportResult(src.Display, ImportStatus.Duplicate, 0, 0);
            return new ImportResult(src.Display, start > 0 ? ImportStatus.Continued : rows == 0 ? ImportStatus.NoData : ImportStatus.Imported, rows, skipped + noFields);
        }
        catch
        {
            try { appender.Dispose(); } catch (DuckDBException) { /* the original error matters more */ }
            try { tx.Rollback(); } catch (Exception e) when (e is DuckDBException or InvalidOperationException) { }
            throw;
        }

        void Line(ReadOnlySpan<byte> line)
        {
            switch (parser.Parse(line, row))
            {
                case LineResult.Skipped: skipped++; return;
                case LineResult.NoFields: noFields++; return;
                case LineResult.Directive: return;
            }
            var s = src.SiteHint ?? row.Site ?? site;
            if (!resolvers.TryGetValue(s, out var res))
                resolvers[s] = res = new ClientIpResolver(settings.Sites.GetValueOrDefault(s));
            var (ip, via) = res.Resolve(row.CIp, row.Forwarded);
            var v = detector.Inspect(row.Stem, row.Query, row.Agent);
            Append(appender, row, s, id, ip, via, v);
            rows++;
            if (++pendingRows == 5000) { Interlocked.Add(ref p.Rows, pendingRows); pendingRows = 0; }
        }
    }

    static void Append(DuckDBAppender a, LogRow r, string site, int file, string? ip, Via via, Verdict v)
    {
        a.CreateRow()
            .AppendValue((DateTime?)DateTime.SpecifyKind(r.Ts, DateTimeKind.Unspecified)).AppendValue((bool?)r.HttpErr).AppendValue(site).AppendValue((int?)file)
            .AppendValue(ip).AppendValue((byte?)(byte)via).AppendValue(r.CIp).AppendValue(r.Forwarded)
            .AppendValue(r.Method).AppendValue(r.Stem).AppendValue(r.Query).AppendValue(r.Status).AppendValue(r.SubStatus).AppendValue(r.Win32)
            .AppendValue(r.TimeTaken).AppendValue(r.ScBytes).AppendValue(r.CsBytes).AppendValue(r.Host).AppendValue(r.Agent).AppendValue(r.Referer)
            .AppendValue(r.User).AppendValue(r.SIp).AppendValue(r.Port).AppendValue(r.Protocol).AppendValue(r.Server).AppendValue(r.Reason).AppendValue(r.Extra)
            .AppendValue((byte?)(byte)v.Tags).AppendValue((byte?)v.Severity).AppendValue(v.Rules)
            .EndRow();
    }

    static void Save(DuckDBConnection c, FileRecord f)
    {
        using (var d = Store.Command(c, "DELETE FROM files WHERE id = ?", [f.Id])) d.ExecuteNonQuery();
        using var k = Store.Command(c, "INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            [f.Id, f.Path, f.Site, f.Offset, f.Head, f.HeadLen, f.Tail, f.TailLen, f.Fields, f.Rows, f.Skipped, f.ImportedAt]);
        k.ExecuteNonQuery();
    }

    static string Hash(ReadOnlySpan<byte> b) => Convert.ToHexString(SHA256.HashData(b));

    sealed class TailBuffer(int max)
    {
        public byte[] Bytes { get; private set; } = [];
        public void Add(ReadOnlySpan<byte> b)
        {
            if (b.Length == 0) return;
            if (b.Length >= max) { Bytes = b[^max..].ToArray(); return; }
            var keep = Math.Min(Bytes.Length, max - b.Length);
            var n = new byte[keep + b.Length];
            Bytes.AsSpan(Bytes.Length - keep).CopyTo(n);
            b.CopyTo(n.AsSpan(keep));
            Bytes = n;
        }
    }
}

/// <summary>Updates already imported requests after WAF settings or detection rules change.</summary>
public static class Reprocess
{
    public static long ClientIps(Store store, string site, SiteSettings settings, CancellationToken ct = default)
    {
        var res = new ClientIpResolver(settings);
        var changes = new List<(string? C, string? F, string? Ip, byte Via)>();
        store.Query("SELECT DISTINCT c_ip, forwarded, client_ip, via FROM req WHERE site = ? AND c_ip IS NOT NULL", [site], r =>
        {
            var c = r.GetString(0);
            var f = r.IsDBNull(1) ? null : r.GetString(1);
            var (ip, via) = res.Resolve(c, f);
            if (ip != (r.IsDBNull(2) ? null : r.GetString(2)) || (byte)via != r.GetByte(3)) changes.Add((c, f, ip, (byte)via));
            return 0;
        }, ct);
        if (changes.Count == 0) return 0;
        using var conn = store.Open();
        Run(conn, "CREATE TEMP TABLE ip_change(c VARCHAR, f VARCHAR, ip VARCHAR, via UTINYINT)");
        using (var a = conn.CreateAppender("temp", "main", "ip_change"))
            foreach (var x in changes.Distinct()) a.CreateRow().AppendValue(x.C).AppendValue(x.F).AppendValue(x.Ip).AppendValue((byte?)x.Via).EndRow();
        using var k = Store.Command(conn, """
            UPDATE req SET client_ip = m.ip, via = m.via FROM ip_change m
            WHERE req.site = ? AND req.c_ip = m.c AND req.forwarded IS NOT DISTINCT FROM m.f
            """, [site]);
        var n = k.ExecuteNonQuery();
        Run(conn, "DROP TABLE ip_change");
        store.Exec("CHECKPOINT");
        return n;
    }

    public static long Rules(Store store, RuleSet rules, CancellationToken ct = default)
    {
        var det = new Detector(rules);
        var changes = new List<(long Id, Verdict V)>();
        using (var read = store.Open())
        using (var q = Store.Command(read, "SELECT rowid, uri_stem, uri_query, user_agent, rule FROM req", []))
        {
            q.UseStreamingMode = true;
            using var r = q.ExecuteReader();
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            while (r.Read())
            {
                var v = det.Inspect(S(1), S(2), S(3));
                if (v.Rules != S(4)) changes.Add((r.GetInt64(0), v));
                ct.ThrowIfCancellationRequested();
            }
        }
        if (changes.Count == 0) return 0;
        using var conn = store.Open();
        Run(conn, "CREATE TEMP TABLE rule_change(id BIGINT, tags UTINYINT, severity UTINYINT, rule VARCHAR)");
        using (var a = conn.CreateAppender("temp", "main", "rule_change"))
            foreach (var (id, v) in changes) a.CreateRow().AppendValue((long?)id).AppendValue((byte?)(byte)v.Tags).AppendValue((byte?)v.Severity).AppendValue(v.Rules).EndRow();
        Run(conn, "UPDATE req SET tags = m.tags, severity = m.severity, rule = m.rule FROM rule_change m WHERE req.rowid = m.id");
        Run(conn, "DROP TABLE rule_change");
        store.Exec("CHECKPOINT");
        return changes.Count;
    }

    static void Run(DuckDBConnection c, string sql) { using var k = Store.Command(c, sql, []); k.ExecuteNonQuery(); }
}
