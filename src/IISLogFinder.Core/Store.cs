using System.Globalization;
using DuckDB.NET.Data;

namespace IISLogFinder.Core;

public sealed record FileRecord(int Id, string Path, string Site, long Offset, string Head, int HeadLen, string Tail, int TailLen, string? Fields, long Rows, long Skipped, DateTime ImportedAt);

/// <summary>The embedded database. One instance per process; every operation opens its own connection.</summary>
public sealed class Store : IDisposable
{
    public string DbPath { get; }
    readonly string _cs;
    readonly DuckDBConnection _root;

    public const string Schema = """
        CREATE TABLE IF NOT EXISTS req(
          ts TIMESTAMP NOT NULL, httperr BOOLEAN NOT NULL, site VARCHAR NOT NULL, file_id INTEGER NOT NULL,
          client_ip VARCHAR, via UTINYINT NOT NULL, c_ip VARCHAR, forwarded VARCHAR,
          method VARCHAR, uri_stem VARCHAR, uri_query VARCHAR, status USMALLINT, substatus USMALLINT, win32 UINTEGER,
          time_taken BIGINT, sc_bytes BIGINT, cs_bytes BIGINT, host VARCHAR, user_agent VARCHAR, referer VARCHAR,
          username VARCHAR, s_ip VARCHAR, s_port USMALLINT, protocol VARCHAR, server VARCHAR, reason VARCHAR, extra VARCHAR,
          tags UTINYINT NOT NULL, severity UTINYINT NOT NULL, rule VARCHAR);
        CREATE TABLE IF NOT EXISTS files(
          id INTEGER NOT NULL, path VARCHAR, site VARCHAR, consumed BIGINT, head VARCHAR, head_len INTEGER,
          tail VARCHAR, tail_len INTEGER, fields VARCHAR, row_count BIGINT, skipped BIGINT, imported_at TIMESTAMP);
        CREATE TABLE IF NOT EXISTS meta(k VARCHAR, v VARCHAR);
        """;

    public Store(string folder, int? threads = null, int? memoryMb = null)
    {
        Directory.CreateDirectory(folder);
        DbPath = Path.Combine(folder, "logs.duckdb");
        _cs = $"DataSource={DbPath}";
        _root = new DuckDBConnection(_cs);
        _root.Open();
        var ramMb = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1048576;
        var mem = memoryMb ?? (int)Math.Clamp(ramMb / 4, 512, 8192);
        var thr = threads ?? Math.Clamp(Environment.ProcessorCount / 2, 1, 16);
        Exec($"""
            SET autoinstall_known_extensions=false; SET autoload_known_extensions=false;
            SET allow_community_extensions=false; SET allow_unsigned_extensions=false;
            SET preserve_insertion_order=false; SET threads={thr}; SET memory_limit='{mem}MB';
            SET temp_directory='{Path.Combine(folder, "temp").Replace("'", "''")}';
            """);
        Exec("SET lock_configuration=true");
        Exec(Schema);
    }

    public DuckDBConnection Open()
    {
        var c = new DuckDBConnection(_cs);
        c.Open();
        return c;
    }

    public void Exec(string sql)
    {
        lock (_root)
        {
            using var k = _root.CreateCommand();
            k.CommandText = sql;
            k.ExecuteNonQuery();
        }
    }

    /// <summary>Runs a query, mapping each row. Cancelling the token interrupts the database.</summary>
    public List<T> Query<T>(string sql, IReadOnlyList<object?> args, Func<DuckDBDataReader, T> map, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        using var c = Open();
        using var k = Command(c, sql, args);
        using var reg = ct.Register(k.Cancel);
        try
        {
            using var r = k.ExecuteReader();
            var list = new List<T>();
            while (r.Read()) list.Add(map(r));
            ct.ThrowIfCancellationRequested();
            return list;
        }
        catch (DuckDBException) when (ct.IsCancellationRequested) { throw new OperationCanceledException(ct); }
    }

    public T Scalar<T>(string sql, IReadOnlyList<object?> args, CancellationToken ct = default) =>
        Query(sql, args, r => r.IsDBNull(0) ? default! : (T)Convert.ChangeType(r.GetValue(0), typeof(T), CultureInfo.InvariantCulture), ct)[0];

    public static DuckDBCommand Command(DuckDBConnection c, string sql, IReadOnlyList<object?> args)
    {
        var k = c.CreateCommand();
        k.CommandText = sql;
        // All stored times are UTC in a plain TIMESTAMP; an unspecified kind avoids any time zone conversion.
        foreach (var a in args) k.Parameters.Add(new DuckDBParameter(a is DateTime d ? DateTime.SpecifyKind(d, DateTimeKind.Unspecified) : a ?? DBNull.Value));
        return k;
    }

    public List<FileRecord> Files() => Query("SELECT * FROM files ORDER BY imported_at DESC, id DESC", [], r => new FileRecord(
        r.GetInt32(0), r.GetString(1), r.GetString(2), r.GetInt64(3), r.GetString(4), r.GetInt32(5), r.GetString(6), r.GetInt32(7),
        r.IsDBNull(8) ? null : r.GetString(8), r.GetInt64(9), r.GetInt64(10), r.GetDateTime(11)));

    public List<string> Sites() => Query("SELECT DISTINCT site FROM req ORDER BY site", [], r => r.GetString(0));

    public (DateTime Min, DateTime Max, long Rows)? Extent()
    {
        var x = Query("SELECT min(ts), max(ts), count(*) FROM req", [],
            r => r.GetInt64(2) == 0 ? ((DateTime, DateTime, long)?)null : (r.GetDateTime(0), r.GetDateTime(1), r.GetInt64(2)));
        return x[0];
    }

    public long SizeOnDisk()
    {
        long n = 0;
        foreach (var f in new[] { DbPath, DbPath + ".wal" }) if (File.Exists(f)) n += new FileInfo(f).Length;
        return n;
    }

    /// <summary>Removes requests older than the cutoff. File records stay, so old files are not imported again.</summary>
    public long DeleteBefore(DateTime utc)
    {
        var n = Scalar<long>("SELECT count(*) FROM req WHERE ts < ?", [utc]);
        if (n == 0) return 0;
        using (var c = Open())
        using (var k = Command(c, "DELETE FROM req WHERE ts < ?", [utc])) k.ExecuteNonQuery();
        Exec("CHECKPOINT");
        return n;
    }

    /// <summary>Removes all requests and file records of one site, or everything when site is null.</summary>
    public void Clear(string? site)
    {
        using (var c = Open())
        using (var t = c.BeginTransaction())
        {
            foreach (var table in new[] { "req", "files" })
            {
                using var k = Command(c, $"DELETE FROM {table}" + (site is null ? "" : " WHERE site = ?"), site is null ? [] : [site]);
                k.ExecuteNonQuery();
            }
            t.Commit();
        }
        Exec("CHECKPOINT");
    }

    public void Dispose() => _root.Dispose();
}
