using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Xml;

namespace IISLogFinder.Core;

public enum ExportFormat { Csv, Json, NdJson, Excel, Parquet }

public static class Exporter
{
    /// <summary>Export column name to SQL expression.</summary>
    public static readonly IReadOnlyList<(string Name, string Sql)> Columns =
    [
        ("time_utc", "ts"), ("site", "site"), ("client_ip", "client_ip"), ("method", "method"), ("url", "uri_stem"), ("query", "uri_query"),
        ("status", "status"), ("substatus", "substatus"), ("win32_status", "win32"), ("time_taken_ms", "time_taken"), ("bytes_sent", "sc_bytes"),
        ("bytes_received", "cs_bytes"), ("host", "host"), ("user_agent", "user_agent"), ("referer", "referer"), ("username", "username"),
        ("connection_ip", "c_ip"), ("forwarded_for", "forwarded"), ("server_ip", "s_ip"), ("server_port", "s_port"), ("protocol", "protocol"),
        ("server_name", "server"), ("httperr_reason", "reason"), ("other_fields", "extra"), ("matched_rules", "rule"),
    ];

    const int SheetRows = 1_048_575;

    static string Mask(string name, string sql) => name switch
    {
        "client_ip" or "connection_ip" =>
            $"CASE WHEN contains({sql}, ':') THEN regexp_extract({sql}, '^[^:]*:[^:]*') || ':x' ELSE regexp_replace({sql}, '\\.[^.]*$', '.x') END",
        "username" => $"CASE WHEN {sql} IS NULL THEN NULL ELSE '***' END",
        "query" => $"regexp_replace(regexp_replace({sql}, '=[^&]*', '=***', 'g'), '^[^=]*$', '***')",
        "referer" => $"regexp_replace({sql}, '[?#].*$', '?***')",
        "forwarded_for" or "other_fields" => $"CASE WHEN {sql} IS NULL THEN NULL ELSE '***' END",
        _ => sql,
    };

    /// <summary>Writes matching rows, oldest first. A cancelled or failed export leaves no partial file behind.</summary>
    public static long Run(Store store, LogFilter filter, IReadOnlyCollection<string> columns, ExportFormat format, bool mask, string path,
        IProgress<long>? progress = null, CancellationToken ct = default)
    {
        var cols = Columns.Where(c => columns.Contains(c.Name)).ToList();
        if (cols.Count == 0) throw new ArgumentException("Choose at least one column.");
        var (w, args) = filter.Build();
        var select = $"SELECT {string.Join(", ", cols.Select(c => $"{(mask ? Mask(c.Name, c.Sql) : c.Sql)} AS {c.Name}"))} FROM req WHERE {w} ORDER BY ts";
        var tmp = path + ".partial";
        try
        {
            using var conn = store.Open();
            long n;
            if (format == ExportFormat.Parquet)
            {
                using var k = Store.Command(conn, $"COPY ({select}) TO '{tmp.Replace("'", "''")}' (FORMAT parquet, COMPRESSION zstd)", args);
                using var reg = ct.Register(k.Cancel);
                n = k.ExecuteNonQuery();
            }
            else
            {
                using var k = Store.Command(conn, select, args);
                k.UseStreamingMode = true;
                using var reg = ct.Register(k.Cancel);
                using var r = k.ExecuteReader();
                using var file = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);
                using IRowWriter o = format switch
                {
                    ExportFormat.Csv => new CsvOut(file), ExportFormat.Json => new JsonOut(file, false),
                    ExportFormat.NdJson => new JsonOut(file, true), _ => new XlsxOut(file),
                };
                o.Begin([.. cols.Select(c => c.Name)]);
                var row = new object?[cols.Count];
                n = 0;
                while (r.Read())
                {
                    for (var i = 0; i < row.Length; i++) row[i] = r.IsDBNull(i) ? null : r.GetValue(i);
                    o.Row(row);
                    if (++n % 10_000 == 0) { ct.ThrowIfCancellationRequested(); progress?.Report(n); }
                }
                ct.ThrowIfCancellationRequested();
                o.End();
            }
            ct.ThrowIfCancellationRequested();
            File.Move(tmp, path, true);
            return n;
        }
        catch (Exception e)
        {
            try { File.Delete(tmp); } catch (IOException) { }
            if (ct.IsCancellationRequested && e is not OperationCanceledException) throw new OperationCanceledException(ct);
            throw;
        }
    }

    interface IRowWriter : IDisposable { void Begin(string[] names); void Row(object?[] v); void End(); }

    static string Text(object v) => v switch
    {
        DateTime d => d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => v.ToString() ?? "",
    };

    sealed class CsvOut(Stream s) : IRowWriter
    {
        readonly StreamWriter _w = new(s, new UTF8Encoding(true), 1 << 16, leaveOpen: true) { NewLine = "\r\n" };
        public void Begin(string[] names) => _w.WriteLine(string.Join(',', names));
        public void Row(object?[] v)
        {
            for (var i = 0; i < v.Length; i++)
            {
                if (i > 0) _w.Write(',');
                if (v[i] is not { } x) continue;
                var t = Text(x);
                // Attackers control URLs and agents. A leading apostrophe stops spreadsheets running them as formulas.
                if (x is string && t.Length > 0 && t[0] is '=' or '+' or '-' or '@' or '\t' or '\r') t = "'" + t;
                if (t.AsSpan().IndexOfAny("\",\r\n") >= 0) { _w.Write('"'); _w.Write(t.Replace("\"", "\"\"")); _w.Write('"'); }
                else _w.Write(t);
            }
            _w.WriteLine();
        }
        public void End() => _w.Flush();
        public void Dispose() => _w.Dispose();
    }

    sealed class JsonOut(Stream s, bool lines) : IRowWriter
    {
        readonly Utf8JsonWriter _j = new(s, new JsonWriterOptions { SkipValidation = lines });
        JsonEncodedText[] _n = [];
        public void Begin(string[] names) { _n = [.. names.Select(n => JsonEncodedText.Encode(n))]; if (!lines) _j.WriteStartArray(); }
        public void Row(object?[] v)
        {
            _j.WriteStartObject();
            for (var i = 0; i < v.Length; i++)
                switch (v[i])
                {
                    case null: _j.WriteNull(_n[i]); break;
                    case string t: _j.WriteString(_n[i], t); break;
                    case DateTime d: _j.WriteString(_n[i], d.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)); break;
                    case var x: _j.WriteNumber(_n[i], Convert.ToInt64(x, CultureInfo.InvariantCulture)); break;
                }
            _j.WriteEndObject();
            if (lines) { _j.Flush(); _j.Reset(); s.WriteByte((byte)'\n'); }
            else if (_j.BytesPending > 1 << 16) _j.Flush();
        }
        public void End() { if (!lines) _j.WriteEndArray(); _j.Flush(); }
        public void Dispose() => _j.Dispose();
    }

    /// <summary>Minimal streaming workbook writer. Starts a new sheet when Excel's row limit is reached.</summary>
    sealed class XlsxOut(Stream s) : IRowWriter
    {
        const string Main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main", Rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        readonly ZipArchive _zip = new(s, ZipArchiveMode.Create, true);
        string[] _names = [];
        XmlWriter? _x;
        int _sheets, _rows;

        public void Begin(string[] names) { _names = names; NewSheet(); }

        void NewSheet()
        {
            CloseSheet();
            _rows = 0;
            _x = XmlWriter.Create(_zip.CreateEntry($"xl/worksheets/sheet{++_sheets}.xml", CompressionLevel.Fastest).Open(), new XmlWriterSettings { CloseOutput = true, CheckCharacters = false });
            _x.WriteStartElement("worksheet", Main);
            _x.WriteStartElement("sheetData", Main);
            _x.WriteStartElement("row", Main);
            foreach (var n in _names) Str(n);
            _x.WriteEndElement();
        }

        void CloseSheet()
        {
            if (_x is null) return;
            _x.WriteEndElement(); _x.WriteEndElement();
            _x.Dispose(); _x = null;
        }

        void Str(string t)
        {
            if (t.Length > 32767) t = t[..32767];
            _x!.WriteStartElement("c", Main); _x.WriteAttributeString("t", "inlineStr");
            _x.WriteStartElement("is", Main); _x.WriteStartElement("t", Main);
            _x.WriteAttributeString("xml", "space", null, "preserve");
            _x.WriteString(Clean(t));
            _x.WriteEndElement(); _x.WriteEndElement(); _x.WriteEndElement();
        }

        static string Clean(string t)
        {
            for (var i = 0; i < t.Length; i++)
                if (!XmlConvert.IsXmlChar(t[i]))
                    return string.Create(t.Length, t, (d, x) => { for (var k = 0; k < d.Length; k++) d[k] = XmlConvert.IsXmlChar(x[k]) ? x[k] : '\uFFFD'; });
            return t;
        }

        public void Row(object?[] v)
        {
            if (_rows == SheetRows) NewSheet();
            _rows++;
            _x!.WriteStartElement("row", Main);
            foreach (var c in v)
                switch (c)
                {
                    case null: _x.WriteStartElement("c", Main); _x.WriteEndElement(); break;
                    case string t: Str(t); break;
                    case DateTime d: Num(d.ToOADate(), "1"); break;
                    default: Num(Convert.ToDouble(c, CultureInfo.InvariantCulture), null); break;
                }
            _x.WriteEndElement();
        }

        void Num(double n, string? style)
        {
            _x!.WriteStartElement("c", Main);
            if (style is not null) _x.WriteAttributeString("s", style);
            _x.WriteElementString("v", Main, n.ToString("R", CultureInfo.InvariantCulture));
            _x.WriteEndElement();
        }

        void Part(string name, string xml)
        {
            using var w = new StreamWriter(_zip.CreateEntry(name).Open(), new UTF8Encoding(false));
            w.Write("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" + xml);
        }

        public void End()
        {
            CloseSheet();
            var ids = Enumerable.Range(1, _sheets).ToList();
            Part("xl/workbook.xml", $"<workbook xmlns=\"{Main}\" xmlns:r=\"{Rel}\"><sheets>{string.Concat(ids.Select(i => $"<sheet name=\"Requests {i}\" sheetId=\"{i}\" r:id=\"rId{i}\"/>"))}</sheets></workbook>");
            Part("xl/_rels/workbook.xml.rels", $"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{string.Concat(ids.Select(i => $"<Relationship Id=\"rId{i}\" Type=\"{Rel}/worksheet\" Target=\"worksheets/sheet{i}.xml\"/>"))}<Relationship Id=\"rId{_sheets + 1}\" Type=\"{Rel}/styles\" Target=\"styles.xml\"/></Relationships>");
            Part("xl/styles.xml", $"<styleSheet xmlns=\"{Main}\"><numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"yyyy\\-mm\\-dd\\ hh:mm:ss\"/></numFmts><fonts count=\"1\"><font/></fonts><fills count=\"1\"><fill/></fills><borders count=\"1\"><border/></borders><cellStyleXfs count=\"1\"><xf/></cellStyleXfs><cellXfs count=\"2\"><xf/><xf numFmtId=\"164\" applyNumberFormat=\"1\"/></cellXfs></styleSheet>");
            Part("_rels/.rels", $"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"{Rel}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
            Part("[Content_Types].xml", $"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>{string.Concat(ids.Select(i => $"<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"))}</Types>");
            _zip.Dispose();
        }
        public void Dispose() { _x?.Dispose(); _zip.Dispose(); }
    }
}
