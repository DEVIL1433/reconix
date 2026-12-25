using System.IO;
using Microsoft.Data.Sqlite;

namespace Reconix.Desktop;

/// <summary>Scan history in a local SQLite file next to the app data.</summary>
public sealed class HistoryStore
{
    private readonly string _dbPath;

    public HistoryStore()
    {
        _dbPath = Path.Combine(DataDir, "reconix.db");
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                profile TEXT NOT NULL,
                when_utc TEXT NOT NULL,
                critical INTEGER, high INTEGER, medium INTEGER,
                low INTEGER, info INTEGER,
                pages INTEGER, risk_score INTEGER,
                findings_json TEXT NOT NULL DEFAULT '[]'
            );
            """;
        cmd.ExecuteNonQuery();
        // Migrate older databases that predate findings_json.
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA table_info(scans);";
        var hasFindings = false;
        using (var r = pragma.ExecuteReader())
            while (r.Read())
                if (r.GetString(1) == "findings_json") hasFindings = true;
        if (!hasFindings)
        {
            using var alter = conn.CreateCommand();
            alter.CommandText =
                "ALTER TABLE scans ADD COLUMN findings_json " +
                "TEXT NOT NULL DEFAULT '[]';";
            alter.ExecuteNonQuery();
        }
    }

    public static string DataDir
    {
        get
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData),
                "Reconix");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection($"Data Source={_dbPath}");
        conn.Open();
        return conn;
    }

    public void Save(ScanSummary s)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO scans (target, profile, when_utc, critical, high,
                               medium, low, info, pages, risk_score,
                               findings_json)
            VALUES ($t, $p, $w, $c, $h, $m, $l, $i, $pg, $r, $fj);
            """;
        cmd.Parameters.AddWithValue("$t", s.Target);
        cmd.Parameters.AddWithValue("$p", s.Profile);
        cmd.Parameters.AddWithValue("$w", s.When);
        cmd.Parameters.AddWithValue("$c", s.Critical);
        cmd.Parameters.AddWithValue("$h", s.High);
        cmd.Parameters.AddWithValue("$m", s.Medium);
        cmd.Parameters.AddWithValue("$l", s.Low);
        cmd.Parameters.AddWithValue("$i", s.Info);
        cmd.Parameters.AddWithValue("$pg", s.Pages);
        cmd.Parameters.AddWithValue("$r", s.RiskScore);
        cmd.Parameters.AddWithValue("$fj", s.FindingsJson ?? "[]");
        cmd.ExecuteNonQuery();
    }

    public void Clear()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM scans;";
        cmd.ExecuteNonQuery();
    }

    public List<ScanSummary> Load(int limit = 50)
    {
        var rows = new List<ScanSummary>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, target, profile, when_utc, critical, " +
                          "high, medium, low, info, pages, risk_score, " +
                          "findings_json FROM scans " +
                          "ORDER BY id DESC LIMIT $n;";
        cmd.Parameters.AddWithValue("$n", limit);
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            rows.Add(new ScanSummary
            {
                Id = reader.GetInt64(0),
                Target = reader.GetString(1),
                Profile = reader.GetString(2),
                When = reader.GetString(3),
                Critical = reader.GetInt32(4),
                High = reader.GetInt32(5),
                Medium = reader.GetInt32(6),
                Low = reader.GetInt32(7),
                Info = reader.GetInt32(8),
                Pages = reader.GetInt32(9),
                RiskScore = reader.GetInt32(10),
                FindingsJson = reader.IsDBNull(11)
                    ? "[]" : reader.GetString(11),
            });
        }
        return rows;
    }
}
