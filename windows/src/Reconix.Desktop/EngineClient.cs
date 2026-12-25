using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Reconix.Desktop;

/// <summary>
/// Talks to the Reconix Python engine over stdin/stdout JSON lines.
/// No HTTP, no localhost, no network port: the engine is a child process
/// and the pipes are the whole transport.
/// </summary>
/// <summary>Optional scan settings from the New Scan page. Secrets
/// (password, cookies) are sent to the engine over the pipe only and
/// are never saved or logged.</summary>
public sealed class ScanOptions
{
    public string? AuthUser { get; set; }
    public string? AuthPassword { get; set; }
    public string? LoginUrl { get; set; }
    public string? Cookie { get; set; }
    public string? CookieB { get; set; }
    public string? CookieAdmin { get; set; }
    public string? Proxy { get; set; }
    public string? OpenApiUrl { get; set; }
    public double DelaySeconds { get; set; }
    public Dictionary<string, string>? Headers { get; set; }
    public List<string>? SeedUrls { get; set; }
    public bool AuthTest { get; set; }
    public bool IdorAnon { get; set; }
    public bool WafAdaptive { get; set; }
    public bool BizLogic { get; set; }
    // Integrations (Android parity): nuclei, ZAP, HAR seed, recorded
    // login session, report client/company names.
    public bool UseNuclei { get; set; }
    public string? NucleiTemplates { get; set; }
    public string? NucleiTemplatesDir { get; set; }
    public string? NucleiSeverities { get; set; }
    public string? NucleiTags { get; set; }
    public string? ZapUrl { get; set; }
    public string? ZapKey { get; set; }
    public string? HarFile { get; set; }
    public string? ClientName { get; set; }
    public string? CompanyName { get; set; }
    public string? RecordedSession { get; set; }
    public string? RecordedRole { get; set; }
}

public sealed class EngineClient : IDisposable
{
    private Process? _process;

    public event Action<string>? Phase;
    public event Action<int, string>? Progress;
    public event Action<Finding>? FindingReceived;
    public event Action<JsonElement>? Done;
    public event Action<string>? Failed;
    public event Action<string>? Log;
    public event Action? Paused;
    public event Action? Resumed;

    /// <summary>Finds python + bridge.py in the packaged layout, then dev layout.</summary>
    private static (string Python, string Bridge) Locate()
    {
        var baseDir = AppContext.BaseDirectory;
        var bridgeCandidates = new[]
        {
            Path.Combine(baseDir, "engine", "bridge.py"),
            Path.Combine(baseDir, "..", "..", "..", "..", "engine", "bridge.py"),
        };
        var bridge = bridgeCandidates
            .Select(Path.GetFullPath)
            .FirstOrDefault(File.Exists)
            ?? throw new FileNotFoundException(
                "engine\\bridge.py not found next to Reconix.exe. " +
                "Rebuild with build.ps1 so the engine folder is copied.");

        // Embedded Python first (bundled runtime), system python as fallback.
        var pythonCandidates = new[]
        {
            Path.Combine(baseDir, "python", "python.exe"),
            Path.Combine(baseDir, "engine", "python", "python.exe"),
        };
        var python = pythonCandidates.FirstOrDefault(File.Exists) ?? "python";
        return (python, bridge);
    }

    public async Task StartScanAsync(string target, string profile,
                                     int maxPages, int maxDepth, int threads,
                                     ScanOptions? extra = null)
    {
        Stop();
        var (python, bridge) = Locate();
        var psi = new ProcessStartInfo
        {
            FileName = python,
            Arguments = $"\"{bridge}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            // UTF8Encoding(false): Encoding.UTF8 writes a BOM preamble on
            // stdin, and Python's json.loads rejects the BOM-prefixed line
            // ("invalid JSON on stdin"). No BOM on the pipe, ever.
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardInputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        _process = Process.Start(psi)
            ?? throw new InvalidOperationException("Could not start engine process.");

        var options = new Dictionary<string, object?>
        {
            ["max_pages"] = maxPages,
            ["max_depth"] = maxDepth,
            ["threads"] = threads,
        };
        if (extra != null)
        {
            if (!string.IsNullOrWhiteSpace(extra.Cookie))
                options["cookie"] = extra.Cookie.Trim();
            if (!string.IsNullOrWhiteSpace(extra.CookieB))
                options["cookie_b"] = extra.CookieB.Trim();
            if (!string.IsNullOrWhiteSpace(extra.CookieAdmin))
                options["cookie_admin"] = extra.CookieAdmin.Trim();
            if (!string.IsNullOrWhiteSpace(extra.Proxy))
                options["proxy"] = extra.Proxy.Trim();
            if (!string.IsNullOrWhiteSpace(extra.OpenApiUrl))
                options["openapi"] = extra.OpenApiUrl.Trim();
            if (extra.DelaySeconds > 0)
                options["delay"] = extra.DelaySeconds;
            if (extra.Headers is { Count: > 0 })
                options["headers"] = extra.Headers;
            if (extra.SeedUrls is { Count: > 0 })
                options["seed_urls"] = extra.SeedUrls;
            if (extra.AuthTest) options["auth_test"] = true;
            if (extra.IdorAnon) options["idor_anon"] = true;
            if (extra.WafAdaptive) options["waf_adaptive"] = true;
            if (extra.BizLogic) options["bizlogic"] = true;
            if (extra.UseNuclei) options["nuclei"] = true;
            if (!string.IsNullOrWhiteSpace(extra.NucleiTemplates))
                options["nuclei_templates"] = extra.NucleiTemplates
                    .Split(',', StringSplitOptions.RemoveEmptyEntries |
                                  StringSplitOptions.TrimEntries)
                    .ToList();
            if (!string.IsNullOrWhiteSpace(extra.NucleiTemplatesDir))
                options["nuclei_templates_dir"] =
                    extra.NucleiTemplatesDir.Trim();
            if (!string.IsNullOrWhiteSpace(extra.NucleiSeverities))
                options["nuclei_severities"] = extra.NucleiSeverities.Trim();
            if (!string.IsNullOrWhiteSpace(extra.NucleiTags))
                options["nuclei_tags"] = extra.NucleiTags.Trim();
            if (!string.IsNullOrWhiteSpace(extra.ZapUrl))
                options["zap_url"] = extra.ZapUrl.Trim();
            if (!string.IsNullOrWhiteSpace(extra.ZapKey))
                options["zap_key"] = extra.ZapKey.Trim();
            if (!string.IsNullOrWhiteSpace(extra.HarFile))
                options["har_file"] = extra.HarFile.Trim();
            if (!string.IsNullOrWhiteSpace(extra.ClientName))
                options["client_name"] = extra.ClientName.Trim();
            if (!string.IsNullOrWhiteSpace(extra.CompanyName))
                options["company"] = extra.CompanyName.Trim();
            if (!string.IsNullOrWhiteSpace(extra.RecordedSession))
            {
                options["recorded_session"] = extra.RecordedSession.Trim();
                options["recorded_role"] =
                    string.IsNullOrWhiteSpace(extra.RecordedRole)
                        ? "primary" : extra.RecordedRole.Trim();
            }
            if (!string.IsNullOrWhiteSpace(extra.AuthUser))
            {
                var auth = new Dictionary<string, object?>
                {
                    ["username"] = extra.AuthUser.Trim(),
                    ["password"] = extra.AuthPassword ?? "",
                };
                if (!string.IsNullOrWhiteSpace(extra.LoginUrl))
                    auth["login_url"] = extra.LoginUrl.Trim();
                options["auth"] = auth;
            }
        }
        var command = JsonSerializer.Serialize(new
        {
            cmd = "scan",
            target,
            profile,
            options,
            data_dir = HistoryStore.DataDir,
        });
        await _process.StandardInput.WriteLineAsync(command);
        await _process.StandardInput.FlushAsync();

        // Engine chatter goes to stderr; keep the last lines for error reports.
        var stderrTail = new List<string>();
        _ = Task.Run(async () =>
        {
            try
            {
                string? line;
                while ((line = await _process.StandardError.ReadLineAsync()) != null)
                {
                    lock (stderrTail)
                    {
                        stderrTail.Add(line);
                        if (stderrTail.Count > 20) stderrTail.RemoveAt(0);
                    }
                }
            }
            catch { /* engine died; the stdout loop reports it */ }
        });

        string? outLine;
        var sawTerminal = false;
        try
        {
        while ((outLine = await _process.StandardOutput.ReadLineAsync()) != null)
        {
            if (string.IsNullOrWhiteSpace(outLine)) continue;
            JsonDocument doc;
            try { doc = JsonDocument.Parse(outLine); }
            catch (JsonException) { continue; } // never let junk kill the UI
            using (doc)
            {
                var root = doc.RootElement;
                var type = root.TryGetProperty("type", out var t)
                    ? t.GetString() : null;
                switch (type)
                {
                    case "phase":
                        Phase?.Invoke(GetString(root, "message"));
                        break;
                    case "progress":
                        Progress?.Invoke(
                            root.TryGetProperty("pct", out var p) ? p.GetInt32() : 0,
                            GetString(root, "message"));
                        break;
                    case "finding":
                        if (root.TryGetProperty("finding", out var f))
                            FindingReceived?.Invoke(ParseFinding(f));
                        break;
                    case "done":
                        sawTerminal = true;
                        Done?.Invoke(root.TryGetProperty("result", out var r)
                            ? r.Clone() : default);
                        break;
                    case "log":
                        Log?.Invoke(GetString(root, "message"));
                        break;
                    case "paused":
                        Paused?.Invoke();
                        break;
                    case "resumed":
                        Resumed?.Invoke();
                        break;
                    case "error":
                        sawTerminal = true;
                        Failed?.Invoke(GetString(root, "message"));
                        break;
                }
            }
        }
        }
        catch (Exception ex)
        {
            // Engine pipe broke: report it, never take the app down.
            if (!sawTerminal)
            {
                sawTerminal = true;
                Failed?.Invoke("Engine connection lost: " + ex.Message);
            }
        }
        try { await _process.WaitForExitAsync(); } catch { }
        if (!sawTerminal)
        {
            string tail;
            lock (stderrTail) tail = string.Join("\n", stderrTail);
            Failed?.Invoke("Engine stopped without a result." +
                           (tail.Length > 0 ? "\n" + tail : ""));
        }
    }

    private static string GetString(JsonElement el, string name) =>
        el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() ?? "" : "";

    private static Finding ParseFinding(JsonElement f) => new()
    {
        Severity = GetString(f, "severity") is { Length: > 0 } s ? s : "Info",
        Title = GetString(f, "title"),
        Url = GetString(f, "url"),
        Param = GetString(f, "param"),
        Detail = GetString(f, "detail"),
        Proof = GetString(f, "proof"),
        Confidence = GetString(f, "confidence"),
        Remediation = GetString(f, "remediation"),
        Status = GetString(f, "status") is { Length: > 0 } st ? st : "Open",
        Cwe = GetString(f, "cwe"),
        Payload = GetString(f, "payload"),
        About = GetString(f, "about"),
        Request = GetString(f, "request"),
        ResponseSnippet = GetString(f, "response_snippet"),
    };

    /// <summary>
    /// One-shot bridge command (export, retest, diff, ticket, repeat,
    /// 403 tester, custom checks, rules, login sessions, nuclei).
    /// Returns the "data" element; throws with the bridge error text.
    /// Secrets inside the command travel over the pipe only.
    /// </summary>
    public async Task<JsonElement> RunCommandAsync(
        object command,
        Action<string>? onPhase = null,
        Action<int, string>? onProgress = null)
    {
        var (python, bridge) = Locate();
        var psi = new ProcessStartInfo
        {
            FileName = python,
            Arguments = $"\"{bridge}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardInputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException(
                "Could not start engine process.");
        await proc.StandardInput.WriteLineAsync(
            JsonSerializer.Serialize(command));
        await proc.StandardInput.FlushAsync();
        proc.StandardInput.Close();
        var stderr = proc.StandardError.ReadToEndAsync();
        JsonElement? data = null;
        string? error = null;
        string? line;
        while ((line = await proc.StandardOutput.ReadLineAsync()) != null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            JsonDocument doc;
            try { doc = JsonDocument.Parse(line); }
            catch (JsonException) { continue; }
            using (doc)
            {
                var root = doc.RootElement;
                switch (GetString(root, "type"))
                {
                    case "phase":
                        onPhase?.Invoke(GetString(root, "message"));
                        break;
                    case "progress":
                        onProgress?.Invoke(
                            root.TryGetProperty("pct", out var pp)
                                ? pp.GetInt32() : 0,
                            GetString(root, "message"));
                        break;
                    case "result":
                        if (root.TryGetProperty("data", out var d))
                            data = d.Clone();
                        break;
                    case "error":
                        error = GetString(root, "message");
                        break;
                }
            }
        }
        await proc.WaitForExitAsync();
        if (error != null) throw new InvalidOperationException(error);
        if (data == null)
        {
            var tail = (await stderr).Trim();
            throw new InvalidOperationException(
                "Engine stopped without a result." +
                (tail.Length > 0
                    ? "\n" + tail[Math.Max(0, tail.Length - 800)..]
                    : ""));
        }
        return data.Value;
    }

    /// <summary>Pause/resume: a control line on the same stdin pipe.
    /// The bridge gate stops new engine requests while paused.</summary>
    public async Task SendControlAsync(string cmd)
    {
        if (_process is not { HasExited: false }) return;
        await _process.StandardInput.WriteLineAsync(
            JsonSerializer.Serialize(new { cmd }));
        await _process.StandardInput.FlushAsync();
    }

    /// <summary>Stopping a scan = killing the engine child process.</summary>
    public void Stop()
    {
        try
        {
            if (_process is { HasExited: false })
                _process.Kill(entireProcessTree: true);
        }
        catch { /* already gone */ }
        _process?.Dispose();
        _process = null;
    }

    public void Dispose() => Stop();
}
