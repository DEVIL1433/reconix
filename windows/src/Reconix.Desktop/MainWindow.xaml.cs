using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using Microsoft.Win32;

namespace Reconix.Desktop;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm = new();
    private readonly EngineClient _engine = new();
    private readonly HistoryStore _history = new();
    private string _currentTarget = "";
    private string _currentProfile = "full";
    private int _lastRisk;
    private bool _paused;
    private Finding? _selectedFinding;

    public MainWindow()
    {
        InitializeComponent();
        // Keep the window inside the work area (at 150% scaling the
        // footer was cut off) and center it on screen.
        var work = SystemParameters.WorkArea;
        Width = Math.Min(Width, work.Width - 24);
        Height = Math.Min(Height, work.Height - 24);
        Left = work.Left + (work.Width - Width) / 2;
        Top = work.Top + (work.Height - Height) / 2;
        DataContext = _vm;
        FindingsGrid.SelectionChanged += (_, _) =>
        {
            if (FindingsGrid.SelectedItem is Finding f) ShowFindingDetail(f);
        };
        _engine.Phase += msg => Dispatcher.Invoke(() => _vm.Status = msg);
        _engine.Progress += (pct, msg) => Dispatcher.Invoke(() =>
        {
            _vm.Progress = pct;
            if (!string.IsNullOrEmpty(msg)) _vm.Status = $"{pct}% — {msg}";
        });
        _engine.FindingReceived += f => Dispatcher.Invoke(() =>
        { _vm.AddFinding(f); RefreshDashboard(); });
        _engine.Log += msg => Dispatcher.Invoke(() => AppendLog(msg));
        _engine.Paused += () => Dispatcher.Invoke(() =>
        {
            _paused = true;
            PauseButton.Content = "Resume";
            _vm.Status = "Scan paused — no new requests are being sent.";
        });
        _engine.Resumed += () => Dispatcher.Invoke(() =>
        {
            _paused = false;
            PauseButton.Content = "Pause";
            _vm.Status = "Scan resumed.";
        });
        _engine.Done += result => Dispatcher.Invoke(() => OnScanDone(result));
        _engine.Failed += msg => Dispatcher.Invoke(() =>
        {
            _vm.Status = "Scan failed: " + msg;
            SetScanning(false);
        });
        ReloadHistory();
        LoadSettings();
        _ = RefreshSessionsSafe();
        _ = RefreshCustomChecksSafe();
        _ = RefreshRulesSafe();
        ShowPage("Dashboard");
        SetActiveNav(NavDashboard);
    }

    private void ReloadHistory()
    {
        _vm.History.Clear();
        try
        {
            foreach (var row in _history.Load()) _vm.History.Add(row);
            _vm.NotifyTotals();
            RefreshDashboard();
            RefreshHistoryPage();
        }
        catch (Exception ex)
        {
            _vm.Status = "History load failed: " + ex.Message;
        }
    }


    // Dashboard numbers come from real data only: open findings are
    // the latest completed scan per target, with the running scan
    // (if any) replacing its target's row while it runs. Info
    // findings are not counted as open vulnerabilities.
    private void RefreshDashboard()
    {
        try
        {
            var latest = new Dictionary<string, ScanSummary>(
                StringComparer.OrdinalIgnoreCase);
            foreach (var row in _vm.History) // newest first
            {
                var host = HostOf(row.Target);
                if (!latest.ContainsKey(host)) latest[host] = row;
            }

            var rows = latest.Values.Select(r => new TargetRow
            {
                Target = HostOf(r.Target),
                Critical = r.Critical, High = r.High,
                Medium = r.Medium, Low = r.Low,
            }).ToList();

            // Findings behind the Top Vulnerabilities list.
            var topSource = latest.Values
                .SelectMany(r => ParseFindingsJson(r.FindingsJson))
                .ToList();

            if (_vm.Scanning && _currentTarget.Length > 0)
            {
                var host = HostOf(_currentTarget);
                rows.RemoveAll(r => string.Equals(
                    r.Target, host, StringComparison.OrdinalIgnoreCase));
                rows.Add(new TargetRow
                {
                    Target = host,
                    Critical = _vm.Critical, High = _vm.High,
                    Medium = _vm.Medium, Low = _vm.Low,
                });
                if (latest.TryGetValue(host, out var old))
                {
                    var oldTitles = ParseFindingsJson(old.FindingsJson)
                        .Select(f => f.Title).ToHashSet();
                    topSource.RemoveAll(f => oldTitles.Contains(f.Title) &&
                        ! _vm.Findings.Any(c => c.Title == f.Title));
                }
                topSource.AddRange(_vm.Findings);
            }

            rows.Sort((a, b) => b.Total != a.Total
                ? b.Total.CompareTo(a.Total)
                : string.Compare(a.Target, b.Target,
                                 StringComparison.OrdinalIgnoreCase));
            _vm.Dashboard.SetData(rows, ComputeTopVulns(topSource),
                _vm.Scanning ? 1 : 0,
                _vm.History.Count + (_vm.Scanning ? 1 : 0));
        }
        catch (Exception ex)
        {
            App.LogCrash("RefreshDashboard", ex);
        }
    }

    private static string HostOf(string target)
    {
        var t = (target ?? "").Trim();
        if (Uri.TryCreate(t, UriKind.Absolute, out var uri) &&
            uri.Host.Length > 0)
            return uri.Host;
        return t.Length == 0 ? "(unknown target)" : t;
    }

    // Top Vulnerabilities list from real findings: most common
    // proven (non-Info) titles first, worst severity breaks ties.
    private static List<TopVuln> ComputeTopVulns(
        IEnumerable<Finding> source)
    {
        var rank = new Dictionary<string, int>
        {
            ["Critical"] = 0, ["High"] = 1, ["Medium"] = 2,
            ["Low"] = 3, ["Info"] = 4,
        };
        return source
            .Where(f => f.Severity != "Info" && f.Title.Length > 0)
            .GroupBy(f => f.Title)
            .Select(g => new TopVuln
            {
                Title = g.Key,
                Count = g.Count(),
                Severity = g.OrderBy(f => rank.GetValueOrDefault(
                    f.Severity, 4)).First().Severity,
            })
            .OrderByDescending(v => v.Count)
            .ThenBy(v => rank.GetValueOrDefault(v.Severity, 4))
            .ThenBy(v => v.Title, StringComparer.OrdinalIgnoreCase)
            .Take(5).ToList();
    }

    // ---------- History page: domain -> scans -> full result ----------
    private bool _historySelecting;
    private HistoryDomain? _historyDomain;

    private void RefreshHistoryPage()
    {
        try
        {
            var domains = _vm.History
                .GroupBy(r => HostOf(r.Target),
                         StringComparer.OrdinalIgnoreCase)
                .Select(g => new HistoryDomain
                {
                    Host = g.Key,
                    Scans = g.OrderByDescending(r => r.Id).ToList(),
                })
                .OrderByDescending(d => d.Scans[0].Id)
                .ToList();
            var keepHost = (HistoryDomainList.SelectedItem as HistoryDomain)?.Host;
            _historySelecting = true;
            HistoryDomainList.ItemsSource = domains;
            HistoryEmpty.Visibility = domains.Count == 0
                ? Visibility.Visible : Visibility.Collapsed;
            var pick = domains.FirstOrDefault(d => string.Equals(
                           d.Host, keepHost,
                           StringComparison.OrdinalIgnoreCase))
                       ?? domains.FirstOrDefault();
            HistoryDomainList.SelectedItem = pick;
            _historySelecting = false;
            ShowHistoryDomain(pick);
        }
        catch (Exception ex)
        {
            _historySelecting = false;
            App.LogCrash("RefreshHistoryPage", ex);
        }
    }

    private void HistoryDomain_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_historySelecting) return;
        ShowHistoryDomain(HistoryDomainList.SelectedItem as HistoryDomain);
        // Devil's order: clicking a domain shows its dashboard.
        Dispatcher.BeginInvoke(ScrollHistoryDashboardIntoView,
                System.Windows.Threading.DispatcherPriority.ContextIdle);
    }

    // Bring the History dashboard to the top of the page view, so
    // a domain/scan click shows the whole dashboard, not just its
    // heading peeking at the bottom of the screen.
    private void ScrollHistoryDashboardIntoView()
    {
        try
        {
            PageScroll.UpdateLayout();
            if (PageScroll.Content is not Visual content) return;
            var y = HistoryDashboardTitle
                .TransformToAncestor(content)
                .Transform(new Point(0, 0)).Y;
            PageScroll.ScrollToVerticalOffset(Math.Max(0, y - 8));
        }
        catch (Exception ex)
        {
            App.LogCrash("ScrollHistoryDashboardIntoView", ex);
            HistoryDashboardTitle.BringIntoView();
        }
    }

    private void ShowHistoryDomain(HistoryDomain? domain)
    {
        _historyDomain = domain;
        if (domain == null)
        {
            HistoryDomainTitle.Text = "Select a domain";
            HistoryScanList.ItemsSource = null;
            HistoryResultCard.Visibility = Visibility.Collapsed;
            HistoryDashboardTitle.Text = "Domain dashboard";
            HistoryDashboardSubtitle.Text =
                "Click a domain to see its dashboard. Click a scan " +
                "to see that scan's dashboard and full result below.";
            _vm.HistoryDashboard.SetData(
                Array.Empty<TargetRow>(), Array.Empty<TopVuln>(), 0, 0);
            return;
        }
        HistoryDomainTitle.Text = domain.Host;
        _historySelecting = true;
        HistoryScanList.ItemsSource = domain.Scans;
        HistoryScanList.SelectedItem = domain.Scans.FirstOrDefault();
        _historySelecting = false;
        ShowHistoryScan(domain.Scans.FirstOrDefault());
    }

    private void HistoryScan_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_historySelecting) return;
        ShowHistoryScan(HistoryScanList.SelectedItem as ScanSummary);
        // Clicking a scan shows that scan's dashboard (result below).
        Dispatcher.BeginInvoke(ScrollHistoryDashboardIntoView,
                System.Windows.Threading.DispatcherPriority.ContextIdle);
    }

    private void ShowHistoryScan(ScanSummary? row)
    {
        if (row == null)
        {
            HistoryResultCard.Visibility = Visibility.Collapsed;
            return;
        }
        var findings = ParseFindingsJson(row.FindingsJson);
        HistoryResultCard.Visibility = Visibility.Visible;
        HistoryResultTitle.Text = "Scan result — " + HostOf(row.Target);
        HistoryResultMeta.Text =
            $"{row.When} UTC · {row.Profile} profile · {row.Pages} pages · " +
            $"risk {row.RiskScore}/100 · target {row.Target}";
        HistCrit.Text = row.Critical.ToString();
        HistHigh.Text = row.High.ToString();
        HistMed.Text = row.Medium.ToString();
        HistLow.Text = row.Low.ToString();
        HistInfo.Text = row.Info.ToString();
        HistoryFindingsGrid.ItemsSource = findings;
        HistoryFindingsEmpty.Visibility = findings.Count == 0
            ? Visibility.Visible : Visibility.Collapsed;
        RefreshHistoryDashboard(row, findings);
        // Exports on this page export this scan: load it as the
        // current result (same as Reports -> Load selected scan).
        if (!_vm.Scanning)
        {
            _vm.ResetCounts();
            foreach (var f in findings) _vm.AddFinding(f);
            _currentTarget = row.Target;
            _currentProfile = row.Profile;
            _lastRisk = row.RiskScore;
            RefreshDashboard();
        }
    }

    // History dashboard: the exact Dashboard-page layout, filled
    // with the clicked scan's data. Clicking a domain selects its
    // latest scan, so a domain click shows the latest dashboard;
    // clicking a scan shows that scan's dashboard above its full
    // result. All numbers are that scan's real saved data.
    private void RefreshHistoryDashboard(ScanSummary row,
                                         List<Finding> findings)
    {
        var host = HostOf(row.Target);
        var domainScans = _historyDomain != null &&
            string.Equals(_historyDomain.Host, host,
                          StringComparison.OrdinalIgnoreCase)
            ? _historyDomain.Scans
            : _vm.History.Where(r => string.Equals(
                  HostOf(r.Target), host,
                  StringComparison.OrdinalIgnoreCase)).ToList();
        var isLatest = domainScans.FirstOrDefault()?.Id == row.Id;
        HistoryDashboardTitle.Text = "Dashboard — " + host;
        HistoryDashboardSubtitle.Text =
            (isLatest ? "Latest scan of this domain. "
                      : "Selected scan of this domain. ") +
            $"{row.When} UTC · {row.Profile} profile · " +
            $"{row.Pages} pages · risk {row.RiskScore}/100. " +
            "Full result and report export are below.";
        var rows = new List<TargetRow>
        {
            new()
            {
                Target = host,
                Critical = row.Critical, High = row.High,
                Medium = row.Medium, Low = row.Low,
            },
        };
        var running = _vm.Scanning &&
            string.Equals(HostOf(_currentTarget), host,
                          StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        _vm.HistoryDashboard.SetData(rows, ComputeTopVulns(findings),
                                     running, domainScans.Count);
    }

    private void SetScanning(bool scanning)
    {
        _vm.Scanning = scanning;
        RefreshDashboard();
        StartButton.IsEnabled = !scanning;
        StopButton.Visibility = scanning ? Visibility.Visible : Visibility.Collapsed;
        PauseButton.Visibility = scanning ? Visibility.Visible : Visibility.Collapsed;
        if (!scanning) { _paused = false; PauseButton.Content = "Pause"; }
    }

    private async void Start_Click(object sender, RoutedEventArgs e)
    {
        // async void: nothing may escape this method, or the app dies.
        try
        {
            var target = TargetBox.Text.Trim();
            if (target.Length == 0)
            {
                _vm.Status = "Enter a target URL first.";
                return;
            }
            _currentTarget = target;
            _currentProfile = (ProfileBox.SelectedItem as ComboBoxItem)?.Content?.ToString()
                              ?? "full";
            _vm.ResetCounts();
            FindingDetail.Text = "";
            FindingDetailPanel.Visibility = Visibility.Collapsed;
            ScanLog.Items.Clear();
            SetScanning(true);
            _vm.Status = $"Starting scan: {target} ({_currentProfile})";
            await _engine.StartScanAsync(
                target, _currentProfile,
                ParseInt(MaxPagesBox.Text, 60),
                ParseInt(MaxDepthBox.Text, 3),
                ParseInt(ThreadsBox.Text, 6),
                CollectOptions());
        }
        catch (Exception ex)
        {
            App.LogCrash("Start scan", ex);
            _vm.Status = "Scan failed: " + ex.Message;
            SetScanning(false);
        }
    }

    private ScanOptions CollectOptions()
    {
        var headers = new Dictionary<string, string>();
        foreach (var line in HeadersBox.Text.Split('\n'))
        {
            var i = line.IndexOf(':');
            if (i > 0)
                headers[line[..i].Trim()] = line[(i + 1)..].Trim();
        }
        var seeds = SeedUrlsBox.Text.Split('\n')
            .Select(s => s.Trim()).Where(s => s.Length > 0).ToList();
        double.TryParse(DelayBox.Text.Trim(),
            System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out var delay);
        return new ScanOptions
        {
            AuthUser = AuthUserBox.Text,
            AuthPassword = AuthPassBox.Password,
            LoginUrl = AuthUrlBox.Text,
            Cookie = CookieBox.Text,
            CookieB = CookieBBox.Text,
            CookieAdmin = CookieAdminBox.Text,
            Proxy = ProxyBox.Text,
            OpenApiUrl = OpenApiBox.Text,
            DelaySeconds = delay,
            Headers = headers,
            SeedUrls = seeds,
            AuthTest = AuthTestChk.IsChecked == true,
            IdorAnon = IdorAnonChk.IsChecked == true,
            WafAdaptive = WafAdaptiveChk.IsChecked == true,
            BizLogic = BizLogicChk.IsChecked == true,
            UseNuclei = NucleiChk.IsChecked == true,
            NucleiTemplates = NucleiTemplatesBox.Text,
            NucleiTemplatesDir = NucleiDirBox.Text,
            NucleiSeverities = NucleiSevBox.Text,
            NucleiTags = NucleiTagsBox.Text,
            ZapUrl = ZapUrlBox.Text,
            ZapKey = ZapKeyBox.Password,
            HarFile = HarFileBox.Text,
            ClientName = ClientNameBox.Text,
            CompanyName = SetCompanyBox.Text,
            RecordedSession = RecordedSessionBox.Text,
            RecordedRole = (RecordedRoleBox.SelectedItem as ComboBoxItem)
                ?.Content?.ToString(),
        };
    }

    private void FindingSearch_Changed(object sender, TextChangedEventArgs e)
    {
        var q = FindingSearchBox.Text.Trim();
        var view = CollectionViewSource.GetDefaultView(_vm.Findings);
        view.Filter = q.Length == 0
            ? null
            : o => o is Finding f &&
                   (f.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    f.Url.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    f.Severity.Contains(q, StringComparison.OrdinalIgnoreCase));
    }

    private void ClearHistory_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _history.Clear();
            ReloadHistory();
            _vm.Status = "Scan history cleared.";
        }
        catch (Exception ex)
        {
            _vm.Status = "Could not clear history: " + ex.Message;
        }
    }

    private string? PickSavePath(string filter, string ext)
    {
        var dlg = new SaveFileDialog
        {
            Filter = filter,
            FileName = $"reconix-report-{DateTime.Now:yyyyMMdd-HHmm}.{ext}",
        };
        return dlg.ShowDialog(this) == true ? dlg.FileName : null;
    }

    private void ExportJson_Click(object sender, RoutedEventArgs e)
    {
        if (PickSavePath("JSON report|*.json", "json") is not { } path) return;
        var data = new
        {
            tool = "Reconix",
            engine = "4.9",
            exported = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + " UTC",
            target = _currentTarget,
            profile = _currentProfile,
            findings = _vm.Findings.Select(f => new
            {
                f.Severity, f.Title, f.Url, f.Param, f.Detail, f.Proof,
                f.Confidence, f.Remediation, f.Status,
            }),
            history = _vm.History,
        };
        File.WriteAllText(path,
            JsonSerializer.Serialize(data,
                new JsonSerializerOptions { WriteIndented = true }));
        _vm.Status = "Report exported: " + path;
    }

    private void ExportCsv_Click(object sender, RoutedEventArgs e)
    {
        if (PickSavePath("CSV report|*.csv", "csv") is not { } path) return;
        static string Q(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";
        var sb = new StringBuilder("Severity,Finding,URL,Param,Confidence,Status,Remediation\n");
        foreach (var f in _vm.Findings)
            sb.AppendLine(string.Join(",", Q(f.Severity), Q(f.Title), Q(f.Url),
                Q(f.Param), Q(f.Confidence), Q(f.Status), Q(f.Remediation)));
        File.WriteAllText(path, sb.ToString());
        _vm.Status = "Report exported: " + path;
    }

    private void ExportHtml_Click(object sender, RoutedEventArgs e)
    {
        if (PickSavePath("HTML report|*.html", "html") is not { } path) return;
        static string E(string s) => WebUtility.HtmlEncode(s);
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset=\"utf-8\">")
          .Append("<title>Reconix report</title><style>")
          .Append("body{font-family:Segoe UI,Arial;background:#0B0B0D;color:#F4F4F5;margin:40px}")
          .Append("table{border-collapse:collapse;width:100%}")
          .Append("td,th{border-bottom:1px solid #232329;padding:10px;text-align:left}")
          .Append(".muted{color:#A1A1AA}</style></head><body>")
          .Append("<h1>Reconix report</h1>")
          .Append($"<p class=\"muted\">Target: {E(_currentTarget)} · Profile: {E(_currentProfile)}")
          .Append($" · Exported {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC · Engine 4.9</p>")
          .Append($"<p>Critical {_vm.Critical} · High {_vm.High} · Medium {_vm.Medium}")
          .Append($" · Low {_vm.Low} · Info {_vm.Info}</p>")
          .Append("<table><tr><th>Severity</th><th>Finding</th><th>URL</th>")
          .Append("<th>Confidence</th><th>Status</th></tr>");
        foreach (var f in _vm.Findings)
            sb.Append($"<tr><td>{E(f.Severity)}</td><td>{E(f.Title)}</td>")
              .Append($"<td>{E(f.Url)}</td><td>{E(f.Confidence)}</td>")
              .Append($"<td>{E(f.Status)}</td></tr>");
        sb.Append("</table><p class=\"muted\">Built by xdynamo25</p></body></html>");
        File.WriteAllText(path, sb.ToString());
        _vm.Status = "Report exported: " + path;
    }

    private void AppendLog(string msg)
    {
        ScanLog.Items.Add($"{DateTime.Now:HH:mm:ss}  {msg}");
        while (ScanLog.Items.Count > 600) ScanLog.Items.RemoveAt(0);
        if (ScanLog.Items.Count > 0)
            ScanLog.ScrollIntoView(ScanLog.Items[ScanLog.Items.Count - 1]);
    }

    private async void Pause_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await _engine.SendControlAsync(_paused ? "resume" : "pause");
        }
        catch (Exception ex)
        {
            _vm.Status = "Pause failed: " + ex.Message;
        }
    }

    private void ShowFindingDetail(Finding f)
    {
        _selectedFinding = f;
        DetailTitle.Text = f.Title;
        DetailMeta.Text =
            $"{f.Severity}  ·  {f.Url}" +
            (string.IsNullOrEmpty(f.Param) ? "" : $"  ·  param: {f.Param}") +
            (string.IsNullOrEmpty(f.Cwe) ? "" : $"  ·  {f.Cwe}") +
            (string.IsNullOrEmpty(f.Confidence) ? "" : $"  ·  confidence: {f.Confidence}") +
            $"  ·  status: {f.Status}";
        FindingDetail.Text = FindingDetailText(f);
        FindingDetailPanel.Visibility = Visibility.Visible;
    }

    private static string FindingDetailText(Finding f)
    {
        var sb = new StringBuilder();
        void Add(string label, string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            if (sb.Length > 0) sb.AppendLine().AppendLine();
            sb.AppendLine(label).Append(value.Trim());
        }
        Add("About:", f.About);
        Add("Description:", f.Detail);
        Add("Evidence / proof:", f.Proof);
        Add("Payload:", f.Payload);
        // Request/response arrive with Cookie/Authorization redacted
        // by the bridge — credential values never reach this panel.
        Add("Request:", f.Request);
        Add("Response (snippet):", f.ResponseSnippet);
        Add("Fix:", f.Remediation);
        return sb.Length > 0 ? sb.ToString()
            : "No extra detail was recorded for this finding.";
    }

    private void CopyFinding_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedFinding is not { } f) return;
        try
        {
            Clipboard.SetText(
                $"{f.Severity}: {f.Title}\n{f.Url}\n\n{FindingDetailText(f)}");
            _vm.Status = "Finding copied to clipboard.";
        }
        catch (Exception ex)
        {
            _vm.Status = "Copy failed: " + ex.Message;
        }
    }

    private void CloseFinding_Click(object sender, RoutedEventArgs e) =>
        FindingDetailPanel.Visibility = Visibility.Collapsed;

    private void Stop_Click(object sender, RoutedEventArgs e)
    {
        _engine.Stop();
        _vm.Status = "Scan stopped.";
        SetScanning(false);
    }

    private void OnScanDone(JsonElement result)
    {
        SetScanning(false);
        _vm.Progress = 100;
        var pages = GetInt(result, "pages");
        var risk = GetInt(result, "risk_score");
        var total = GetInt(result, "findings_total");
        _lastRisk = risk;
        _vm.Status = $"Scan complete: {total} findings on {pages} pages, " +
                     $"risk {risk}/100. Partial coverage is never \"clean\" — " +
                     "check what was actually tested.";
        try
        {
            _history.Save(new ScanSummary
            {
                Target = _currentTarget,
                Profile = _currentProfile,
                When = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"),
                Critical = _vm.Critical,
                High = _vm.High,
                Medium = _vm.Medium,
                Low = _vm.Low,
                Info = _vm.Info,
                Pages = pages,
                RiskScore = risk,
                FindingsJson = JsonSerializer.Serialize(
                    _vm.Findings.Select(FindingDict).ToList()),
            });
            ReloadHistory();
        }
        catch (Exception ex)
        {
            _vm.Status += " (history save failed: " + ex.Message + ")";
        }
        if (_vaptMode)
        {
            _vaptMode = false;
            _vm.Status += " VAPT mode: choose where to save the PDF report.";
            ExportEngine_Click("pdf", "PDF report|*.pdf");
        }
    }

    private static int GetInt(JsonElement el, string name) =>
        el.ValueKind == JsonValueKind.Object &&
        el.TryGetProperty(name, out var v) && v.TryGetInt32(out var n) ? n : 0;

    private static int ParseInt(string text, int fallback) =>
        int.TryParse(text.Trim(), out var n) && n > 0 ? n : fallback;

    private void NewScan_Click(object sender, RoutedEventArgs e)
    {
        ShowPage("NewScan");
        SetActiveNav(NavNewScan);
        TargetBox.Focus();
        TargetBox.SelectAll();
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn) return;
        var page = btn.Tag?.ToString() ?? "Dashboard";
        ShowPage(page);
        SetActiveNav(btn);
        if (page == "NewScan") TargetBox.Focus();
    }

    // Each tab has its own page: only the selected page is visible.
    private void ShowPage(string page)
    {
        PageScroll.ScrollToTop();
        var dash = page == "Dashboard";
        PageTitle.Visibility = dash ? Visibility.Collapsed : Visibility.Visible;
        PageSubtitle.Visibility = dash ? Visibility.Collapsed : Visibility.Visible;
        DashboardPage.Visibility = page == "Dashboard" ? Visibility.Visible : Visibility.Collapsed;
        NewScanPage.Visibility = page == "NewScan" ? Visibility.Visible : Visibility.Collapsed;
        FindingsPage.Visibility = page == "Findings" ? Visibility.Visible : Visibility.Collapsed;
        ReportsPage.Visibility = page == "Reports" ? Visibility.Visible : Visibility.Collapsed;
        HistoryPage.Visibility = page == "History" ? Visibility.Visible : Visibility.Collapsed;
        if (page == "History")
        {
            RefreshHistoryPage();
            // Selecting the domain/scan can make WPF scroll the page;
            // opening History should start at the domains list.
            Dispatcher.BeginInvoke(() => PageScroll.ScrollToTop());
        }
        ToolsPage.Visibility = page == "Tools" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = page == "Settings" ? Visibility.Visible : Visibility.Collapsed;

        (PageTitle.Text, PageSubtitle.Text) = page switch
        {
            "NewScan" => ("New Scan",
                "Target, scope and scan profile. Authorized security testing only."),
            "Findings" => ("Findings",
                "Vulnerabilities and evidence from the current scan."),
            "Reports" => ("Reports",
                "Scan reports and history saved on this machine."),
            "History" => ("History",
                "Every domain you scanned. Click a domain for its dashboard; click a scan for that scan's dashboard and full result."),
            "Tools" => ("Tools",
                "Repeater, 403 access-control tester and Nuclei."),
            "Settings" => ("Settings",
                "Defaults, login recorder, ticketing, custom checks and rules."),
            _ => ("Dashboard",
                "Scan overview, statistics and recent activity."),
        };
    }

    private void SetActiveNav(Button active)
    {
        foreach (var b in new[] { NavDashboard, NavNewScan, NavFindings,
                                  NavReports, NavHistory, NavTools, NavSettings })
        {
            b.Background = ReferenceEquals(b, active)
                ? (Brush)FindResource("NavActiveBrush")
                : Brushes.Transparent;
            b.Foreground = ReferenceEquals(b, active)
                ? (Brush)FindResource("TextBrush")
                : (Brush)FindResource("MutedBrush");
        }
    }

    private async Task RefreshSessionsSafe()
    {
        try { await RefreshSessions(); } catch { /* engine may be absent */ }
    }

    private async Task RefreshCustomChecksSafe()
    {
        try { await RefreshCustomChecks(); } catch { }
    }

    private async Task RefreshRulesSafe()
    {
        try { await RefreshRules(); } catch { }
    }

    // ------------------------------------------------ scan modes
    private bool _vaptMode;

    private void VaptMode_Click(object sender, RoutedEventArgs e)
    {
        _vaptMode = true;
        ProfileBox.SelectedIndex = 1; // full
        ModeLabel.Text = "VAPT mode: full profile, PDF report on finish.";
        _vm.Status = "VAPT mode ready. Enter the target and press Start Scan.";
    }

    private void DomainMode_Click(object sender, RoutedEventArgs e)
    {
        _vaptMode = false;
        ProfileBox.SelectedIndex = 4; // recon (extrecon)
        ModeLabel.Text = "Domain scan: external reconnaissance only.";
        _vm.Status = "Domain scan ready. Enter a domain and press Start Scan.";
    }

    // ------------------------------------------------ engine helpers
    private Dictionary<string, object?> ResultDict() => new()
    {
        ["target"] = _currentTarget,
        ["profile"] = _currentProfile,
        ["risk_score"] = _lastRisk,
        ["counts"] = new Dictionary<string, int>
        {
            ["Critical"] = _vm.Critical, ["High"] = _vm.High,
            ["Medium"] = _vm.Medium, ["Low"] = _vm.Low,
            ["Info"] = _vm.Info,
        },
        ["report_meta"] = new Dictionary<string, string>
        {
            ["client"] = ClientNameBox.Text.Trim(),
            ["company"] = SetCompanyBox.Text.Trim(),
        },
        ["findings"] = _vm.Findings.Select(FindingDict).ToList(),
    };

    private static Dictionary<string, object?> FindingDict(Finding f) => new()
    {
        ["severity"] = f.Severity, ["title"] = f.Title, ["url"] = f.Url,
        ["param"] = f.Param, ["detail"] = f.Detail, ["proof"] = f.Proof,
        ["confidence"] = f.Confidence, ["remediation"] = f.Remediation,
        ["status"] = f.Status, ["cwe"] = f.Cwe, ["payload"] = f.Payload,
        ["about"] = f.About, ["request"] = f.Request,
        ["response_snippet"] = f.ResponseSnippet,
    };

    private async Task<JsonElement> Engine(object command,
        Action<string>? onPhase = null,
        Action<int, string>? onProgress = null)
    {
        // Every bridge command carries the app data folder.
        var json = JsonSerializer.Serialize(command);
        using var doc = JsonDocument.Parse(json);
        var dict = new Dictionary<string, object?>();
        foreach (var prop in doc.RootElement.EnumerateObject())
            dict[prop.Name] = prop.Value.Clone();
        dict["data_dir"] = HistoryStore.DataDir;
        return await _engine.RunCommandAsync(dict, onPhase, onProgress);
    }

    private static string JStr(JsonElement el, string name) =>
        el.ValueKind == JsonValueKind.Object &&
        el.TryGetProperty(name, out var v) &&
        v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    // ------------------------------------------------ exports (engine)
    private async void ExportEngine_Click(string format, string filter)
    {
        try
        {
            if (PickSavePath(filter, format) is not { } path) return;
            var data = await Engine(new
            {
                cmd = "export", format, result = ResultDict(),
                out_path = path,
            });
            _vm.Status = $"Report exported ({format.ToUpperInvariant()}): " +
                         JStr(data, "path");
        }
        catch (Exception ex)
        {
            App.LogCrash("Export " + format, ex);
            _vm.Status = "Export failed: " + ex.Message;
        }
    }

    private void ExportPdf_Click(object sender, RoutedEventArgs e) =>
        ExportEngine_Click("pdf", "PDF report|*.pdf");
    private void ExportDocx_Click(object sender, RoutedEventArgs e) =>
        ExportEngine_Click("docx", "Word report|*.docx");
    private void ExportXlsx_Click(object sender, RoutedEventArgs e) =>
        ExportEngine_Click("xlsx", "Excel report|*.xlsx");
    private void ExportHar_Click(object sender, RoutedEventArgs e) =>
        ExportEngine_Click("har", "HAR archive|*.har");

    // ------------------------------------------------ retest / diff
    private async void RetestFinding_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (FindingsGrid.SelectedItem is not Finding f)
            {
                RetestStatus.Text = "Select a finding first.";
                return;
            }
            RetestStatus.Text = "Retesting (replaying the original request)…";
            var data = await Engine(new
            {
                cmd = "retest", finding = FindingDict(f),
            });
            RetestStatus.Text =
                $"{JStr(data, "verdict")} — {JStr(data, "detail")}";
            if (JStr(data, "verdict") == "Fixed") f.Status = "Fixed";
        }
        catch (Exception ex)
        {
            App.LogCrash("Retest finding", ex);
            RetestStatus.Text = "Retest failed: " + ex.Message;
        }
    }

    private List<Finding> ParseFindingsJson(string json)
    {
        var list = new List<Finding>();
        try
        {
            using var doc = JsonDocument.Parse(
                string.IsNullOrWhiteSpace(json) ? "[]" : json);
            foreach (var el in doc.RootElement.EnumerateArray())
                list.Add(new Finding
                {
                    Severity = JStr(el, "severity") is { Length: > 0 } s
                        ? s : "Info",
                    Title = JStr(el, "title"), Url = JStr(el, "url"),
                    Param = JStr(el, "param"), Detail = JStr(el, "detail"),
                    Proof = JStr(el, "proof"),
                    Confidence = JStr(el, "confidence"),
                    Remediation = JStr(el, "remediation"),
                    Status = JStr(el, "status") is { Length: > 0 } st
                        ? st : "Open",
                    Cwe = JStr(el, "cwe"), Payload = JStr(el, "payload"),
                    About = JStr(el, "about"),
                    Request = JStr(el, "request"),
                    ResponseSnippet = JStr(el, "response_snippet"),
                });
        }
        catch { /* old history rows have no findings */ }
        return list;
    }

    private void LoadHistoryFindings_Click(object sender, RoutedEventArgs e)
    {
        if (HistoryGrid.SelectedItem is not ScanSummary row)
        {
            DiffStatus.Text = "Select a scan in the history first.";
            return;
        }
        var findings = ParseFindingsJson(row.FindingsJson);
        _vm.ResetCounts();
        foreach (var f in findings) _vm.AddFinding(f);
        _currentTarget = row.Target;
        _currentProfile = row.Profile;
        _lastRisk = row.RiskScore;
        DiffStatus.Text = findings.Count == 0
            ? "That scan has no saved findings (scans from before this " +
              "update only kept counts)."
            : $"Loaded {findings.Count} findings from {row.When} UTC. " +
              "See the Findings page; exports now use this scan.";
    }

    private async void DiffHistory_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (HistoryGrid.SelectedItem is not ScanSummary row)
            {
                DiffStatus.Text = "Select the newer scan first.";
                return;
            }
            var prev = _vm.History
                .Where(h => h.Id < row.Id &&
                            string.Equals(h.Target, row.Target,
                                StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(h => h.Id).FirstOrDefault();
            if (prev == null)
            {
                DiffStatus.Text =
                    "No earlier scan of the same target to diff against.";
                return;
            }
            DiffStatus.Text = "Comparing scans…";
            Dictionary<string, object?> Res(ScanSummary r) => new()
            {
                ["target"] = r.Target, ["profile"] = r.Profile,
                ["findings"] = ParseFindingsJson(r.FindingsJson)
                    .Select(FindingDict).ToList(),
            };
            var data = await Engine(new Dictionary<string, object?>
            {
                ["cmd"] = "diff", ["old"] = Res(prev), ["new"] = Res(row),
            });
            var summary = data.TryGetProperty("summary", out var sm)
                ? sm.ToString() : "";
            var lines = new List<string>
            {
                $"Diff {prev.When} → {row.When} (UTC): {summary}",
            };
            foreach (var key in new[] { "new", "fixed" })
                if (data.TryGetProperty(key, out var arr))
                    foreach (var f in arr.EnumerateArray())
                        lines.Add($"{key.ToUpperInvariant()}: " +
                                  $"[{JStr(f, "severity")}] " +
                                  $"{JStr(f, "title")} — {JStr(f, "url")}");
            DiffStatus.Text = string.Join("\n", lines);
        }
        catch (Exception ex)
        {
            App.LogCrash("Scan diff", ex);
            DiffStatus.Text = "Diff failed: " + ex.Message;
        }
    }

    // ------------------------------------------------ repeater
    private async void RepeatSend_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var headers = new Dictionary<string, string>();
            foreach (var line in RepeatHeadersBox.Text.Split('\n'))
            {
                var i = line.IndexOf(':');
                if (i > 0) headers[line[..i].Trim()] = line[(i + 1)..].Trim();
            }
            RepeatStatus.Text = "Sending…";
            var data = await Engine(new
            {
                cmd = "repeat",
                method = (RepeatMethodBox.SelectedItem as ComboBoxItem)
                    ?.Content?.ToString() ?? "GET",
                url = RepeatUrlBox.Text.Trim(),
                headers,
                body = RepeatBodyBox.Text,
            });
            var status = data.TryGetProperty("status", out var st)
                ? st.GetInt32() : 0;
            var elapsed = data.TryGetProperty("elapsed", out var el)
                ? el.GetDouble() : 0;
            RepeatStatus.Text = status == 0
                ? JStr(data, "error")
                : $"HTTP {status} · {elapsed:0.00}s";
            RepeatResponseBox.Text =
                JStr(data, "request") + "\n\n" + JStr(data, "body");
        }
        catch (Exception ex)
        {
            App.LogCrash("Repeater", ex);
            RepeatStatus.Text = "Request failed: " + ex.Message;
        }
    }

    // ------------------------------------------------ 403 tester
    private async void A403Run_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (A403AuthChk.IsChecked != true)
            {
                A403Status.Text =
                    "Confirm authorization first (tick the box).";
                return;
            }
            var urls = A403UrlsBox.Text.Split('\n')
                .Select(u => u.Trim()).Where(u => u.Length > 0).ToList();
            if (urls.Count == 0)
            {
                A403Status.Text = "Enter at least one target URL.";
                return;
            }
            A403RunButton.IsEnabled = false;
            A403Status.Text = "Running…";
            var data = await Engine(new
            {
                cmd = "a403", urls,
                options = new
                {
                    mode = (A403ModeBox.SelectedItem as ComboBoxItem)
                        ?.Content?.ToString() ?? "diagnostics",
                    cookie = A403CookieBox.Text.Trim(),
                },
            }, msg => Dispatcher.Invoke(() => A403Status.Text = msg),
               (pct, msg) => Dispatcher.Invoke(() =>
                   A403Status.Text = $"{pct}% {msg}"));
            var sb = new StringBuilder();
            if (data.TryGetProperty("summary", out var summary))
                sb.AppendLine("Summary: " + summary);
            if (data.TryGetProperty("results", out var results))
                foreach (var r in results.EnumerateArray())
                    sb.AppendLine(
                        $"[{JStr(r, "classification")}] {JStr(r, "label")} " +
                        $"→ {JStr(r, "url")} " +
                        $"(HTTP {(r.TryGetProperty("status", out var s2) ? s2.ToString() : "?")}) " +
                        JStr(r, "detail"));
            A403ResultBox.Text = sb.ToString();
            A403Status.Text = "403 tester finished. A bypass is only " +
                              "claimed when the control proved it.";
        }
        catch (Exception ex)
        {
            App.LogCrash("403 tester", ex);
            A403Status.Text = "403 tester failed: " + ex.Message;
        }
        finally { A403RunButton.IsEnabled = true; }
    }

    // ------------------------------------------------ nuclei
    private async void NucleiStatus_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var data = await Engine(new { cmd = "nuclei", action = "status" });
            NucleiStatus.Text =
                data.TryGetProperty("installed", out var i) &&
                i.GetBoolean()
                    ? "Nuclei installed: " + JStr(data, "binary")
                    : JStr(data, "note");
        }
        catch (Exception ex) { NucleiStatus.Text = ex.Message; }
    }

    private async void NucleiUpdate_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            NucleiStatus.Text = "Updating Nuclei templates…";
            var data = await Engine(new { cmd = "nuclei", action = "update" });
            NucleiStatus.Text = JStr(data, "note");
        }
        catch (Exception ex) { NucleiStatus.Text = ex.Message; }
    }

    // ------------------------------------------------ settings
    private string SettingsPath =>
        Path.Combine(HistoryStore.DataDir, "settings.json");

    private void LoadSettings()
    {
        try
        {
            if (!File.Exists(SettingsPath)) return;
            using var doc = JsonDocument.Parse(
                File.ReadAllText(SettingsPath));
            var r = doc.RootElement;
            SetCompanyBox.Text = JStr(r, "company");
            SetClientBox.Text = JStr(r, "client");
            SetProxyBox.Text = JStr(r, "proxy");
            JiraUrlBox.Text = JStr(r, "jira_url");
            JiraEmailBox.Text = JStr(r, "jira_email");
            JiraProjectBox.Text = JStr(r, "jira_project");
            GithubRepoBox.Text = JStr(r, "github_repo");
            if (string.IsNullOrWhiteSpace(ClientNameBox.Text))
                ClientNameBox.Text = SetClientBox.Text;
            if (string.IsNullOrWhiteSpace(ProxyBox.Text))
                ProxyBox.Text = SetProxyBox.Text;
        }
        catch { /* a broken settings file must not block startup */ }
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // Non-secret defaults only. Tokens/passwords never saved.
            var data = new
            {
                company = SetCompanyBox.Text.Trim(),
                client = SetClientBox.Text.Trim(),
                proxy = SetProxyBox.Text.Trim(),
                jira_url = JiraUrlBox.Text.Trim(),
                jira_email = JiraEmailBox.Text.Trim(),
                jira_project = JiraProjectBox.Text.Trim(),
                github_repo = GithubRepoBox.Text.Trim(),
            };
            File.WriteAllText(SettingsPath, JsonSerializer.Serialize(data,
                new JsonSerializerOptions { WriteIndented = true }));
            ClientNameBox.Text = data.client;
            ProxyBox.Text = data.proxy;
            SettingsStatus.Text = "Defaults saved on this machine.";
        }
        catch (Exception ex)
        {
            SettingsStatus.Text = "Could not save: " + ex.Message;
        }
    }

    // ------------------------------------------------ login recorder
    private async Task RefreshSessions()
    {
        var data = await Engine(new
        {
            cmd = "login_sessions", action = "list",
        });
        SessionList.Items.Clear();
        RecordedSessionBox.Items.Clear();
        RecordedSessionBox.Items.Add("");
        if (data.TryGetProperty("sessions", out var sessions))
            foreach (var s in sessions.EnumerateArray())
            {
                var name = JStr(s, "name");
                SessionList.Items.Add(
                    $"{name}  ·  {JStr(s, "origin")}  ·  " +
                    $"{JStr(s, "created_at")}");
                RecordedSessionBox.Items.Add(name);
            }
        if (SessionList.Items.Count == 0)
            SessionList.Items.Add("(no recorded sessions yet)");
    }

    private async void RefreshSessions_Click(object sender, RoutedEventArgs e)
    {
        try { await RefreshSessions(); }
        catch (Exception ex) { RecStatus.Text = ex.Message; }
    }

    private string SelectedSessionName() =>
        (SessionList.SelectedItem?.ToString() ?? "")
            .Split('·')[0].Trim();

    private async void RecordLogin_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = RecNameBox.Text.Trim();
            if (name.Length == 0)
            {
                RecStatus.Text = "Session name required.";
                return;
            }
            var steps = new List<object>();
            if (RecUserBox.Text.Trim().Length > 0)
                steps.Add(new
                {
                    action = "fill", selector = RecUserSelBox.Text.Trim(),
                    value = RecUserBox.Text.Trim(),
                });
            if (RecPassBox.Password.Length > 0)
                steps.Add(new
                {
                    action = "fill", selector = RecPassSelBox.Text.Trim(),
                    value = RecPassBox.Password,
                });
            if (RecSubmitSelBox.Text.Trim().Length > 0)
                steps.Add(new
                {
                    action = "click",
                    selector = RecSubmitSelBox.Text.Trim(),
                });
            steps.Add(new { action = "wait", ms = 2500 });
            RecStatus.Text = "Recording in Chromium — watch the " +
                             "browser window…";
            var data = await Engine(new
            {
                cmd = "login_sessions", action = "record", name,
                login_url = RecLoginUrlBox.Text.Trim(), steps,
                headless = false,
            }, msg => Dispatcher.Invoke(() => RecStatus.Text = msg));
            RecPassBox.Clear();
            RecStatus.Text =
                $"Recorded: {JStr(data, "name")} @ {JStr(data, "origin")} " +
                "(session values never shown). Pick it on the New Scan " +
                "page under Integrations.";
            await RefreshSessions();
        }
        catch (Exception ex)
        {
            App.LogCrash("Login recorder", ex);
            RecStatus.Text = "Recording failed: " + ex.Message;
        }
    }

    private async void CheckSession_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = SelectedSessionName();
            if (name.Length == 0 || name.StartsWith("(")) return;
            var data = await Engine(new
            {
                cmd = "login_sessions", action = "check", name,
            });
            RecStatus.Text = data.TryGetProperty("check", out var chk)
                ? chk.ToString() : "check finished";
        }
        catch (Exception ex) { RecStatus.Text = ex.Message; }
    }

    private async void DeleteSession_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = SelectedSessionName();
            if (name.Length == 0 || name.StartsWith("(")) return;
            await Engine(new
            {
                cmd = "login_sessions", action = "delete", name,
            });
            RecStatus.Text = $"Deleted session {name}.";
            await RefreshSessions();
        }
        catch (Exception ex) { RecStatus.Text = ex.Message; }
    }

    // ------------------------------------------------ ticketing
    private async Task SendTickets(string provider)
    {
        if (_vm.Findings.Count == 0)
        {
            TicketStatus.Text =
                "No findings in the current scan to send.";
            return;
        }
        var settings = provider == "jira"
            ? new Dictionary<string, object?>
            {
                ["base_url"] = JiraUrlBox.Text.Trim(),
                ["email"] = JiraEmailBox.Text.Trim(),
                ["api_token"] = JiraTokenBox.Password,
                ["project_key"] = JiraProjectBox.Text.Trim(),
            }
            : new Dictionary<string, object?>
            {
                ["repo"] = GithubRepoBox.Text.Trim(),
                ["token"] = GithubTokenBox.Password,
            };
        TicketStatus.Text = $"Sending {_vm.Findings.Count} findings " +
                            $"to {provider}…";
        var data = await Engine(new
        {
            cmd = "ticket", provider,
            findings = _vm.Findings.Select(FindingDict).ToList(),
            settings,
            single_summary = TicketSummaryChk.IsChecked == true,
            target = _currentTarget,
        });
        var lines = new List<string>();
        if (data.TryGetProperty("results", out var results))
            foreach (var r in results.EnumerateArray())
                lines.Add(
                    (r.TryGetProperty("success", out var ok) &&
                     ok.GetBoolean() ? "OK  " : "FAIL") +
                    $" {JStr(r, "finding_title")} " +
                    $"{JStr(r, "issue_url")} {JStr(r, "error")}");
        TicketStatus.Text = string.Join("\n", lines);
    }

    private async void TicketJira_Click(object sender, RoutedEventArgs e)
    {
        try { await SendTickets("jira"); }
        catch (Exception ex) { TicketStatus.Text = ex.Message; }
    }

    private async void TicketGithub_Click(object sender, RoutedEventArgs e)
    {
        try { await SendTickets("github"); }
        catch (Exception ex) { TicketStatus.Text = ex.Message; }
    }

    // ------------------------------------------------ custom checks
    private async Task RefreshCustomChecks()
    {
        var data = await Engine(new
        {
            cmd = "custom_checks", action = "list",
        });
        CcList.Items.Clear();
        if (data.TryGetProperty("checks", out var checks))
            foreach (var c in checks.EnumerateArray())
                CcList.Items.Add(
                    $"{JStr(c, "name")}  ·  {JStr(c, "severity")}  ·  " +
                    "enabled in scans");
        if (CcList.Items.Count == 0)
            CcList.Items.Add("(no custom checks yet)");
    }

    private string SelectedCcName() =>
        (CcList.SelectedItem?.ToString() ?? "").Split('·')[0].Trim();

    private async void CcRefresh_Click(object sender, RoutedEventArgs e)
    {
        try { await RefreshCustomChecks(); }
        catch (Exception ex) { CcStatus.Text = ex.Message; }
    }

    private async void CcSave_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var definition = new
            {
                name = CcNameBox.Text.Trim(),
                target = new
                {
                    kind = "url_param",
                    param = CcParamBox.Text.Trim(),
                },
                payloads = new[] { CcPayloadBox.Text },
                proof_rule = new { type = "reflection", marker = "{payload}" },
                severity = (CcSeverityBox.SelectedItem as ComboBoxItem)
                    ?.Content?.ToString() ?? "Medium",
                enabled = true,
            };
            await Engine(new
            {
                cmd = "custom_checks", action = "create", definition,
            });
            CcStatus.Text = $"Saved custom check '{definition.name}'. " +
                            "It runs inside every scan.";
            await RefreshCustomChecks();
        }
        catch (Exception ex) { CcStatus.Text = ex.Message; }
    }

    private async void CcTest_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = SelectedCcName();
            if (name.Length == 0 || name.StartsWith("(")) return;
            CcStatus.Text = "Testing (control + proof request)…";
            var data = await Engine(new
            {
                cmd = "custom_checks", action = "test", name,
                url = CcTestUrlBox.Text.Trim(),
            });
            CcStatus.Text = data.ToString();
        }
        catch (Exception ex) { CcStatus.Text = ex.Message; }
    }

    private async void CcDelete_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = SelectedCcName();
            if (name.Length == 0 || name.StartsWith("(")) return;
            await Engine(new
            {
                cmd = "custom_checks", action = "delete", name,
            });
            CcStatus.Text = $"Deleted custom check '{name}'.";
            await RefreshCustomChecks();
        }
        catch (Exception ex) { CcStatus.Text = ex.Message; }
    }

    // ------------------------------------------------ rules
    private readonly List<string> _ruleFiles = new();

    private async Task RefreshRules()
    {
        var data = await Engine(new { cmd = "rules", action = "list" });
        RuleList.Items.Clear();
        _ruleFiles.Clear();
        if (data.TryGetProperty("rules", out var rules))
            foreach (var r in rules.EnumerateArray())
            {
                RuleList.Items.Add(
                    $"{JStr(r, "name")}  ·  {JStr(r, "severity")}  ·  " +
                    $"{JStr(r, "origin")} ({JStr(r, "file")})");
                _ruleFiles.Add(JStr(r, "file"));
            }
        if (RuleList.Items.Count == 0)
            RuleList.Items.Add("(no rules)");
    }

    private async void RuleRefresh_Click(object sender, RoutedEventArgs e)
    {
        try { await RefreshRules(); }
        catch (Exception ex) { RuleStatus.Text = ex.Message; }
    }

    private async void RuleSave_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var data = await Engine(new
            {
                cmd = "rules", action = "create",
                name = RuleNameBox.Text.Trim(),
                severity = (RuleSeverityBox.SelectedItem as ComboBoxItem)
                    ?.Content?.ToString() ?? "Medium",
                body = RuleBodyBox.Text.Trim(),
                url = RuleUrlBox.Text.Trim(),
                detail = RuleDetailBox.Text.Trim(),
            });
            RuleStatus.Text = $"Saved rule ({JStr(data, "file")}). " +
                              "It runs in every scan.";
            await RefreshRules();
        }
        catch (Exception ex) { RuleStatus.Text = ex.Message; }
    }

    private async void RuleDelete_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var i = RuleList.SelectedIndex;
            if (i < 0 || i >= _ruleFiles.Count) return;
            await Engine(new
            {
                cmd = "rules", action = "delete", file = _ruleFiles[i],
            });
            RuleStatus.Text = "Rule deleted.";
            await RefreshRules();
        }
        catch (Exception ex) { RuleStatus.Text = ex.Message; }
    }

    protected override void OnClosed(EventArgs e)
    {
        _engine.Dispose();
        base.OnClosed(e);
    }
}
