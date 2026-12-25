using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Media;

namespace Reconix.Desktop;

public sealed class Finding : INotifyPropertyChanged
{
    public string Severity { get; set; } = "Info";
    public string Title { get; set; } = "";
    public string Url { get; set; } = "";
    public string Param { get; set; } = "";
    public string Detail { get; set; } = "";
    public string Proof { get; set; } = "";
    public string Confidence { get; set; } = "";
    public string Remediation { get; set; } = "";
    public string Status { get; set; } = "Open";
    public string Cwe { get; set; } = "";
    public string Payload { get; set; } = "";
    public string About { get; set; } = "";
    // Stored attack request with credential headers redacted by the
    // bridge; used for retest (Verify Fix) and HAR export.
    public string Request { get; set; } = "";
    public string ResponseSnippet { get; set; } = "";

    public Brush SeverityBrush => Severity switch
    {
        "Critical" => new SolidColorBrush(Color.FromRgb(0xDC, 0x26, 0x26)),
        "High" => new SolidColorBrush(Color.FromRgb(0xEA, 0x58, 0x0C)),
        "Medium" => new SolidColorBrush(Color.FromRgb(0xCA, 0x8A, 0x04)),
        "Low" => new SolidColorBrush(Color.FromRgb(0x02, 0x84, 0xC7)),
        _ => new SolidColorBrush(Color.FromRgb(0x3F, 0x3F, 0x46)),
    };

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class ScanSummary
{
    public long Id { get; set; }
    // Findings JSON saved with the scan (for diff / retest / export
    // after a restart). Credential headers are already redacted.
    public string FindingsJson { get; set; } = "[]";
    public string Target { get; set; } = "";
    public string Profile { get; set; } = "";
    public string When { get; set; } = "";
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public int Low { get; set; }
    public int Info { get; set; }
    public int Pages { get; set; }
    public int RiskScore { get; set; }

    // History page display lines.
    public string WhenLine => When + " UTC";
    public string DetailLine =>
        $"{Profile} profile · {Pages} pages · risk {RiskScore}/100";
    public string CountsLine =>
        $"C {Critical} · H {High} · M {Medium} · L {Low} · I {Info}";
}

/// <summary>History page: one section per scanned domain, holding
/// every scan of that domain (newest first).</summary>
public sealed class HistoryDomain
{
    public string Host { get; set; } = "";
    public List<ScanSummary> Scans { get; set; } = new();
    public string Summary
    {
        get
        {
            var latest = Scans.FirstOrDefault();
            var open = latest == null ? 0
                : latest.Critical + latest.High + latest.Medium + latest.Low;
            return $"{Scans.Count} scan{(Scans.Count == 1 ? "" : "s")} · " +
                   $"{open} open in latest · last {latest?.When} UTC";
        }
    }
}


/// <summary>One row of the dashboard "Target Information" table:
/// open findings from the latest scan of each target.</summary>
public sealed class TargetRow
{
    public string Target { get; set; } = "";
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public int Low { get; set; }
    public int Total => Critical + High + Medium + Low;

    public Brush CriticalBrush => SevBrush("Critical");
    public Brush HighBrush => SevBrush("High");
    public Brush MediumBrush => SevBrush("Medium");
    public Brush LowBrush => SevBrush("Low");

    public static Brush SevBrush(string severity) => severity switch
    {
        "Critical" => new SolidColorBrush(Color.FromRgb(0xDC, 0x26, 0x26)),
        "High" => new SolidColorBrush(Color.FromRgb(0xEA, 0x58, 0x0C)),
        "Medium" => new SolidColorBrush(Color.FromRgb(0xF9, 0x73, 0x16)),
        "Low" => new SolidColorBrush(Color.FromRgb(0xE5, 0x9E, 0x0B)),
        _ => new SolidColorBrush(Color.FromRgb(0x3F, 0x3F, 0x46)),
    };
}

/// <summary>One row of the dashboard "Top Vulnerabilities" list.</summary>
public sealed class TopVuln
{
    public string Severity { get; set; } = "Info";
    public string Title { get; set; } = "";
    public int Count { get; set; }
    public Brush SeverityBrush => TargetRow.SevBrush(Severity);
}

/// <summary>Data for one exact-layout dashboard (ring severity
/// cards, stat cards, Target Information, Top Vulnerabilities).
/// The main Dashboard page and the History domain/scan view each
/// bind their own instance, so History shows that domain/scan's
/// numbers in the full dashboard layout.</summary>
public sealed class DashboardViewModel : INotifyPropertyChanged
{
    public ObservableCollection<TargetRow> DashTargets { get; } = new();
    public ObservableCollection<TopVuln> TopVulns { get; } = new();

    private int _dashCritical, _dashHigh, _dashMedium, _dashLow;
    public int DashCritical { get => _dashCritical; set => Set(ref _dashCritical, value); }
    public int DashHigh { get => _dashHigh; set => Set(ref _dashHigh, value); }
    public int DashMedium { get => _dashMedium; set => Set(ref _dashMedium, value); }
    public int DashLow { get => _dashLow; set => Set(ref _dashLow, value); }

    private int _scansRunning, _scansWaiting, _totalScansConducted;
    private int _openVulnerabilities, _totalTargets;
    public int ScansRunning { get => _scansRunning; set => Set(ref _scansRunning, value); }
    public int ScansWaiting { get => _scansWaiting; set => Set(ref _scansWaiting, value); }
    public int TotalScansConducted { get => _totalScansConducted; set => Set(ref _totalScansConducted, value); }
    public int OpenVulnerabilities { get => _openVulnerabilities; set => Set(ref _openVulnerabilities, value); }
    public int TotalTargets { get => _totalTargets; set => Set(ref _totalTargets, value); }

    private Geometry? _critArc, _highArc, _medArc, _lowArc;
    public Geometry? CritArc { get => _critArc; set => Set(ref _critArc, value); }
    public Geometry? HighArc { get => _highArc; set => Set(ref _highArc, value); }
    public Geometry? MedArc { get => _medArc; set => Set(ref _medArc, value); }
    public Geometry? LowArc { get => _lowArc; set => Set(ref _lowArc, value); }

    public Visibility TargetsEmptyVisibility =>
        DashTargets.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility TopVulnsEmptyVisibility =>
        TopVulns.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

    /// <summary>Fill every card from real rows/findings. Severity
    /// totals and open count derive from the target rows; Info is
    /// not counted as an open vulnerability.</summary>
    public void SetData(IReadOnlyList<TargetRow> rows,
                        IReadOnlyList<TopVuln> top,
                        int scansRunning, int totalScansConducted)
    {
        DashTargets.Clear();
        foreach (var r in rows) DashTargets.Add(r);
        TopVulns.Clear();
        foreach (var v in top) TopVulns.Add(v);
        DashCritical = rows.Sum(r => r.Critical);
        DashHigh = rows.Sum(r => r.High);
        DashMedium = rows.Sum(r => r.Medium);
        DashLow = rows.Sum(r => r.Low);
        OpenVulnerabilities = rows.Sum(r => r.Total);
        TotalTargets = rows.Count;
        ScansRunning = scansRunning;
        ScansWaiting = 0; // no scan queue in this app
        TotalScansConducted = totalScansConducted;
        var open = Math.Max(1, OpenVulnerabilities);
        CritArc = RingArc((double)DashCritical / open);
        HighArc = RingArc((double)DashHigh / open);
        MedArc = RingArc((double)DashMedium / open);
        LowArc = RingArc((double)DashLow / open);
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(
            nameof(TargetsEmptyVisibility)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(
            nameof(TopVulnsEmptyVisibility)));
    }

    // Ring arc in a 100x100 box: starts at the top, clockwise,
    // filled in proportion to this severity's share of open findings.
    private static Geometry? RingArc(double fraction)
    {
        if (fraction <= 0) return null;
        const double c = 50, r = 46;
        var start = new Point(c, c - r);
        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            ctx.BeginFigure(start, false, false);
            if (fraction >= 0.999)
            {
                ctx.ArcTo(new Point(c, c + r), new Size(r, r), 0,
                          false, SweepDirection.Clockwise, true, false);
                ctx.ArcTo(start, new Size(r, r), 0,
                          false, SweepDirection.Clockwise, true, false);
            }
            else
            {
                var a = (-90 + 360 * fraction) * Math.PI / 180;
                var end = new Point(c + r * Math.Cos(a),
                                    c + r * Math.Sin(a));
                ctx.ArcTo(end, new Size(r, r), 0, fraction > 0.5,
                          SweepDirection.Clockwise, true, false);
            }
        }
        geo.Freeze();
        return geo;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    public ObservableCollection<Finding> Findings { get; } = new();
    public ObservableCollection<ScanSummary> History { get; } = new();

    // Two dashboards, same exact layout: Dashboard is the global
    // view; HistoryDashboard is filled with the clicked domain's
    // latest scan / the clicked scan in History. Real data only.
    public DashboardViewModel Dashboard { get; } = new();
    public DashboardViewModel HistoryDashboard { get; } = new();

    private int _critical, _high, _medium, _low, _info;
    public int Critical { get => _critical; set => Set(ref _critical, value); }
    public int High { get => _high; set => Set(ref _high, value); }
    public int Medium { get => _medium; set => Set(ref _medium, value); }
    public int Low { get => _low; set => Set(ref _low, value); }
    public int Info { get => _info; set => Set(ref _info, value); }

    private double _progress;
    public double Progress { get => _progress; set => Set(ref _progress, value); }

    private string _status = "Ready. Authorized security testing only.";
    public string Status { get => _status; set => Set(ref _status, value); }

    private bool _scanning;
    public bool Scanning { get => _scanning; set => Set(ref _scanning, value); }

    public int TotalFindings => Findings.Count;
    public int TotalScans => History.Count;

    public void NotifyTotals()
    {
        OnPropertyChanged(nameof(TotalFindings));
        OnPropertyChanged(nameof(TotalScans));
    }

    public void ResetCounts()
    {
        Critical = High = Medium = Low = Info = 0;
        Findings.Clear();
        Progress = 0;
        NotifyTotals();
    }

    public void AddFinding(Finding f)
    {
        Findings.Add(f);
        switch (f.Severity)
        {
            case "Critical": Critical++; break;
            case "High": High++; break;
            case "Medium": Medium++; break;
            case "Low": Low++; break;
            default: Info++; break;
        }
        NotifyTotals();
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
