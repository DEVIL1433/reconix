using System.Windows.Controls;

namespace Reconix.Desktop;

/// <summary>The exact dashboard (ring severity cards, stat cards,
/// Target Information, Top Vulnerabilities). DataContext is a
/// DashboardViewModel: the main page binds the global one, History
/// binds one filled with the clicked domain/scan's data.</summary>
public partial class DashboardView : UserControl
{
    public DashboardView() => InitializeComponent();
}
