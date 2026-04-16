package app

import (
	"fmt"
	"os"

	"github.com/charmbracelet/lipgloss"
	lgtable "github.com/charmbracelet/lipgloss/table"

	"domainscan/internal/model"
	"domainscan/internal/output"
)

func PrintSummary(result model.ScanResult, paths output.Paths) {
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39")).Render("domainscan summary")
	headerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("24")).Padding(0, 1)
	cellStyle := lipgloss.NewStyle().Padding(0, 1)
	oddRowStyle := lipgloss.NewStyle().Background(lipgloss.Color("236"))

	rows := [][]string{
		{"Domain", result.Metadata.Domain},
		{"Elapsed", result.Metadata.Elapsed},
		{"Passive subdomains", fmt.Sprintf("%d", result.SubdomainCount)},
		{"HTTP probes (httpx)", fmt.Sprintf("%d", result.HTTPProbeCount)},
		{"HTTP 200 responses", fmt.Sprintf("%d", result.HTTP200Count)},
		{"WordPress reports", fmt.Sprintf("%d", result.WordPressHits)},
		{"Headless page crawls", fmt.Sprintf("%d", result.PageCrawlCount)},
		{"Report JSON", paths.Report},
		{"Summary JSON", paths.Summary},
		{"PDF Report", paths.PDF},
	}

	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, title)
	fmt.Fprintln(
		os.Stdout,
		lgtable.New().
			Border(lipgloss.NormalBorder()).
			BorderStyle(lipgloss.NewStyle().Foreground(lipgloss.Color("240"))).
			Headers("Metric", "Value").
			Rows(rows...).
			StyleFunc(func(row, col int) lipgloss.Style {
				if row == 0 {
					return headerStyle
				}
				style := cellStyle
				if row%2 == 0 {
					style = style.Inherit(oddRowStyle)
				}
				if col == 0 {
					return style.Bold(true)
				}
				return style
			}),
	)
}
