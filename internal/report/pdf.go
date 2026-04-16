package report

import (
	"path/filepath"

	"github.com/go-pdf/fpdf"

	"domainscan/internal/model"
)

// WritePDF writes the domainscan PDF (header bar, KPI cards, mono font, navy tables).
func WritePDF(full model.FullReport, outDir string) (string, error) {
	out := filepath.Join(outDir, "domainscan-report.pdf")
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(12, 12, 12)
	pdf.SetAutoPageBreak(true, 12)
	reportFontFamily = configureReportFont(pdf)
	pdf.AddPage()

	drawReportHeader(pdf)
	drawReportKPICards(pdf, full)
	drawExecutiveSummaryBlock(pdf, full)
	writeReportSections(pdf, full)
	drawHomepageScreenshot(pdf, full, outDir)

	if err := pdf.OutputFileAndClose(out); err != nil {
		return "", err
	}
	return out, nil
}
