package reporter

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"c2hunter/internal/models"
)

// BuildReport wraps correlated findings into a timestamped Report with summary metrics.
func BuildReport(version, mode string, totalQueries, totalObservations int, findings []models.Finding) models.Report {
	summary := models.ReportSummary{
		TotalQueries:      totalQueries,
		TotalObservations: totalObservations,
		TotalFindings:     len(findings),
	}

	for _, f := range findings {
		switch f.ConfidenceLevel {
		case models.ConfidenceCritical:
			summary.CriticalCount++
		case models.ConfidenceHigh:
			summary.HighCount++
		case models.ConfidenceMedium:
			summary.MediumCount++
		default:
			summary.LowCount++
		}
	}

	return models.Report{
		GeneratedAt: time.Now().UTC(),
		ToolVersion: version,
		Mode:        mode,
		Summary:     summary,
		Findings:    findings,
	}
}

// WriteJSON writes the report as pretty-printed JSON to path.
func WriteJSON(report models.Report, path string) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report json: %w", err)
	}
	return os.WriteFile(path, data, 0o644)
}

// ReadJSON loads a previously generated JSON report from disk.
func ReadJSON(path string) (*models.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read report %s: %w", path, err)
	}
	var rep models.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse report %s: %w", path, err)
	}
	return &rep, nil
}

// WriteCSV exports report findings as a flat CSV suitable for SIEM/spreadsheet ingestion.
func WriteCSV(report models.Report, path string) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create csv %s: %w", path, err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	header := []string{
		"ip", "confidence_score", "confidence_level", "status",
		"c2_families", "threat_actors", "ports", "asn", "org", "country",
		"jarm", "ssl_serial", "watermark", "headers_hash", "html_hash",
		"vt_malicious", "abuseipdb_score", "greynoise_classification", "signals",
	}
	if err := w.Write(header); err != nil {
		return err
	}

	for _, item := range report.Findings {
		var sigIDs []string
		for _, s := range item.Signals {
			sigIDs = append(sigIDs, s.SignatureID)
		}
		vtMal, abuseScore, gnClass := "", "", ""
		if item.Enrichment != nil {
			vtMal = strconv.Itoa(item.Enrichment.VirusTotalMalicious)
			abuseScore = strconv.Itoa(item.Enrichment.AbuseIPDBScore)
			gnClass = item.Enrichment.GreyNoiseClassification
		}
		org := item.Host.Org
		if org == "" {
			org = item.Host.ISP
		}
		row := []string{
			item.Host.IP,
			strconv.Itoa(item.ConfidenceScore),
			string(item.ConfidenceLevel),
			item.Status,
			strings.Join(item.C2Families, ";"),
			strings.Join(item.ThreatActors, ";"),
			formatPorts(item.Host.Ports),
			item.Host.ASN,
			org,
			item.Host.Country,
			item.Host.SSL.JARM,
			item.Host.SSL.Serial,
			formatInt64Ptr(item.Host.Watermark),
			formatInt64Ptr(item.Host.HTTP.HeadersHash),
			formatInt64Ptr(item.Host.HTTP.HTMLHash),
			vtMal,
			abuseScore,
			gnClass,
			strings.Join(sigIDs, ";"),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// RenderMarkdown formats the report as a clean Markdown threat hunting summary.
func RenderMarkdown(report models.Report) string {
	var b strings.Builder

	b.WriteString("# C2Hunter Threat Hunting Report\n\n")
	fmt.Fprintf(&b, "- **Generated At (UTC):** %s\n", report.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Mode:** `%s`\n", report.Mode)
	fmt.Fprintf(&b, "- **Version:** `%s`\n", report.ToolVersion)
	fmt.Fprintf(&b, "- **Queries Executed:** %d\n", report.Summary.TotalQueries)
	fmt.Fprintf(&b, "- **Total Observations:** %d\n", report.Summary.TotalObservations)
	fmt.Fprintf(&b, "- **Correlated Findings:** %d (Critical: %d | High: %d | Medium: %d | Low: %d)\n\n",
		report.Summary.TotalFindings,
		report.Summary.CriticalCount,
		report.Summary.HighCount,
		report.Summary.MediumCount,
		report.Summary.LowCount,
	)

	if len(report.Findings) == 0 {
		b.WriteString("No hosts matched the configured confidence threshold.\n")
		return b.String()
	}

	b.WriteString("## Findings Summary\n\n")
	b.WriteString("| IP | Score | Level | C2 Family | Threat Actor | Ports | Org / ISP | Status |\n")
	b.WriteString("|---|---:|---|---|---|---|---|---|\n")

	for _, f := range report.Findings {
		families := strings.Join(f.C2Families, ", ")
		if families == "" {
			families = "-"
		}
		actors := strings.Join(f.ThreatActors, ", ")
		if actors == "" {
			actors = "-"
		}
		org := f.Host.Org
		if org == "" {
			org = f.Host.ISP
		}
		if org == "" {
			org = "-"
		}
		fmt.Fprintf(&b, "| `%s` | **%d** | %s | %s | %s | %s | %s | %s |\n",
			f.Host.IP,
			f.ConfidenceScore,
			f.ConfidenceLevel,
			escapePipe(families),
			escapePipe(actors),
			formatPorts(f.Host.Ports),
			escapePipe(org),
			escapePipe(f.Status),
		)
	}

	b.WriteString("\n## Detailed Signal Breakdown\n\n")
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "### `%s` — Score: %d (%s)\n\n", f.Host.IP, f.ConfidenceScore, f.ConfidenceLevel)
		fmt.Fprintf(&b, "- **Status:** %s\n", f.Status)
		if f.Host.Country != "" || f.Host.ASN != "" {
			fmt.Fprintf(&b, "- **Network:** ASN `%s` | Org: %s | Country: %s\n", f.Host.ASN, f.Host.Org, f.Host.Country)
		}
		if f.Host.SSL.JARM != "" {
			fmt.Fprintf(&b, "- **JARM:** `%s`\n", f.Host.SSL.JARM)
		}
		if f.Host.SSL.Serial != "" {
			fmt.Fprintf(&b, "- **SSL Serial:** `%s`\n", f.Host.SSL.Serial)
		}
		if f.Host.Watermark != nil {
			fmt.Fprintf(&b, "- **Cobalt Strike Watermark:** `%d`\n", *f.Host.Watermark)
		}
		if f.Host.HTTP.HeadersHash != nil || f.Host.HTTP.HTMLHash != nil {
			fmt.Fprintf(&b, "- **HTTP Hashes (Pivot Candidates):** headers_hash=`%s`, html_hash=`%s`\n",
				formatInt64Ptr(f.Host.HTTP.HeadersHash),
				formatInt64Ptr(f.Host.HTTP.HTMLHash),
			)
		}
		if f.Enrichment != nil {
			fmt.Fprintf(&b, "- **Threat Intel Enrichment:** VT Malicious=`%d` (Suspicious=`%d`) | AbuseIPDB=`%d%%` | GreyNoise=`%s` (noise=%t, riot=%t)\n",
				f.Enrichment.VirusTotalMalicious,
				f.Enrichment.VirusTotalSuspicious,
				f.Enrichment.AbuseIPDBScore,
				f.Enrichment.GreyNoiseClassification,
				f.Enrichment.GreyNoiseNoise,
				f.Enrichment.GreyNoiseRIOT,
			)
		}
		b.WriteString("\n**Triggered Signals:**\n")
		for _, s := range f.Signals {
			fmt.Fprintf(&b, "- `+%d` **%s** (`%s`, source: `%s`) — %s\n",
				s.Score, s.SignatureName, s.SignatureID, s.Source, s.Evidence)
		}
		b.WriteString("\n")
	}

	return b.String()
}

// WriteMarkdown writes the Markdown report to path.
func WriteMarkdown(report models.Report, path string) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(RenderMarkdown(report)), 0o644)
}

func ensureParentDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}

func formatPorts(ports []int) string {
	if len(ports) == 0 {
		return "-"
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

func formatInt64Ptr(p *int64) string {
	if p == nil {
		return "n/a"
	}
	return strconv.FormatInt(*p, 10)
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}
