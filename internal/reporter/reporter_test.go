package reporter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"c2hunter/internal/models"
)

func TestReportJSONAndMarkdown(t *testing.T) {
	wm := int64(0)
	findings := []models.Finding{
		{
			Host: models.Host{
				IP:        "203.0.113.7",
				Ports:     []int{443, 50050},
				Org:       "ReliableSite.Net LLC",
				Country:   "US",
				Watermark: &wm,
			},
			Signals: []models.Signal{
				{
					SignatureID:   "watermark-cs-pirated-0",
					SignatureName: "Cobalt Strike Watermark 0 (Pirated / Leaked)",
					Category:      models.CategoryWatermark,
					Source:        "shodan",
					Score:         50,
					Evidence:      "matched watermark 0",
					C2Family:      "Cobalt Strike",
					ThreatActor:   "Korsan / Sızdırılmış Sürüm",
				},
			},
			ConfidenceScore: 80,
			ConfidenceLevel: models.ConfidenceCritical,
			Status:          "Confirmed C2 (Multi-Signal)",
			C2Families:      []string{"Cobalt Strike"},
			ThreatActors:    []string{"Korsan / Sızdırılmış Sürüm"},
		},
	}

	rep := BuildReport("0.1.0-mvp", "passive", 12, 5, findings)
	if rep.Summary.CriticalCount != 1 {
		t.Fatalf("expected CriticalCount 1, got %d", rep.Summary.CriticalCount)
	}

	tmpDir := t.TempDir()
	jsonPath := filepath.Join(tmpDir, "report.json")
	mdPath := filepath.Join(tmpDir, "report.md")
	csvPath := filepath.Join(tmpDir, "report.csv")

	if err := WriteJSON(rep, jsonPath); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	if _, err := ReadJSON(jsonPath); err != nil {
		t.Fatalf("ReadJSON failed: %v", err)
	}
	if err := WriteMarkdown(rep, mdPath); err != nil {
		t.Fatalf("WriteMarkdown failed: %v", err)
	}
	if err := WriteCSV(rep, csvPath); err != nil {
		t.Fatalf("WriteCSV failed: %v", err)
	}

	csvBytes, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatalf("read csv failed: %v", err)
	}
	if !strings.Contains(string(csvBytes), "203.0.113.7") {
		t.Errorf("csv report missing expected IP")
	}

	mdBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("read markdown failed: %v", err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "203.0.113.7") || !strings.Contains(md, "Cobalt Strike") {
		t.Errorf("markdown report missing expected host/family details")
	}
}
