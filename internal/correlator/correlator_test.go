package correlator

import (
	"path/filepath"
	"testing"

	"c2hunter/internal/config"
	"c2hunter/internal/models"
	"c2hunter/internal/signatures"
)

func TestCorrelateMultiSignalAndFalsePositiveProtection(t *testing.T) {
	reg, err := signatures.LoadDir(filepath.Join("..", "..", "signatures"))
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}

	engine := New(reg, config.Default().Scoring)

	wmMaze := int64(305419896)
	htmlZero := int64(0)

	obs := []models.Observation{
		// Host 1: Single JARM signal only -> should NOT be Confirmed C2 (False Positive protection)
		{
			Host: models.Host{
				IP:    "198.51.100.10",
				Ports: []int{443},
				SSL: models.SSLInfo{
					JARM: "2ad2ad0002ad2ad00041d2ad2ad41da5207249a18099be84ef3c8811adc883",
				},
			},
			Signature: models.Signature{
				ID:       "jarm-sliver-golang",
				Name:     "Sliver C2 JARM (Golang)",
				Category: models.CategoryJARM,
				Source:   "shodan",
				Score:    30,
				C2Family: "Sliver",
			},
			Evidence: "jarm match",
		},
		// Host 2: Multi-signal Cobalt Strike (Product +50, JARM +30, Serial +30, Watermark Maze +50, ReliableSite 443 +15)
		{
			Host: models.Host{
				IP:      "203.0.113.99",
				Ports:   []int{443, 50050},
				Org:     "ReliableSite.Net LLC",
				Product: "Cobalt Strike Beacon",
				SSL: models.SSLInfo{
					JARM:   "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1",
					Serial: "146473198",
				},
				HTTP: models.HTTPInfo{
					HTMLHash: &htmlZero,
				},
				Watermark: &wmMaze,
			},
			Signature: models.Signature{
				ID:       "product-cobaltstrike-beacon",
				Name:     "Shodan Product Cobalt Strike Beacon",
				Category: models.CategoryProduct,
				Source:   "shodan",
				Score:    50,
				C2Family: "Cobalt Strike",
			},
			Evidence: "product match",
		},
	}

	findings := engine.Correlate(obs)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	// Highest score first
	top := findings[0]
	if top.Host.IP != "203.0.113.99" {
		t.Fatalf("expected 203.0.113.99 first, got %s", top.Host.IP)
	}
	if top.ConfidenceLevel != models.ConfidenceCritical {
		t.Errorf("expected Critical confidence for multi-signal host, got %s (score=%d)", top.ConfidenceLevel, top.ConfidenceScore)
	}
	if top.ConfidenceScore < 150 {
		t.Errorf("expected aggregated score >= 150, got %d", top.ConfidenceScore)
	}
	if len(top.ThreatActors) != 1 || top.ThreatActors[0] != "Maze Ransomware" {
		t.Errorf("expected ThreatActor Maze Ransomware, got %v", top.ThreatActors)
	}

	// Single-signal host should be Medium, not High/Critical
	second := findings[1]
	if second.Host.IP != "198.51.100.10" {
		t.Fatalf("expected 198.51.100.10 second, got %s", second.Host.IP)
	}
	if second.ConfidenceLevel != models.ConfidenceMedium {
		t.Errorf("expected Medium for single JARM signal, got %s", second.ConfidenceLevel)
	}
	if second.ConfidenceScore != 30 {
		t.Errorf("expected score 30 (no duplicate JARM count), got %d", second.ConfidenceScore)
	}
}
