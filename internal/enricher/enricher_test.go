package enricher

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"c2hunter/internal/config"
	"c2hunter/internal/models"
)

func TestEnrichFindingsKnownAndNewlyDiscovered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v3/ip_addresses/203.0.113.1"):
			_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":2}}}}`))
		case strings.HasPrefix(r.URL.Path, "/api/v3/ip_addresses/203.0.113.2"):
			_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0}}}}`))
		case r.URL.Path == "/api/v2/check":
			if r.URL.Query().Get("ipAddress") == "203.0.113.1" {
				_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":95}}`))
			} else {
				_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":0}}`))
			}
		case strings.HasPrefix(r.URL.Path, "/v3/community/203.0.113.1"):
			_, _ = w.Write([]byte(`{"classification":"malicious","noise":true,"riot":false}`))
		case strings.HasPrefix(r.URL.Path, "/v3/community/203.0.113.2"):
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	keys := config.APIKeys{
		VirusTotal: "vt-key",
		AbuseIPDB:  "abuse-key",
		GreyNoise:  "gn-key",
	}

	e := New(keys, 2, 5*time.Second, WithBaseURLs(srv.URL, srv.URL, srv.URL), WithUnlimitedRate())
	findings := []models.Finding{
		{
			Host:            models.Host{IP: "203.0.113.1"},
			ConfidenceScore: 80,
			ConfidenceLevel: models.ConfidenceCritical,
		},
		{
			Host:            models.Host{IP: "203.0.113.2"},
			ConfidenceScore: 65,
			ConfidenceLevel: models.ConfidenceHigh,
		},
	}

	out, errs := e.EnrichFindings(context.Background(), findings)
	if len(errs) != 0 {
		t.Fatalf("unexpected enrichment errors: %v", errs)
	}

	if out[0].Enrichment.VirusTotalMalicious != 12 || out[0].Enrichment.AbuseIPDBScore != 95 {
		t.Errorf("unexpected enrichment for known malicious IP: %+v", out[0].Enrichment)
	}
	if !strings.Contains(out[0].Status, "Confirmed Malicious C2") {
		t.Errorf("expected Confirmed Malicious C2 status, got %q", out[0].Status)
	}

	if out[1].Status != "Yeni Keşfedilen / Potansiyel C2" {
		t.Errorf("expected newly discovered label for clean TI host, got %q", out[1].Status)
	}
}
