package pivoting

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"c2hunter/internal/collectors"
	"c2hunter/internal/models"
)

func TestPivotExtractsNonZeroHashesAndDiscoversHiddenHost(t *testing.T) {
	hdrHash := int64(-44556677)
	htmlZero := int64(0)
	htmlCustom := int64(-1153130283)

	seedFindings := []models.Finding{
		{
			Host: models.Host{
				IP: "203.0.113.10",
				HTTP: models.HTTPInfo{
					HeadersHash: &hdrHash,
					HTMLHash:    &htmlZero, // must be ignored for pivoting
				},
			},
			ConfidenceScore: 80,
			C2Families:      []string{"Cobalt Strike"},
		},
		{
			Host: models.Host{
				IP: "203.0.113.11",
				HTTP: models.HTTPInfo{
					HTMLHash: &htmlCustom,
				},
			},
			ConfidenceScore: 65,
			C2Families:      []string{"Cobalt Strike"},
		},
	}

	candidates := ExtractCandidates(seedFindings, 50)
	if len(candidates) != 2 {
		t.Fatalf("expected 2 pivot candidates (headers_hash + non-zero html_hash), got %d", len(candidates))
	}

	// Verify Shodan pivot queries omit product: filter and uncover a new IP while skipping seed IP.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if strings.Contains(q, "product:") {
			t.Errorf("pivot query should not contain product: filter, got %s", q)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total": 2,
			"matches": [
				{"ip_str": "203.0.113.10", "port": 443},
				{"ip_str": "203.0.113.99", "port": 443, "org": "Hidden VPS"}
			]
		}`))
	}))
	defer srv.Close()

	shodan := collectors.NewShodanCollector("test-key", 100, 2, 1, 5*time.Second, collectors.WithShodanBaseURL(srv.URL))
	engine := New(shodan, 50)

	res, err := engine.Pivot(context.Background(), seedFindings)
	if err != nil {
		t.Fatalf("Pivot failed: %v", err)
	}
	if res.AlreadyKnownIPs == 0 {
		t.Errorf("expected seed IP 203.0.113.10 to be deduplicated as already known")
	}
	if len(res.NewObservations) == 0 {
		t.Fatalf("expected newly discovered host 203.0.113.99")
	}
	if res.NewObservations[0].Host.IP != "203.0.113.99" {
		t.Errorf("expected hidden C2 IP 203.0.113.99, got %s", res.NewObservations[0].Host.IP)
	}
}
