package collectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"c2hunter/internal/models"
)

func TestGreyNoiseCollectorHASSH(t *testing.T) {
	mockResp := `{
		"count": 1,
		"data": [
			{
				"ip": "198.51.100.77",
				"classification": "malicious",
				"last_seen": "2026-12-27",
				"metadata": {
					"asn": "AS99999",
					"organization": "Example Hosting",
					"country_code": "DE"
				}
			}
		]
	}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("key") != "gn-test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(mockResp))
	}))
	defer srv.Close()

	c := NewGreyNoiseCollector("gn-test-key", 100, 1, 10, 5*time.Second, WithGreyNoiseBaseURL(srv.URL))
	sigs := []models.Signature{
		{
			ID:         "hassh-cobaltstrike-ssh-client",
			Name:       "Cobalt Strike Default SSH Client HASSH",
			Category:   models.CategoryHASSH,
			Source:     "greynoise",
			Query:      "raw_data.hassh.fingerprint:a7a87fbe86774c2e40cc4a7ea2ab1b3c",
			MatchValue: "a7a87fbe86774c2e40cc4a7ea2ab1b3c",
			Score:      30,
			C2Family:   "Cobalt Strike",
		},
	}

	res, err := c.Collect(context.Background(), sigs)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.Errors)
	}
	if len(res.Observations) != 1 {
		t.Fatalf("expected 1 observation, got %d", len(res.Observations))
	}
	if res.Observations[0].Host.IP != "198.51.100.77" {
		t.Errorf("unexpected IP: %s", res.Observations[0].Host.IP)
	}
	if res.Observations[0].Host.HASSH != "a7a87fbe86774c2e40cc4a7ea2ab1b3c" {
		t.Errorf("unexpected HASSH: %s", res.Observations[0].Host.HASSH)
	}
}
