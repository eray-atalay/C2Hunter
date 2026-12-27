package collectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"c2hunter/internal/models"
)

func TestShodanCollectorCollect(t *testing.T) {
	mockResp := `{
		"total": 1,
		"matches": [
			{
				"ip_str": "203.0.113.42",
				"port": 443,
				"hostnames": ["c2.example.invalid"],
				"domains": ["example.invalid"],
				"asn": "AS12345",
				"isp": "ReliableSite.Net LLC",
				"org": "ReliableSite.Net LLC",
				"product": "Cobalt Strike Beacon",
				"timestamp": "2026-12-27T12:00:00.000000",
				"location": {"country_code": "US"},
				"ssl": {
					"jarm": "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1",
					"cert": {
						"serial": 146473198,
						"subject": {"C": "USA", "ST": "Unknown", "L": "Unknown", "O": "Unknown", "OU": "Unknown", "CN": "localhost"}
					}
				},
				"http": {
					"status": 404,
					"headers_hash": -98765432,
					"html_hash": 0
				},
				"cobalt_strike_beacon": {
					"x86": {"watermark": 305419896}
				}
			}
		]
	}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shodan/host/search" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("key") != "test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(mockResp))
	}))
	defer srv.Close()

	c := NewShodanCollector("test-key", 100, 2, 1, 5*time.Second, WithShodanBaseURL(srv.URL))
	sigs := []models.Signature{
		{
			ID:       "product-cobaltstrike-beacon",
			Name:     "Shodan Product Cobalt Strike Beacon",
			Category: models.CategoryProduct,
			Source:   "shodan",
			Query:    `product:"Cobalt Strike Beacon"`,
			Score:    50,
			C2Family: "Cobalt Strike",
		},
	}

	res, err := c.Collect(context.Background(), sigs)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected query errors: %v", res.Errors)
	}
	if len(res.Observations) != 1 {
		t.Fatalf("expected 1 observation, got %d", len(res.Observations))
	}

	h := res.Observations[0].Host
	if h.IP != "203.0.113.42" {
		t.Errorf("unexpected IP: %s", h.IP)
	}
	if h.SSL.Serial != "146473198" {
		t.Errorf("unexpected SSL serial: %s", h.SSL.Serial)
	}
	if h.Watermark == nil || *h.Watermark != 305419896 {
		t.Errorf("expected watermark 305419896, got %v", h.Watermark)
	}
	if h.HTTP.HeadersHash == nil || *h.HTTP.HeadersHash != -98765432 {
		t.Errorf("unexpected headers_hash: %v", h.HTTP.HeadersHash)
	}
	if h.HTTP.HTMLHash == nil || *h.HTTP.HTMLHash != 0 {
		t.Errorf("unexpected html_hash: %v", h.HTTP.HTMLHash)
	}
}
