package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2hunter/internal/models"
	"golang.org/x/time/rate"
)

const defaultShodanBaseURL = "https://api.shodan.io"

var watermarkRegex = regexp.MustCompile(`(?i)watermark["']?\s*[:=]\s*(\d+)`)

// ShodanCollector queries the Shodan Search API passively using a worker pool and rate limiter.
type ShodanCollector struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	limiter    *rate.Limiter
	workers    int
	maxPages   int
}

// ShodanOption configures optional ShodanCollector settings.
type ShodanOption func(*ShodanCollector)

// WithShodanBaseURL overrides the Shodan API base URL (useful for testing).
func WithShodanBaseURL(baseURL string) ShodanOption {
	return func(c *ShodanCollector) {
		c.baseURL = strings.TrimRight(baseURL, "/")
	}
}

// WithShodanHTTPClient overrides the HTTP client.
func WithShodanHTTPClient(client *http.Client) ShodanOption {
	return func(c *ShodanCollector) {
		c.httpClient = client
	}
}

// NewShodanCollector creates a new passive Shodan API collector.
func NewShodanCollector(apiKey string, rps float64, workers, maxPages int, timeout time.Duration, opts ...ShodanOption) *ShodanCollector {
	if rps <= 0 {
		rps = 1.0
	}
	if workers <= 0 {
		workers = 4
	}
	if maxPages <= 0 {
		maxPages = 1
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	c := &ShodanCollector{
		apiKey:  apiKey,
		baseURL: defaultShodanBaseURL,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		limiter:  rate.NewLimiter(rate.Limit(rps), 1),
		workers:  workers,
		maxPages: maxPages,
	}

	for _, opt := range opts {
		opt(c)
	}
	return c
}

// CollectResult summarizes observations and any non-fatal query errors.
type CollectResult struct {
	Observations []models.Observation
	Errors       []error
}

// Collect executes all provided Shodan signatures concurrently using a bounded worker pool.
func (c *ShodanCollector) Collect(ctx context.Context, sigs []models.Signature) (*CollectResult, error) {
	if strings.TrimSpace(c.apiKey) == "" {
		return nil, fmt.Errorf("shodan api key is required (set api_keys.shodan in config or SHODAN_API_KEY)")
	}

	result := &CollectResult{}
	if len(sigs) == 0 {
		return result, nil
	}

	jobs := make(chan models.Signature, len(sigs))
	for _, sig := range sigs {
		jobs <- sig
	}
	close(jobs)

	workerCount := c.workers
	if workerCount > len(sigs) {
		workerCount = len(sigs)
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sig := range jobs {
				obs, err := c.searchSignature(ctx, sig)
				mu.Lock()
				if err != nil {
					result.Errors = append(result.Errors, fmt.Errorf("signature %s (%s): %w", sig.ID, sig.Query, err))
				} else {
					result.Observations = append(result.Observations, obs...)
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return result, nil
}

func (c *ShodanCollector) searchSignature(ctx context.Context, sig models.Signature) ([]models.Observation, error) {
	var observations []models.Observation

	for page := 1; page <= c.maxPages; page++ {
		if err := c.limiter.Wait(ctx); err != nil {
			return observations, err
		}

		resp, err := c.fetchPage(ctx, sig.Query, page)
		if err != nil {
			return observations, err
		}

		for _, m := range resp.Matches {
			host := m.toHost()
			if host.IP == "" {
				continue
			}
			observations = append(observations, models.Observation{
				Host:      host,
				Signature: sig,
				Evidence:  fmt.Sprintf("shodan query matched: %s", sig.Query),
			})
		}

		// Stop paginating if we've retrieved all available matches.
		if len(resp.Matches) == 0 || len(observations) >= resp.Total {
			break
		}
	}

	return observations, nil
}

func (c *ShodanCollector) fetchPage(ctx context.Context, query string, page int) (*shodanSearchResponse, error) {
	endpoint := fmt.Sprintf("%s/shodan/host/search", c.baseURL)
	params := url.Values{}
	params.Set("key", c.apiKey)
	params.Set("query", query)
	params.Set("page", strconv.Itoa(page))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "C2Hunter/0.1 (Passive Threat Hunting)")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // 10 MB safety cap
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("shodan API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed shodanSearchResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode shodan response: %w", err)
	}
	return &parsed, nil
}

// --- Shodan wire types ---

type shodanSearchResponse struct {
	Total   int           `json:"total"`
	Matches []shodanMatch `json:"matches"`
}

type shodanMatch struct {
	IPStr              string          `json:"ip_str"`
	Port               int             `json:"port"`
	Hostnames          []string        `json:"hostnames"`
	Domains            []string        `json:"domains"`
	ASN                string          `json:"asn"`
	ISP                string          `json:"isp"`
	Org                string          `json:"org"`
	Product            string          `json:"product"`
	Timestamp          string          `json:"timestamp"`
	Location           shodanLocation  `json:"location"`
	SSL                *shodanSSL      `json:"ssl"`
	HTTP               *shodanHTTP     `json:"http"`
	CobaltStrikeBeacon json.RawMessage `json:"cobalt_strike_beacon"`
}

type shodanLocation struct {
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
}

type shodanSSL struct {
	JARM string          `json:"jarm"`
	Cert *shodanSSLCert  `json:"cert"`
}

type shodanSSLCert struct {
	Serial  json.RawMessage   `json:"serial"`
	Subject map[string]string `json:"subject"`
	Issuer  map[string]string `json:"issuer"`
}

type shodanHTTP struct {
	Status      int    `json:"status"`
	HeadersHash *int64 `json:"headers_hash"`
	HTMLHash    *int64 `json:"html_hash"`
	Server      string `json:"server"`
	Title       string `json:"title"`
}

func (m shodanMatch) toHost() models.Host {
	h := models.Host{
		IP:        strings.TrimSpace(m.IPStr),
		Hostnames: m.Hostnames,
		Domains:   m.Domains,
		ASN:       m.ASN,
		ISP:       m.ISP,
		Org:       m.Org,
		Country:   m.Location.CountryCode,
		Product:   m.Product,
	}
	if m.Port > 0 {
		h.Ports = []int{m.Port}
	}
	if m.Timestamp != "" {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, m.Timestamp); err == nil {
				h.LastSeen = t.UTC()
				break
			}
		}
	}
	if m.SSL != nil {
		h.SSL.JARM = strings.ToLower(strings.TrimSpace(m.SSL.JARM))
		if m.SSL.Cert != nil {
			h.SSL.Serial = parseRawSerial(m.SSL.Cert.Serial)
			h.SSL.Subject = formatDN(m.SSL.Cert.Subject)
			h.SSL.Issuer = formatDN(m.SSL.Cert.Issuer)
		}
	}
	if m.HTTP != nil {
		h.HTTP = models.HTTPInfo{
			Status:      m.HTTP.Status,
			HeadersHash: m.HTTP.HeadersHash,
			HTMLHash:    m.HTTP.HTMLHash,
			Server:      m.HTTP.Server,
			Title:       m.HTTP.Title,
		}
	}
	if len(m.CobaltStrikeBeacon) > 0 {
		if wm, ok := extractWatermark(m.CobaltStrikeBeacon); ok {
			h.Watermark = &wm
		}
	}
	return h
}

func parseRawSerial(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	s = strings.Trim(s, `"`)
	if s == "null" {
		return ""
	}
	return s
}

func formatDN(dn map[string]string) string {
	if len(dn) == 0 {
		return ""
	}
	order := []string{"C", "ST", "L", "O", "OU", "CN"}
	var parts []string
	for _, k := range order {
		if v, ok := dn[k]; ok && v != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", k, v))
		}
	}
	return strings.Join(parts, ", ")
}

func extractWatermark(raw json.RawMessage) (int64, bool) {
	// Structured object case: {"x86": {"watermark": 305419896}} or {"watermark": 0}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		if wm, ok := findWatermarkInMap(obj); ok {
			return wm, true
		}
	}
	// Fallback regex over raw JSON/text
	matches := watermarkRegex.FindSubmatch(raw)
	if len(matches) == 2 {
		if wm, err := strconv.ParseInt(string(matches[1]), 10, 64); err == nil {
			return wm, true
		}
	}
	return 0, false
}

func findWatermarkInMap(m map[string]any) (int64, bool) {
	for k, v := range m {
		if strings.EqualFold(k, "watermark") {
			switch val := v.(type) {
			case float64:
				return int64(val), true
			case string:
				if n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil {
					return n, true
				}
			}
		}
		if sub, ok := v.(map[string]any); ok {
			if wm, found := findWatermarkInMap(sub); found {
				return wm, true
			}
		}
	}
	return 0, false
}
