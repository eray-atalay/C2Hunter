package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2hunter/internal/models"
	"golang.org/x/time/rate"
)

const defaultGreyNoiseBaseURL = "https://api.greynoise.io"

// GreyNoiseCollector queries GreyNoise GNQL passively (e.g., for HASSH C2 fingerprints).
type GreyNoiseCollector struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	limiter    *rate.Limiter
	workers    int
	maxResults int
}

// GreyNoiseOption configures optional GreyNoiseCollector settings.
type GreyNoiseOption func(*GreyNoiseCollector)

// WithGreyNoiseBaseURL overrides the GreyNoise API base URL (useful for testing).
func WithGreyNoiseBaseURL(baseURL string) GreyNoiseOption {
	return func(c *GreyNoiseCollector) {
		c.baseURL = strings.TrimRight(baseURL, "/")
	}
}

// NewGreyNoiseCollector creates a new passive GreyNoise GNQL collector.
func NewGreyNoiseCollector(apiKey string, rps float64, workers, maxResults int, timeout time.Duration, opts ...GreyNoiseOption) *GreyNoiseCollector {
	if rps <= 0 {
		rps = 1.0
	}
	if workers <= 0 {
		workers = 2
	}
	if maxResults <= 0 {
		maxResults = 100
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	c := &GreyNoiseCollector{
		apiKey:  apiKey,
		baseURL: defaultGreyNoiseBaseURL,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		limiter:    rate.NewLimiter(rate.Limit(rps), 1),
		workers:    workers,
		maxResults: maxResults,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Collect runs all GreyNoise signatures (such as HASSH fingerprints) concurrently.
func (c *GreyNoiseCollector) Collect(ctx context.Context, sigs []models.Signature) (*CollectResult, error) {
	if strings.TrimSpace(c.apiKey) == "" {
		return nil, fmt.Errorf("greynoise api key is required (set api_keys.greynoise in config or GREYNOISE_API_KEY)")
	}

	result := &CollectResult{}
	if len(sigs) == 0 {
		return result, nil
	}

	jobs := make(chan models.Signature, len(sigs))
	for _, s := range sigs {
		jobs <- s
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
				obs, err := c.searchGNQL(ctx, sig)
				mu.Lock()
				if err != nil {
					result.Errors = append(result.Errors, fmt.Errorf("greynoise signature %s: %w", sig.ID, err))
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

func (c *GreyNoiseCollector) searchGNQL(ctx context.Context, sig models.Signature) ([]models.Observation, error) {
	if err := c.limiter.Wait(ctx); err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/v2/experimental/gnql", c.baseURL)
	params := url.Values{}
	params.Set("query", sig.Query)
	params.Set("size", strconv.Itoa(c.maxResults))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "C2Hunter/0.2 (Passive Threat Hunting)")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("greynoise API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var gnResp greyNoiseGNQLResponse
	if err := json.Unmarshal(body, &gnResp); err != nil {
		return nil, fmt.Errorf("decode greynoise response: %w", err)
	}

	var obs []models.Observation
	for _, item := range gnResp.Data {
		ip := strings.TrimSpace(item.IP)
		if ip == "" {
			continue
		}
		h := models.Host{
			IP:      ip,
			ASN:     item.Metadata.ASN,
			Org:     item.Metadata.Organization,
			Country: item.Metadata.CountryCode,
			HASSH:   sig.MatchValue,
		}
		if item.LastSeen != "" {
			if t, err := time.Parse("2006-01-02", item.LastSeen); err == nil {
				h.LastSeen = t.UTC()
			}
		}
		obs = append(obs, models.Observation{
			Host:      h,
			Signature: sig,
			Evidence:  fmt.Sprintf("greynoise GNQL matched: %s (classification=%s)", sig.Query, item.Classification),
		})
	}
	return obs, nil
}

type greyNoiseGNQLResponse struct {
	Count int               `json:"count"`
	Data  []greyNoiseRecord `json:"data"`
}

type greyNoiseRecord struct {
	IP             string            `json:"ip"`
	Classification string            `json:"classification"`
	LastSeen       string            `json:"last_seen"`
	Metadata       greyNoiseMetadata `json:"metadata"`
}

type greyNoiseMetadata struct {
	ASN          string `json:"asn"`
	Organization string `json:"organization"`
	CountryCode  string `json:"country_code"`
}
