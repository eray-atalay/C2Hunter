package enricher

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"c2hunter/internal/config"
	"c2hunter/internal/models"
	"golang.org/x/time/rate"
)

const (
	defaultVTBaseURL        = "https://www.virustotal.com"
	defaultAbuseIPDBBaseURL = "https://api.abuseipdb.com"
	defaultGreyNoiseBaseURL = "https://api.greynoise.io"
)

// Enricher queries VirusTotal, AbuseIPDB, and GreyNoise to enrich findings with TI reputation.
type Enricher struct {
	keys           config.APIKeys
	vtBaseURL      string
	abuseBaseURL   string
	gnBaseURL      string
	httpClient     *http.Client
	vtLimiter      *rate.Limiter
	abuseLimiter   *rate.Limiter
	gnLimiter      *rate.Limiter
	workers        int
}

// Option customizes Enricher endpoints or rate limits (useful for testing).
type Option func(*Enricher)

// WithBaseURLs overrides the VT, AbuseIPDB, and GreyNoise base URLs.
func WithBaseURLs(vt, abuse, gn string) Option {
	return func(e *Enricher) {
		if vt != "" {
			e.vtBaseURL = strings.TrimRight(vt, "/")
		}
		if abuse != "" {
			e.abuseBaseURL = strings.TrimRight(abuse, "/")
		}
		if gn != "" {
			e.gnBaseURL = strings.TrimRight(gn, "/")
		}
	}
}

// WithUnlimitedRate disables rate limiting (intended for unit tests).
func WithUnlimitedRate() Option {
	return func(e *Enricher) {
		e.vtLimiter = rate.NewLimiter(rate.Inf, 1)
		e.abuseLimiter = rate.NewLimiter(rate.Inf, 1)
		e.gnLimiter = rate.NewLimiter(rate.Inf, 1)
	}
}

// New creates an Enricher configured with available API keys.
// Providers without an API key are skipped cleanly.
func New(keys config.APIKeys, workers int, timeout time.Duration, opts ...Option) *Enricher {
	if workers <= 0 {
		workers = 4
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	e := &Enricher{
		keys:         keys,
		vtBaseURL:    defaultVTBaseURL,
		abuseBaseURL: defaultAbuseIPDBBaseURL,
		gnBaseURL:    defaultGreyNoiseBaseURL,
		httpClient:   &http.Client{Timeout: timeout},
		// Conservative free-tier defaults: VT 4 req/min, AbuseIPDB 2 req/sec, GreyNoise 1 req/sec.
		vtLimiter:    rate.NewLimiter(rate.Every(15*time.Second), 1),
		abuseLimiter: rate.NewLimiter(rate.Limit(2), 2),
		gnLimiter:    rate.NewLimiter(rate.Limit(1), 1),
		workers:      workers,
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// HasAnyProvider returns true if at least one enrichment API key is configured.
func (e *Enricher) HasAnyProvider() bool {
	return strings.TrimSpace(e.keys.VirusTotal) != "" ||
		strings.TrimSpace(e.keys.AbuseIPDB) != "" ||
		strings.TrimSpace(e.keys.GreyNoise) != ""
}

// EnrichFindings enriches every finding concurrently and updates its Status label
// based on whether external threat intelligence already flags the IP as malicious.
func (e *Enricher) EnrichFindings(ctx context.Context, findings []models.Finding) ([]models.Finding, []error) {
	if len(findings) == 0 || !e.HasAnyProvider() {
		return findings, nil
	}

	out := make([]models.Finding, len(findings))
	copy(out, findings)

	jobs := make(chan int, len(out))
	for i := range out {
		jobs <- i
	}
	close(jobs)

	workerCount := e.workers
	if workerCount > len(out) {
		workerCount = len(out)
	}

	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
	)

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				enr, itemErrs := e.enrichIP(ctx, out[idx].Host.IP)
				out[idx].Enrichment = enr
				out[idx].Status = classifyEnrichedStatus(out[idx], enr)
				if len(itemErrs) > 0 {
					mu.Lock()
					errs = append(errs, itemErrs...)
					mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
	return out, errs
}

func (e *Enricher) enrichIP(ctx context.Context, ip string) (*models.Enrichment, []error) {
	enr := &models.Enrichment{}
	var errs []error

	if strings.TrimSpace(e.keys.VirusTotal) != "" {
		mal, susp, err := e.queryVirusTotal(ctx, ip)
		if err != nil {
			errs = append(errs, fmt.Errorf("virustotal %s: %w", ip, err))
		} else {
			enr.VirusTotalMalicious = mal
			enr.VirusTotalSuspicious = susp
		}
	}

	if strings.TrimSpace(e.keys.AbuseIPDB) != "" {
		score, err := e.queryAbuseIPDB(ctx, ip)
		if err != nil {
			errs = append(errs, fmt.Errorf("abuseipdb %s: %w", ip, err))
		} else {
			enr.AbuseIPDBScore = score
		}
	}

	if strings.TrimSpace(e.keys.GreyNoise) != "" {
		cls, noise, riot, err := e.queryGreyNoiseCommunity(ctx, ip)
		if err != nil {
			errs = append(errs, fmt.Errorf("greynoise %s: %w", ip, err))
		} else {
			enr.GreyNoiseClassification = cls
			enr.GreyNoiseNoise = noise
			enr.GreyNoiseRIOT = riot
		}
	}

	return enr, errs
}

// classifyEnrichedStatus labels clean/unreported high-signal C2 hosts as
// "Newly Discovered / Potential C2" while flagging TI-confirmed hosts accordingly.
func classifyEnrichedStatus(f models.Finding, enr *models.Enrichment) string {
	if enr == nil {
		return f.Status
	}

	if enr.GreyNoiseRIOT {
		return "Likely Benign / RIOT Service (Review False Positive)"
	}

	knownMalicious := enr.VirusTotalMalicious > 0 ||
		enr.AbuseIPDBScore >= 50 ||
		strings.EqualFold(enr.GreyNoiseClassification, "malicious")

	if knownMalicious {
		if f.ConfidenceLevel == models.ConfidenceCritical || f.ConfidenceLevel == models.ConfidenceHigh {
			return "Confirmed Malicious C2 (TI Verified)"
		}
		return "Known Malicious Host (TI Verified)"
	}

	// Not yet flagged by TI feeds -> highlight as newly discovered C2 candidate.
	return "Yeni Keşfedilen / Potansiyel C2"
}

func (e *Enricher) queryVirusTotal(ctx context.Context, ip string) (malicious int, suspicious int, err error) {
	if err := e.vtLimiter.Wait(ctx); err != nil {
		return 0, 0, err
	}
	endpoint := fmt.Sprintf("%s/api/v3/ip_addresses/%s", e.vtBaseURL, url.PathEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("x-apikey", e.keys.VirusTotal)
	req.Header.Set("Accept", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return 0, 0, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return 0, 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return 0, 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, 0, err
	}
	stats := parsed.Data.Attributes.LastAnalysisStats
	return stats.Malicious, stats.Suspicious, nil
}

func (e *Enricher) queryAbuseIPDB(ctx context.Context, ip string) (int, error) {
	if err := e.abuseLimiter.Wait(ctx); err != nil {
		return 0, err
	}
	endpoint := fmt.Sprintf("%s/api/v2/check?ipAddress=%s&maxAgeInDays=90", e.abuseBaseURL, url.QueryEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Key", e.keys.AbuseIPDB)
	req.Header.Set("Accept", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Data struct {
			AbuseConfidenceScore int `json:"abuseConfidenceScore"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, err
	}
	return parsed.Data.AbuseConfidenceScore, nil
}

func (e *Enricher) queryGreyNoiseCommunity(ctx context.Context, ip string) (classification string, noise bool, riot bool, err error) {
	if err := e.gnLimiter.Wait(ctx); err != nil {
		return "", false, false, err
	}
	endpoint := fmt.Sprintf("%s/v3/community/%s", e.gnBaseURL, url.PathEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", false, false, err
	}
	req.Header.Set("key", e.keys.GreyNoise)
	req.Header.Set("Accept", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return "", false, false, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", false, false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return "unknown", false, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, false, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		Classification string `json:"classification"`
		Noise          bool   `json:"noise"`
		RIOT           bool   `json:"riot"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", false, false, err
	}
	return parsed.Classification, parsed.Noise, parsed.RIOT, nil
}
