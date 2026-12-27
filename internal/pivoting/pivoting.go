package pivoting

import (
	"context"
	"fmt"
	"sort"

	"c2hunter/internal/collectors"
	"c2hunter/internal/models"
)

// Candidate represents a unique HTTP fingerprint extracted from verified C2 findings.
type Candidate struct {
	Type     string // "headers_hash" or "html_hash"
	Hash     int64
	SourceIP string
	Family   string
}

// PivotResult contains generated pivot queries and newly discovered host observations.
type PivotResult struct {
	Candidates       []Candidate
	PivotSignatures  []models.Signature
	NewObservations  []models.Observation
	AlreadyKnownIPs  int
	Errors           []error
}

// ExtractCandidates pulls unique http.headers_hash and non-zero http.html_hash values
// from findings that meet or exceed minSeedScore.
func ExtractCandidates(findings []models.Finding, minSeedScore int) []Candidate {
	seenHeaders := make(map[int64]struct{})
	seenHTML := make(map[int64]struct{})
	var candidates []Candidate

	for _, f := range findings {
		if f.ConfidenceScore < minSeedScore {
			continue
		}

		family := ""
		if len(f.C2Families) > 0 {
			family = f.C2Families[0]
		}

		if f.Host.HTTP.HeadersHash != nil {
			h := *f.Host.HTTP.HeadersHash
			if h != 0 {
				if _, exists := seenHeaders[h]; !exists {
					seenHeaders[h] = struct{}{}
					candidates = append(candidates, Candidate{
						Type:     "headers_hash",
						Hash:     h,
						SourceIP: f.Host.IP,
						Family:   family,
					})
				}
			}
		}

		// Exclude html_hash:0 (generic empty body) to avoid massive False Positive fan-out.
		if f.Host.HTTP.HTMLHash != nil {
			h := *f.Host.HTTP.HTMLHash
			if h != 0 {
				if _, exists := seenHTML[h]; !exists {
					seenHTML[h] = struct{}{}
					candidates = append(candidates, Candidate{
						Type:     "html_hash",
						Hash:     h,
						SourceIP: f.Host.IP,
						Family:   family,
					})
				}
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Type != candidates[j].Type {
			return candidates[i].Type < candidates[j].Type
		}
		return candidates[i].Hash < candidates[j].Hash
	})

	return candidates
}

// BuildPivotSignatures constructs product-agnostic Shodan queries from extracted HTTP hashes.
func BuildPivotSignatures(candidates []Candidate) []models.Signature {
	sigs := make([]models.Signature, 0, len(candidates))
	for _, c := range candidates {
		query := fmt.Sprintf("http.%s:%d", c.Type, c.Hash)
		sigs = append(sigs, models.Signature{
			ID:          fmt.Sprintf("pivot-%s-%d", c.Type, c.Hash),
			Name:        fmt.Sprintf("HTTP Pivot (%s=%d from %s)", c.Type, c.Hash, c.SourceIP),
			Description: fmt.Sprintf("Automated pivot derived from seed C2 host %s without product filter", c.SourceIP),
			Category:    models.CategoryHTTP,
			Source:      "shodan-pivot",
			Query:       query,
			MatchValue:  fmt.Sprintf("%d", c.Hash),
			Score:       25,
			C2Family:    c.Family,
			Tags:        []string{"pivot", c.Type},
		})
	}
	return sigs
}

// Engine executes automated HTTP hash pivoting against Shodan to uncover unlabeled C2 hosts.
type Engine struct {
	shodan       *collectors.ShodanCollector
	minSeedScore int
}

// New creates a new pivoting Engine.
func New(shodan *collectors.ShodanCollector, minSeedScore int) *Engine {
	if minSeedScore <= 0 {
		minSeedScore = 50
	}
	return &Engine{
		shodan:       shodan,
		minSeedScore: minSeedScore,
	}
}

// Pivot extracts unique HTTP hashes from seedFindings, queries Shodan without product: filters,
// and returns observations for newly discovered hosts (excluding IPs already in seedFindings).
func (e *Engine) Pivot(ctx context.Context, seedFindings []models.Finding) (*PivotResult, error) {
	knownIPs := make(map[string]struct{}, len(seedFindings))
	for _, f := range seedFindings {
		knownIPs[f.Host.IP] = struct{}{}
	}

	candidates := ExtractCandidates(seedFindings, e.minSeedScore)
	pivotSigs := BuildPivotSignatures(candidates)

	res := &PivotResult{
		Candidates:      candidates,
		PivotSignatures: pivotSigs,
	}
	if len(pivotSigs) == 0 {
		return res, nil
	}

	colRes, err := e.shodan.Collect(ctx, pivotSigs)
	if err != nil {
		return nil, err
	}
	res.Errors = colRes.Errors

	for _, obs := range colRes.Observations {
		if _, known := knownIPs[obs.Host.IP]; known {
			res.AlreadyKnownIPs++
			continue
		}
		res.NewObservations = append(res.NewObservations, obs)
	}

	return res, nil
}
