package correlator

import (
	"fmt"
	"sort"
	"strings"

	"c2hunter/internal/config"
	"c2hunter/internal/models"
	"c2hunter/internal/signatures"
)

// Engine correlates multi-signal host observations and computes Confidence Scores.
type Engine struct {
	registry *signatures.Registry
	scoring  config.ScoringConfig
}

// New creates a new correlation engine backed by the loaded signature registry.
func New(registry *signatures.Registry, scoring config.ScoringConfig) *Engine {
	return &Engine{
		registry: registry,
		scoring:  scoring,
	}
}

type hostAggregate struct {
	host       models.Host
	signals    map[string]models.Signal
	portSet    map[int]struct{}
	hostnameSet map[string]struct{}
	domainSet  map[string]struct{}
}

// Correlate merges observations by IP, runs secondary passive attribute checks,
// calculates Confidence Scores, and applies False Positive protection thresholds.
func (e *Engine) Correlate(observations []models.Observation) []models.Finding {
	aggregates := make(map[string]*hostAggregate)

	for _, obs := range observations {
		ip := strings.TrimSpace(obs.Host.IP)
		if ip == "" {
			continue
		}

		agg, exists := aggregates[ip]
		if !exists {
			agg = &hostAggregate{
				host:        models.Host{IP: ip},
				signals:     make(map[string]models.Signal),
				portSet:     make(map[int]struct{}),
				hostnameSet: make(map[string]struct{}),
				domainSet:   make(map[string]struct{}),
			}
			aggregates[ip] = agg
		}

		mergeHost(agg, obs.Host)
		addSignal(agg, models.Signal{
			SignatureID:   obs.Signature.ID,
			SignatureName: obs.Signature.Name,
			Category:      obs.Signature.Category,
			Source:        obs.Signature.Source,
			Score:         obs.Signature.Score,
			Evidence:      obs.Evidence,
			C2Family:      obs.Signature.C2Family,
			ThreatActor:   obs.Signature.ThreatActor,
		})
	}

	var findings []models.Finding
	for _, agg := range aggregates {
		finalizeHost(agg)
		e.applySecondaryCorrelations(agg)

		finding := e.buildFinding(agg)
		if finding.ConfidenceScore >= e.scoring.MinReportScore {
			findings = append(findings, finding)
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].ConfidenceScore != findings[j].ConfidenceScore {
			return findings[i].ConfidenceScore > findings[j].ConfidenceScore
		}
		return findings[i].Host.IP < findings[j].Host.IP
	})

	return findings
}

func (e *Engine) applySecondaryCorrelations(agg *hostAggregate) {
	if e.registry == nil {
		return
	}

	h := agg.host

	// 1. Watermark ID attribution (+50)
	if h.Watermark != nil {
		if sig, ok := e.registry.WatermarkMap()[*h.Watermark]; ok {
			addSignal(agg, models.Signal{
				SignatureID:   sig.ID,
				SignatureName: sig.Name,
				Category:      sig.Category,
				Source:        "correlator",
				Score:         sig.Score,
				Evidence:      fmt.Sprintf("matched Cobalt Strike watermark ID %d", *h.Watermark),
				C2Family:      sig.C2Family,
				ThreatActor:   sig.ThreatActor,
			})
		}
	}

	// 2. JARM hash match (+30)
	if h.SSL.JARM != "" {
		if sig, ok := e.registry.JARMMap()[strings.ToLower(h.SSL.JARM)]; ok {
			addSignal(agg, models.Signal{
				SignatureID:   sig.ID,
				SignatureName: sig.Name,
				Category:      sig.Category,
				Source:        "correlator",
				Score:         sig.Score,
				Evidence:      fmt.Sprintf("matched JARM fingerprint %s", h.SSL.JARM),
				C2Family:      sig.C2Family,
				ThreatActor:   sig.ThreatActor,
			})
		}
	}

	// 3. Default Cobalt Strike SSL Serial 146473198 / 0x8bc922e (+30)
	if h.SSL.Serial == "146473198" || strings.EqualFold(h.SSL.Serial, "0x8bc922e") {
		for _, sig := range e.registry.ByCategory(models.CategorySSL) {
			if sig.MatchValue == "146473198" {
				addSignal(agg, models.Signal{
					SignatureID:   sig.ID,
					SignatureName: sig.Name,
					Category:      sig.Category,
					Source:        "correlator",
					Score:         sig.Score,
					Evidence:      fmt.Sprintf("matched default SSL serial %s", h.SSL.Serial),
					C2Family:      sig.C2Family,
				})
			}
		}
	}

	// 4. Direct product banner correlation (+50)
	if strings.Contains(strings.ToLower(h.Product), "cobalt strike beacon") {
		for _, sig := range e.registry.ByCategory(models.CategoryProduct) {
			if strings.EqualFold(sig.MatchValue, "Cobalt Strike Beacon") {
				addSignal(agg, models.Signal{
					SignatureID:   sig.ID,
					SignatureName: sig.Name,
					Category:      sig.Category,
					Source:        "correlator",
					Score:         sig.Score,
					Evidence:      fmt.Sprintf("banner product: %s", h.Product),
					C2Family:      sig.C2Family,
				})
			}
		}
	}

	// 5. Suspicious ISP + Port 443 heuristic (+15)
	if _, has443 := agg.portSet[443]; has443 {
		for _, sig := range e.registry.SuspiciousISPs() {
			if sig.MatchValue == "" {
				continue
			}
			mv := strings.ToLower(sig.MatchValue)
			if strings.Contains(strings.ToLower(h.ISP), mv) || strings.Contains(strings.ToLower(h.Org), mv) {
				addSignal(agg, models.Signal{
					SignatureID:   sig.ID,
					SignatureName: sig.Name,
					Category:      sig.Category,
					Source:        "correlator",
					Score:         sig.Score,
					Evidence:      fmt.Sprintf("port 443 on suspicious provider (%s)", firstNonEmpty(h.Org, h.ISP)),
				})
			}
		}
	}

	// 6. Port 50050 + Empty HTML hash 0 (+15)
	if _, has50050 := agg.portSet[50050]; has50050 && h.HTTP.HTMLHash != nil && *h.HTTP.HTMLHash == 0 {
		for _, sig := range e.registry.ByCategory(models.CategoryHTTP) {
			if sig.ID == "http-cs-port50050-empty" {
				addSignal(agg, models.Signal{
					SignatureID:   sig.ID,
					SignatureName: sig.Name,
					Category:      sig.Category,
					Source:        "correlator",
					Score:         sig.Score,
					Evidence:      "port 50050 with empty HTML body (html_hash: 0)",
					C2Family:      sig.C2Family,
				})
			}
		}
	}
}

func (e *Engine) buildFinding(agg *hostAggregate) models.Finding {
	signals := make([]models.Signal, 0, len(agg.signals))
	totalScore := 0
	familySet := make(map[string]struct{})
	actorSet := make(map[string]struct{})

	for _, sig := range agg.signals {
		signals = append(signals, sig)
		totalScore += sig.Score
		if sig.C2Family != "" {
			familySet[sig.C2Family] = struct{}{}
		}
		if sig.ThreatActor != "" {
			actorSet[sig.ThreatActor] = struct{}{}
		}
	}

	sort.Slice(signals, func(i, j int) bool {
		if signals[i].Score != signals[j].Score {
			return signals[i].Score > signals[j].Score
		}
		return signals[i].SignatureID < signals[j].SignatureID
	})

	level, status := e.classify(totalScore, len(signals))

	return models.Finding{
		Host:            agg.host,
		Signals:         signals,
		ConfidenceScore: totalScore,
		ConfidenceLevel: level,
		Status:          status,
		C2Families:      sortedKeys(familySet),
		ThreatActors:    sortedKeys(actorSet),
	}
}

// classify prevents single-signal False Positives from being labeled Confirmed C2.
func (e *Engine) classify(score, signalCount int) (models.ConfidenceLevel, string) {
	if score >= e.scoring.CriticalThreshold && signalCount >= 2 {
		return models.ConfidenceCritical, "Confirmed C2 (Multi-Signal)"
	}
	if score >= e.scoring.HighThreshold && signalCount >= 2 {
		return models.ConfidenceHigh, "High-Confidence C2"
	}
	if score >= e.scoring.MediumThreshold {
		if signalCount == 1 {
			return models.ConfidenceMedium, "Potential C2 (Single Signal - Needs Corroboration)"
		}
		return models.ConfidenceMedium, "Suspicious / Potential C2"
	}
	return models.ConfidenceLow, "Low-Confidence / Possible False Positive"
}

func addSignal(agg *hostAggregate, sig models.Signal) {
	if sig.SignatureID == "" {
		return
	}
	if _, exists := agg.signals[sig.SignatureID]; !exists {
		agg.signals[sig.SignatureID] = sig
	}
}

func mergeHost(agg *hostAggregate, src models.Host) {
	dst := &agg.host
	for _, p := range src.Ports {
		if p > 0 {
			agg.portSet[p] = struct{}{}
		}
	}
	for _, hn := range src.Hostnames {
		if hn != "" {
			agg.hostnameSet[hn] = struct{}{}
		}
	}
	for _, d := range src.Domains {
		if d != "" {
			agg.domainSet[d] = struct{}{}
		}
	}

	dst.ASN = firstNonEmpty(dst.ASN, src.ASN)
	dst.ISP = firstNonEmpty(dst.ISP, src.ISP)
	dst.Org = firstNonEmpty(dst.Org, src.Org)
	dst.Country = firstNonEmpty(dst.Country, src.Country)
	dst.Product = firstNonEmpty(dst.Product, src.Product)
	dst.HASSH = firstNonEmpty(dst.HASSH, src.HASSH)

	dst.SSL.Subject = firstNonEmpty(dst.SSL.Subject, src.SSL.Subject)
	dst.SSL.Issuer = firstNonEmpty(dst.SSL.Issuer, src.SSL.Issuer)
	dst.SSL.Serial = firstNonEmpty(dst.SSL.Serial, src.SSL.Serial)
	dst.SSL.JARM = firstNonEmpty(dst.SSL.JARM, src.SSL.JARM)

	if dst.HTTP.Status == 0 && src.HTTP.Status != 0 {
		dst.HTTP.Status = src.HTTP.Status
	}
	if dst.HTTP.HeadersHash == nil && src.HTTP.HeadersHash != nil {
		v := *src.HTTP.HeadersHash
		dst.HTTP.HeadersHash = &v
	}
	if dst.HTTP.HTMLHash == nil && src.HTTP.HTMLHash != nil {
		v := *src.HTTP.HTMLHash
		dst.HTTP.HTMLHash = &v
	}
	dst.HTTP.Server = firstNonEmpty(dst.HTTP.Server, src.HTTP.Server)
	dst.HTTP.Title = firstNonEmpty(dst.HTTP.Title, src.HTTP.Title)

	if dst.Watermark == nil && src.Watermark != nil {
		v := *src.Watermark
		dst.Watermark = &v
	}
	if src.LastSeen.After(dst.LastSeen) {
		dst.LastSeen = src.LastSeen
	}
}

func finalizeHost(agg *hostAggregate) {
	agg.host.Ports = sortedInts(agg.portSet)
	agg.host.Hostnames = sortedKeys(agg.hostnameSet)
	agg.host.Domains = sortedKeys(agg.domainSet)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedInts(m map[int]struct{}) []int {
	if len(m) == 0 {
		return nil
	}
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
