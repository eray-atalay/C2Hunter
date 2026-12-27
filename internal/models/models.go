package models

import "time"

// SignatureCategory classifies the type of detection rule.
type SignatureCategory string

const (
	CategoryProduct   SignatureCategory = "product"
	CategoryJARM      SignatureCategory = "jarm"
	CategorySSL       SignatureCategory = "ssl"
	CategoryHTTP      SignatureCategory = "http"
	CategoryWatermark SignatureCategory = "watermark"
	CategoryHASSH     SignatureCategory = "hassh"
	CategoryISP       SignatureCategory = "isp"
)

// ConfidenceLevel represents the qualitative severity derived from ConfidenceScore.
type ConfidenceLevel string

const (
	ConfidenceLow      ConfidenceLevel = "Low"
	ConfidenceMedium   ConfidenceLevel = "Medium"
	ConfidenceHigh     ConfidenceLevel = "High"
	ConfidenceCritical ConfidenceLevel = "Critical"
)

// Signature represents a single YAML-defined hunting or correlation rule.
type Signature struct {
	ID          string            `yaml:"id" json:"id"`
	Name        string            `yaml:"name" json:"name"`
	Description string            `yaml:"description,omitempty" json:"description,omitempty"`
	Category    SignatureCategory `yaml:"category,omitempty" json:"category"`
	Source      string            `yaml:"source" json:"source"` // shodan, greynoise, correlator
	Query       string            `yaml:"query,omitempty" json:"query,omitempty"`
	MatchValue  string            `yaml:"match_value,omitempty" json:"match_value,omitempty"`
	Score       int               `yaml:"score" json:"score"`
	C2Family    string            `yaml:"c2_family,omitempty" json:"c2_family,omitempty"`
	ThreatActor string            `yaml:"threat_actor,omitempty" json:"threat_actor,omitempty"`
	Tags        []string          `yaml:"tags,omitempty" json:"tags,omitempty"`
	Enabled     *bool             `yaml:"enabled,omitempty" json:"-"`
}

// IsEnabled returns true unless explicitly set to false in YAML.
func (s Signature) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

// SignatureFile is the top-level structure of each signatures/*.yaml file.
type SignatureFile struct {
	Category    SignatureCategory `yaml:"category"`
	Description string            `yaml:"description,omitempty"`
	Signatures  []Signature       `yaml:"signatures"`
}

// SSLInfo holds TLS certificate and JARM metadata extracted from a host.
type SSLInfo struct {
	Subject string `json:"subject,omitempty"`
	Issuer  string `json:"issuer,omitempty"`
	Serial  string `json:"serial,omitempty"`
	JARM    string `json:"jarm,omitempty"`
}

// HTTPInfo holds HTTP response fingerprints useful for detection and pivoting.
type HTTPInfo struct {
	Status      int    `json:"status,omitempty"`
	HeadersHash *int64 `json:"headers_hash,omitempty"`
	HTMLHash    *int64 `json:"html_hash,omitempty"`
	Server      string `json:"server,omitempty"`
	Title       string `json:"title,omitempty"`
}

// Host represents a normalized passive observation for a single IP address.
type Host struct {
	IP        string    `json:"ip"`
	Ports     []int     `json:"ports,omitempty"`
	Hostnames []string  `json:"hostnames,omitempty"`
	Domains   []string  `json:"domains,omitempty"`
	ASN       string    `json:"asn,omitempty"`
	ISP       string    `json:"isp,omitempty"`
	Org       string    `json:"org,omitempty"`
	Country   string    `json:"country,omitempty"`
	Product   string    `json:"product,omitempty"`
	SSL       SSLInfo   `json:"ssl,omitempty"`
	HTTP      HTTPInfo  `json:"http,omitempty"`
	HASSH     string    `json:"hassh,omitempty"`
	Watermark *int64    `json:"watermark,omitempty"`
	LastSeen  time.Time `json:"last_seen,omitempty"`
}

// Signal records a single signature match or heuristic hit against a Host.
type Signal struct {
	SignatureID   string            `json:"signature_id"`
	SignatureName string            `json:"signature_name"`
	Category      SignatureCategory `json:"category"`
	Source        string            `json:"source"`
	Score         int               `json:"score"`
	Evidence      string            `json:"evidence,omitempty"`
	C2Family      string            `json:"c2_family,omitempty"`
	ThreatActor   string            `json:"threat_actor,omitempty"`
}

// Enrichment holds threat intelligence reputation context (populated in Phase 2).
type Enrichment struct {
	VirusTotalMalicious     int    `json:"vt_malicious,omitempty"`
	VirusTotalSuspicious    int    `json:"vt_suspicious,omitempty"`
	AbuseIPDBScore          int    `json:"abuseipdb_score,omitempty"`
	GreyNoiseClassification string `json:"greynoise_classification,omitempty"`
	GreyNoiseNoise          bool   `json:"greynoise_noise,omitempty"`
	GreyNoiseRIOT           bool   `json:"greynoise_riot,omitempty"`
}

// Finding represents a correlated host with all triggered signals and its confidence score.
type Finding struct {
	Host            Host            `json:"host"`
	Signals         []Signal        `json:"signals"`
	ConfidenceScore int             `json:"confidence_score"`
	ConfidenceLevel ConfidenceLevel `json:"confidence_level"`
	Status          string          `json:"status"`
	C2Families      []string        `json:"c2_families,omitempty"`
	ThreatActors    []string        `json:"threat_actors,omitempty"`
	Enrichment      *Enrichment     `json:"enrichment,omitempty"`
}

// Observation pairs a raw Host record returned by a collector with the Signature that found it.
type Observation struct {
	Host      Host
	Signature Signature
	Evidence  string
}

// ReportSummary aggregates high-level scan statistics.
type ReportSummary struct {
	TotalQueries      int `json:"total_queries"`
	TotalObservations int `json:"total_observations"`
	TotalFindings     int `json:"total_findings"`
	CriticalCount     int `json:"critical_count"`
	HighCount         int `json:"high_count"`
	MediumCount       int `json:"medium_count"`
	LowCount          int `json:"low_count"`
}

// Report is the top-level output artifact generated by C2Hunter.
type Report struct {
	GeneratedAt time.Time     `json:"generated_at"`
	ToolVersion string        `json:"tool_version"`
	Mode        string        `json:"mode"`
	Summary     ReportSummary `json:"summary"`
	Findings    []Finding     `json:"findings"`
}
