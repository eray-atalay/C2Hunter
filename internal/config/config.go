package config

import (
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// APIKeys holds credentials for external OSINT and threat intelligence services.
type APIKeys struct {
	Shodan     string `yaml:"shodan"`
	GreyNoise  string `yaml:"greynoise"`
	VirusTotal string `yaml:"virustotal"`
	AbuseIPDB  string `yaml:"abuseipdb"`
}

// ScannerConfig controls concurrency, pagination, and rate limiting.
type ScannerConfig struct {
	Workers            int     `yaml:"workers"`
	ShodanRateLimitRPS float64 `yaml:"shodan_rate_limit_rps"`
	MaxPagesPerQuery   int     `yaml:"max_pages_per_query"`
	TimeoutSeconds     int     `yaml:"timeout_seconds"`
}

// ScoringConfig controls confidence thresholds and minimum reporting score.
type ScoringConfig struct {
	MinReportScore    int `yaml:"min_report_score"`
	MediumThreshold   int `yaml:"medium_threshold"`
	HighThreshold     int `yaml:"high_threshold"`
	CriticalThreshold int `yaml:"critical_threshold"`
}

// OpSecConfig enforces passive-by-default operational security rules.
type OpSecConfig struct {
	ActiveScanEnabled bool   `yaml:"active_scan_enabled"`
	ProxyURL          string `yaml:"proxy_url"`
}

// Config is the root configuration structure for C2Hunter.
type Config struct {
	APIKeys APIKeys       `yaml:"api_keys"`
	Scanner ScannerConfig `yaml:"scanner"`
	Scoring ScoringConfig `yaml:"scoring"`
	OpSec   OpSecConfig   `yaml:"opsec"`
}

// Default returns a Config populated with safe, passive-by-default values.
func Default() *Config {
	return &Config{
		Scanner: ScannerConfig{
			Workers:            4,
			ShodanRateLimitRPS: 1.0,
			MaxPagesPerQuery:   1,
			TimeoutSeconds:     30,
		},
		Scoring: ScoringConfig{
			MinReportScore:    15,
			MediumThreshold:   30,
			HighThreshold:     60,
			CriticalThreshold: 80,
		},
		OpSec: OpSecConfig{
			ActiveScanEnabled: false,
		},
	}
}

// Load reads configuration from a YAML file (if it exists) and overlays environment variables.
func Load(path string) (*Config, error) {
	cfg := Default()

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read config %s: %w", path, err)
			}
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse config %s: %w", path, err)
			}
		}
	}

	applyEnvOverrides(cfg)
	applyDefaults(cfg)

	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("SHODAN_API_KEY"); v != "" {
		cfg.APIKeys.Shodan = v
	}
	if v := os.Getenv("GREYNOISE_API_KEY"); v != "" {
		cfg.APIKeys.GreyNoise = v
	}
	if v := os.Getenv("VIRUSTOTAL_API_KEY"); v != "" {
		cfg.APIKeys.VirusTotal = v
	}
	if v := os.Getenv("ABUSEIPDB_API_KEY"); v != "" {
		cfg.APIKeys.AbuseIPDB = v
	}
}

func applyDefaults(cfg *Config) {
	if cfg.Scanner.Workers <= 0 {
		cfg.Scanner.Workers = 4
	}
	if cfg.Scanner.ShodanRateLimitRPS <= 0 {
		cfg.Scanner.ShodanRateLimitRPS = 1.0
	}
	if cfg.Scanner.MaxPagesPerQuery <= 0 {
		cfg.Scanner.MaxPagesPerQuery = 1
	}
	if cfg.Scanner.TimeoutSeconds <= 0 {
		cfg.Scanner.TimeoutSeconds = 30
	}
	if cfg.Scoring.MediumThreshold <= 0 {
		cfg.Scoring.MediumThreshold = 30
	}
	if cfg.Scoring.HighThreshold <= 0 {
		cfg.Scoring.HighThreshold = 60
	}
	if cfg.Scoring.CriticalThreshold <= 0 {
		cfg.Scoring.CriticalThreshold = 80
	}
}
