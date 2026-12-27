package signatures

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"c2hunter/internal/models"
	"gopkg.in/yaml.v3"
)

// Registry holds all loaded signatures indexed for collectors and the correlator.
type Registry struct {
	All []models.Signature
}

// LoadDir reads all *.yaml and *.yml signature files from dir and validates them.
func LoadDir(dir string) (*Registry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read signatures directory %s: %w", dir, err)
	}

	reg := &Registry{}
	seenIDs := make(map[string]struct{})

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		fullPath := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("read signature file %s: %w", fullPath, err)
		}

		var sf models.SignatureFile
		if err := yaml.Unmarshal(data, &sf); err != nil {
			return nil, fmt.Errorf("parse signature file %s: %w", fullPath, err)
		}

		for _, sig := range sf.Signatures {
			if !sig.IsEnabled() {
				continue
			}
			if sig.Category == "" {
				sig.Category = sf.Category
			}
			if err := validateSignature(sig, fullPath); err != nil {
				return nil, err
			}
			if _, exists := seenIDs[sig.ID]; exists {
				return nil, fmt.Errorf("duplicate signature id %q in %s", sig.ID, fullPath)
			}
			seenIDs[sig.ID] = struct{}{}
			reg.All = append(reg.All, sig)
		}
	}

	sort.Slice(reg.All, func(i, j int) bool {
		return reg.All[i].ID < reg.All[j].ID
	})

	return reg, nil
}

func validateSignature(sig models.Signature, path string) error {
	if strings.TrimSpace(sig.ID) == "" {
		return fmt.Errorf("signature missing id in %s", path)
	}
	if strings.TrimSpace(sig.Name) == "" {
		return fmt.Errorf("signature %q missing name in %s", sig.ID, path)
	}
	if sig.Score < 0 {
		return fmt.Errorf("signature %q has negative score %d in %s", sig.ID, sig.Score, path)
	}
	return nil
}

// BySource returns all enabled signatures targeting a specific collector source (e.g. "shodan")
// that have a non-empty query string.
func (r *Registry) BySource(source string) []models.Signature {
	var out []models.Signature
	for _, sig := range r.All {
		if strings.EqualFold(sig.Source, source) && strings.TrimSpace(sig.Query) != "" {
			out = append(out, sig)
		}
	}
	return out
}

// ByCategory returns all enabled signatures belonging to the given category.
func (r *Registry) ByCategory(cat models.SignatureCategory) []models.Signature {
	var out []models.Signature
	for _, sig := range r.All {
		if sig.Category == cat {
			out = append(out, sig)
		}
	}
	return out
}

// WatermarkMap indexes watermark signatures by their numeric Watermark ID.
func (r *Registry) WatermarkMap() map[int64]models.Signature {
	m := make(map[int64]models.Signature)
	for _, sig := range r.ByCategory(models.CategoryWatermark) {
		if sig.MatchValue == "" {
			continue
		}
		if wm, err := strconv.ParseInt(strings.TrimSpace(sig.MatchValue), 10, 64); err == nil {
			m[wm] = sig
		}
	}
	return m
}

// JARMMap indexes JARM signatures by lowercase JARM fingerprint.
func (r *Registry) JARMMap() map[string]models.Signature {
	m := make(map[string]models.Signature)
	for _, sig := range r.ByCategory(models.CategoryJARM) {
		if mv := strings.ToLower(strings.TrimSpace(sig.MatchValue)); mv != "" {
			m[mv] = sig
		}
	}
	return m
}

// SuspiciousISPs returns all ISP correlation rules.
func (r *Registry) SuspiciousISPs() []models.Signature {
	return r.ByCategory(models.CategoryISP)
}
