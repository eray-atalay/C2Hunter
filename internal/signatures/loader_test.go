package signatures

import (
	"path/filepath"
	"testing"

	"c2hunter/internal/models"
)

func TestLoadDirSignatures(t *testing.T) {
	sigDir := filepath.Join("..", "..", "signatures")
	reg, err := LoadDir(sigDir)
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}

	if len(reg.All) < 14 {
		t.Fatalf("expected at least 14 signatures, got %d", len(reg.All))
	}

	shodanSigs := reg.BySource("shodan")
	if len(shodanSigs) < 12 {
		t.Fatalf("expected at least 12 shodan queries, got %d", len(shodanSigs))
	}

	greynoiseSigs := reg.BySource("greynoise")
	if len(greynoiseSigs) != 1 {
		t.Fatalf("expected 1 greynoise HASSH signature, got %d", len(greynoiseSigs))
	}

	wm := reg.WatermarkMap()
	for _, expectedID := range []int64{0, 987654321, 305419896, 1359593325, 1580103814} {
		if _, ok := wm[expectedID]; !ok {
			t.Errorf("missing expected watermark ID %d", expectedID)
		}
	}

	jarms := reg.JARMMap()
	if len(jarms) != 3 {
		t.Errorf("expected 3 JARM signatures, got %d", len(jarms))
	}

	if len(reg.ByCategory(models.CategoryISP)) == 0 {
		t.Errorf("expected at least 1 ISP correlation signature")
	}
}
