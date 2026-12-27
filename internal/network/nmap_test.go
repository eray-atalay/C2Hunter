package network

import (
	"context"
	"strings"
	"testing"
)

func TestActiveScanOpSecGuardrails(t *testing.T) {
	scanner := NewActiveScannerWithRunner(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("watermark: 305419896\nC2 Server: 203.0.113.50\n"), nil
	})

	// 1. Blocked by default when ActiveScan is false
	if _, err := scanner.RunBeaconConfigScan(context.Background(), ActiveScanOptions{
		Targets: []string{"203.0.113.50"},
	}); err == nil || !strings.Contains(err.Error(), "opsec block") {
		t.Fatalf("expected opsec block when ActiveScan=false, got %v", err)
	}

	// 2. Blocked when ConfirmedOpSec is false
	if _, err := scanner.RunBeaconConfigScan(context.Background(), ActiveScanOptions{
		ActiveScan: true,
		Targets:    []string{"203.0.113.50"},
	}); err == nil || !strings.Contains(err.Error(), "opsec block") {
		t.Fatalf("expected opsec block when ConfirmedOpSec=false, got %v", err)
	}

	// 3. Blocked when CIDR is larger than /24
	if _, err := scanner.RunBeaconConfigScan(context.Background(), ActiveScanOptions{
		ActiveScan:     true,
		ConfirmedOpSec: true,
		Targets:        []string{"203.0.113.0/16"},
	}); err == nil || !strings.Contains(err.Error(), "larger than /24") {
		t.Fatalf("expected /24 subnet limit block, got %v", err)
	}

	// 4. Succeeds with explicit OpSec approval + proxy and parses watermark
	res, err := scanner.RunBeaconConfigScan(context.Background(), ActiveScanOptions{
		ActiveScan:     true,
		ConfirmedOpSec: true,
		Targets:        []string{"203.0.113.50"},
		ProxyURL:       "socks4://127.0.0.1:9050",
	})
	if err != nil {
		t.Fatalf("expected scan to succeed with OpSec approval, got %v", err)
	}
	if !strings.Contains(res.Command, "--proxies socks4://127.0.0.1:9050") {
		t.Errorf("expected proxy flag in command, got %s", res.Command)
	}
	if res.Watermark == nil || *res.Watermark != 305419896 {
		t.Errorf("expected parsed watermark 305419896, got %v", res.Watermark)
	}
	if res.C2Server != "203.0.113.50" {
		t.Errorf("expected parsed C2Server 203.0.113.50, got %s", res.C2Server)
	}
}
