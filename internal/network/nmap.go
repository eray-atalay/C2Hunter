package network

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ActiveScanOptions enforces strict OpSec guardrails before executing Nmap NSE scripts.
type ActiveScanOptions struct {
	ActiveScan     bool          // Must be explicitly true (--active-scan)
	ConfirmedOpSec bool          // Must be explicitly true (--i-accept-opsec-risk)
	Targets        []string      // IPs or small CIDRs (<= /24)
	Ports          string        // e.g. "80,443,50050"
	NSEScript      string        // Default: grab_beacon_config.nse
	ProxyURL       string        // Optional socks4/http proxy passed via --proxies
	DryRun         bool          // Prints command without executing
	Timeout        time.Duration // Execution timeout
}

// BeaconConfigResult holds parsed output from grab_beacon_config.nse.
type BeaconConfigResult struct {
	Command   string
	RawOutput string
	Watermark *int64
	C2Server  string
}

// CommandRunner abstracts exec.CommandContext for deterministic unit testing.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ActiveScanner executes isolated, OpSec-guarded Nmap NSE scans.
type ActiveScanner struct {
	runner CommandRunner
}

// NewActiveScanner creates an ActiveScanner using the system nmap binary.
func NewActiveScanner() *ActiveScanner {
	return &ActiveScanner{
		runner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			return cmd.CombinedOutput()
		},
	}
}

// NewActiveScannerWithRunner allows injecting a mock runner in tests.
func NewActiveScannerWithRunner(runner CommandRunner) *ActiveScanner {
	return &ActiveScanner{runner: runner}
}

var (
	nseWatermarkRe = regexp.MustCompile(`(?i)watermark\s*[:=]\s*(\d+)`)
	nseC2ServerRe  = regexp.MustCompile(`(?i)c2\s*server\s*[:=]\s*([^\s\r\n]+)`)
)

// ValidateOpSec enforces passive-by-default rules and target subnet size limits.
func ValidateOpSec(opts ActiveScanOptions) error {
	if !opts.ActiveScan {
		return fmt.Errorf("opsec block: active scanning is disabled by default (pass --active-scan to enable)")
	}
	if !opts.ConfirmedOpSec {
		return fmt.Errorf("opsec block: active scanning sends packets directly to targets (pass --i-accept-opsec-risk to confirm)")
	}
	if len(opts.Targets) == 0 {
		return fmt.Errorf("opsec block: at least one target IP or CIDR (<= /24) is required")
	}

	for _, t := range opts.Targets {
		t = strings.TrimSpace(t)
		if strings.Contains(t, "/") {
			_, ipNet, err := net.ParseCIDR(t)
			if err != nil {
				return fmt.Errorf("invalid target CIDR %q: %w", t, err)
			}
			ones, bits := ipNet.Mask.Size()
			if bits == 32 && ones < 24 {
				return fmt.Errorf("opsec block: CIDR %q is larger than /24 (max 256 hosts allowed)", t)
			}
		} else if net.ParseIP(t) == nil {
			return fmt.Errorf("invalid target IP %q", t)
		}
	}
	return nil
}

// RunBeaconConfigScan validates OpSec rules, builds the Nmap NSE command, and executes it.
func (s *ActiveScanner) RunBeaconConfigScan(ctx context.Context, opts ActiveScanOptions) (*BeaconConfigResult, error) {
	if err := ValidateOpSec(opts); err != nil {
		return nil, err
	}

	script := strings.TrimSpace(opts.NSEScript)
	if script == "" {
		script = "grab_beacon_config.nse"
	}
	ports := strings.TrimSpace(opts.Ports)
	if ports == "" {
		ports = "80,443,8080,8443,50050"
	}

	args := []string{"-sT", "-Pn", "-n", "-p", ports, "--script", script}
	if strings.TrimSpace(opts.ProxyURL) != "" {
		args = append(args, "--proxies", strings.TrimSpace(opts.ProxyURL))
	}
	args = append(args, opts.Targets...)

	cmdStr := "nmap " + strings.Join(args, " ")
	if opts.DryRun {
		return &BeaconConfigResult{Command: cmdStr}, nil
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := s.runner(runCtx, "nmap", args...)
	raw := string(out)
	if err != nil {
		return &BeaconConfigResult{Command: cmdStr, RawOutput: raw}, fmt.Errorf("nmap execution failed: %w", err)
	}

	res := &BeaconConfigResult{
		Command:   cmdStr,
		RawOutput: raw,
	}
	if m := nseWatermarkRe.FindStringSubmatch(raw); len(m) == 2 {
		if wm, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			res.Watermark = &wm
		}
	}
	if m := nseC2ServerRe.FindStringSubmatch(raw); len(m) == 2 {
		res.C2Server = m[1]
	}
	return res, nil
}
