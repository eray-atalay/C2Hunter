package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"c2hunter/internal/collectors"
	"c2hunter/internal/config"
	"c2hunter/internal/correlator"
	"c2hunter/internal/enricher"
	"c2hunter/internal/models"
	"c2hunter/internal/network"
	"c2hunter/internal/pivoting"
	"c2hunter/internal/reporter"
	"c2hunter/internal/signatures"
	"github.com/spf13/cobra"
)

const toolVersion = "0.3.0"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var (
		cfgPath string
		sigDir  string
	)

	rootCmd := &cobra.Command{
		Use:   "c2hunter",
		Short: "Modular passive C2 infrastructure threat hunting CLI",
		Long:  "C2Hunter discovers active Command & Control (C2) servers using passive OSINT collectors, YAML signatures, automated HTTP hash pivoting, multi-signal confidence scoring, and threat intelligence enrichment.",
	}

	rootCmd.PersistentFlags().StringVar(&cfgPath, "config", "config/config.yaml", "Path to YAML configuration file")
	rootCmd.PersistentFlags().StringVar(&sigDir, "signatures", "signatures", "Path to YAML signatures directory")

	rootCmd.AddCommand(
		newScanCmd(&cfgPath, &sigDir),
		newPivotCmd(&cfgPath, &sigDir),
		newEnrichCmd(&cfgPath),
		newPCAPAnalyzeCmd(&cfgPath, &sigDir),
	)

	return rootCmd
}

func newScanCmd(cfgPath, sigDir *string) *cobra.Command {
	var (
		outputDir    string
		format       string
		minScore     int
		workers      int
		maxPages     int
		dryRun       bool
		enablePivot  bool
		enableEnrich bool
		pivotSeedMin int
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run passive OSINT C2 hunting queries, optional pivoting & enrichment",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("min-score") {
				cfg.Scoring.MinReportScore = minScore
			}
			if cmd.Flags().Changed("workers") {
				cfg.Scanner.Workers = workers
			}
			if cmd.Flags().Changed("max-pages") {
				cfg.Scanner.MaxPagesPerQuery = maxPages
			}

			reg, err := signatures.LoadDir(*sigDir)
			if err != nil {
				return err
			}

			shodanSigs := reg.BySource("shodan")
			gnSigs := reg.BySource("greynoise")
			fmt.Fprintf(os.Stdout, "[*] Loaded %d signatures (%d Shodan, %d GreyNoise HASSH)\n",
				len(reg.All), len(shodanSigs), len(gnSigs))

			if dryRun {
				fmt.Fprintln(os.Stdout, "[*] Dry-run mode enabled (no external API calls will be made):")
				for _, s := range append(shodanSigs, gnSigs...) {
					fmt.Fprintf(os.Stdout, "  - [%s] (%s, +%d) %s => %s\n", s.ID, s.Source, s.Score, s.Name, s.Query)
				}
				return nil
			}

			ctx := context.Background()
			timeout := time.Duration(cfg.Scanner.TimeoutSeconds) * time.Second

			shodanCollector := collectors.NewShodanCollector(
				cfg.APIKeys.Shodan,
				cfg.Scanner.ShodanRateLimitRPS,
				cfg.Scanner.Workers,
				cfg.Scanner.MaxPagesPerQuery,
				timeout,
			)

			fmt.Fprintf(os.Stdout, "[*] Running passive Shodan scan (workers=%d, rate=%.1f req/s)...\n",
				cfg.Scanner.Workers, cfg.Scanner.ShodanRateLimitRPS)

			res, err := shodanCollector.Collect(ctx, shodanSigs)
			if err != nil {
				return err
			}
			for _, qErr := range res.Errors {
				fmt.Fprintf(os.Stderr, "[!] Warning: %v\n", qErr)
			}

			allObservations := append([]models.Observation{}, res.Observations...)
			totalQueries := len(shodanSigs)

			// Optional passive GreyNoise HASSH collection if API key is present
			if strings.TrimSpace(cfg.APIKeys.GreyNoise) != "" && len(gnSigs) > 0 {
				fmt.Fprintf(os.Stdout, "[*] Running passive GreyNoise HASSH queries (%d rules)...\n", len(gnSigs))
				gnCollector := collectors.NewGreyNoiseCollector(cfg.APIKeys.GreyNoise, 1.0, 2, 100, timeout)
				gnRes, gnErr := gnCollector.Collect(ctx, gnSigs)
				if gnErr != nil {
					fmt.Fprintf(os.Stderr, "[!] GreyNoise warning: %v\n", gnErr)
				} else {
					for _, e := range gnRes.Errors {
						fmt.Fprintf(os.Stderr, "[!] Warning: %v\n", e)
					}
					allObservations = append(allObservations, gnRes.Observations...)
					totalQueries += len(gnSigs)
				}
			}

			engine := correlator.New(reg, cfg.Scoring)
			findings := engine.Correlate(allObservations)

			// Optional Phase 2 automatic HTTP hash pivoting
			if enablePivot && len(findings) > 0 {
				fmt.Fprintf(os.Stdout, "[*] Running automated HTTP hash pivoting (min seed score=%d)...\n", pivotSeedMin)
				pivotEngine := pivoting.New(shodanCollector, pivotSeedMin)
				pRes, pErr := pivotEngine.Pivot(ctx, findings)
				if pErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Pivot warning: %v\n", pErr)
				} else {
					for _, e := range pRes.Errors {
						fmt.Fprintf(os.Stderr, "[!] Pivot query warning: %v\n", e)
					}
					fmt.Fprintf(os.Stdout, "[+] Pivot executed %d queries, uncovered %d new observations\n",
						len(pRes.PivotSignatures), len(pRes.NewObservations))
					if len(pRes.NewObservations) > 0 {
						allObservations = append(allObservations, pRes.NewObservations...)
						totalQueries += len(pRes.PivotSignatures)
						findings = engine.Correlate(allObservations)
					}
				}
			}

			// Optional Phase 2 Threat Intelligence enrichment
			if enableEnrich && len(findings) > 0 {
				enr := enricher.New(cfg.APIKeys, cfg.Scanner.Workers, timeout)
				if !enr.HasAnyProvider() {
					fmt.Fprintln(os.Stderr, "[!] Skipping enrichment: no VirusTotal, AbuseIPDB, or GreyNoise API key configured")
				} else {
					fmt.Fprintf(os.Stdout, "[*] Enriching %d findings via configured TI providers...\n", len(findings))
					var enrErrs []error
					findings, enrErrs = enr.EnrichFindings(ctx, findings)
					for _, e := range enrErrs {
						fmt.Fprintf(os.Stderr, "[!] Enrich warning: %v\n", e)
					}
				}
			}

			rep := reporter.BuildReport(toolVersion, "passive", totalQueries, len(allObservations), findings)
			if err := writeReports(rep, outputDir, "c2hunter", format); err != nil {
				return err
			}

			printSummary(rep)
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputDir, "output", "o", "reports", "Directory to write output reports")
	cmd.Flags().StringVarP(&format, "format", "f", "all", "Report format: json, md, csv, or all")
	cmd.Flags().IntVar(&minScore, "min-score", 15, "Minimum confidence score to include in report")
	cmd.Flags().IntVar(&workers, "workers", 4, "Concurrent collector worker count")
	cmd.Flags().IntVar(&maxPages, "max-pages", 1, "Maximum Shodan result pages per query")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate config and signatures without querying external APIs")
	cmd.Flags().BoolVar(&enablePivot, "pivot", false, "Run automated http.headers_hash & http.html_hash pivoting after initial scan")
	cmd.Flags().IntVar(&pivotSeedMin, "pivot-min-score", 50, "Minimum finding score to use as a pivot seed")
	cmd.Flags().BoolVar(&enableEnrich, "enrich", false, "Enrich findings using VirusTotal, AbuseIPDB, and GreyNoise")

	return cmd
}

func newPivotCmd(cfgPath, sigDir *string) *cobra.Command {
	var (
		inputPath    string
		outputDir    string
		format       string
		minSeedScore int
		dryRun       bool
	)

	cmd := &cobra.Command{
		Use:   "pivot",
		Short: "Pivot on http.headers_hash and http.html_hash from a JSON report to uncover hidden C2s",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(inputPath) == "" {
				return fmt.Errorf("--input <report.json> is required")
			}
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			reg, err := signatures.LoadDir(*sigDir)
			if err != nil {
				return err
			}
			seedRep, err := reporter.ReadJSON(inputPath)
			if err != nil {
				return err
			}

			candidates := pivoting.ExtractCandidates(seedRep.Findings, minSeedScore)
			pivotSigs := pivoting.BuildPivotSignatures(candidates)
			fmt.Fprintf(os.Stdout, "[*] Extracted %d unique HTTP hash pivot candidates from %d findings\n",
				len(candidates), len(seedRep.Findings))

			if dryRun {
				for _, s := range pivotSigs {
					fmt.Fprintf(os.Stdout, "  - [%s] %s => %s\n", s.ID, s.Name, s.Query)
				}
				return nil
			}
			if len(pivotSigs) == 0 {
				fmt.Fprintln(os.Stdout, "[*] No pivot candidates met the minimum seed score.")
				return nil
			}

			timeout := time.Duration(cfg.Scanner.TimeoutSeconds) * time.Second
			shodanCollector := collectors.NewShodanCollector(
				cfg.APIKeys.Shodan,
				cfg.Scanner.ShodanRateLimitRPS,
				cfg.Scanner.Workers,
				cfg.Scanner.MaxPagesPerQuery,
				timeout,
			)

			pivotEngine := pivoting.New(shodanCollector, minSeedScore)
			pRes, err := pivotEngine.Pivot(context.Background(), seedRep.Findings)
			if err != nil {
				return err
			}
			for _, e := range pRes.Errors {
				fmt.Fprintf(os.Stderr, "[!] Pivot warning: %v\n", e)
			}

			engine := correlator.New(reg, cfg.Scoring)
			findings := engine.Correlate(pRes.NewObservations)
			rep := reporter.BuildReport(toolVersion, "passive-pivot", len(pRes.PivotSignatures), len(pRes.NewObservations), findings)

			if err := writeReports(rep, outputDir, "c2hunter-pivot", format); err != nil {
				return err
			}
			printSummary(rep)
			return nil
		},
	}

	cmd.Flags().StringVarP(&inputPath, "input", "i", "", "Path to input JSON report from a previous scan")
	cmd.Flags().StringVarP(&outputDir, "output", "o", "reports", "Directory to write pivot reports")
	cmd.Flags().StringVarP(&format, "format", "f", "all", "Report format: json, md, csv, or all")
	cmd.Flags().IntVar(&minSeedScore, "min-seed-score", 50, "Minimum finding score to extract pivot hashes from")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "List extracted pivot queries without calling Shodan")

	return cmd
}

func newEnrichCmd(cfgPath *string) *cobra.Command {
	var (
		inputPath string
		outputDir string
		format    string
	)

	cmd := &cobra.Command{
		Use:   "enrich",
		Short: "Enrich findings in a JSON report using VirusTotal, AbuseIPDB, and GreyNoise",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(inputPath) == "" {
				return fmt.Errorf("--input <report.json> is required")
			}
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			inRep, err := reporter.ReadJSON(inputPath)
			if err != nil {
				return err
			}

			timeout := time.Duration(cfg.Scanner.TimeoutSeconds) * time.Second
			enr := enricher.New(cfg.APIKeys, cfg.Scanner.Workers, timeout)
			if !enr.HasAnyProvider() {
				return fmt.Errorf("at least one API key (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, or GREYNOISE_API_KEY) is required")
			}

			fmt.Fprintf(os.Stdout, "[*] Enriching %d findings from %s...\n", len(inRep.Findings), inputPath)
			enriched, errs := enr.EnrichFindings(context.Background(), inRep.Findings)
			for _, e := range errs {
				fmt.Fprintf(os.Stderr, "[!] Enrich warning: %v\n", e)
			}

			rep := reporter.BuildReport(toolVersion, "passive-enriched", inRep.Summary.TotalQueries, inRep.Summary.TotalObservations, enriched)
			if err := writeReports(rep, outputDir, "c2hunter-enriched", format); err != nil {
				return err
			}
			printSummary(rep)
			return nil
		},
	}

	cmd.Flags().StringVarP(&inputPath, "input", "i", "", "Path to input JSON report to enrich")
	cmd.Flags().StringVarP(&outputDir, "output", "o", "reports", "Directory to write enriched reports")
	cmd.Flags().StringVarP(&format, "format", "f", "all", "Report format: json, md, csv, or all")

	return cmd
}

func newPCAPAnalyzeCmd(cfgPath, sigDir *string) *cobra.Command {
	var (
		pcapPath       string
		outputDir      string
		format         string
		activeScan     bool
		confirmOpSec   bool
		targets        []string
		ports          string
		nseScript      string
		proxyURL       string
		dryRun         bool
	)

	cmd := &cobra.Command{
		Use:   "pcap-analyze",
		Short: "Analyze PCAP for JA3/JA3S and DNS 0.0.0.0 anomalies, plus OpSec-guarded Nmap NSE",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			reg, err := signatures.LoadDir(*sigDir)
			if err != nil {
				return err
			}

			if strings.TrimSpace(pcapPath) == "" && !activeScan {
				return fmt.Errorf("provide --pcap <file.pcap> for passive analysis (or --active-scan with OpSec confirmation)")
			}

			if strings.TrimSpace(pcapPath) != "" {
				fmt.Fprintf(os.Stdout, "[*] Analyzing PCAP passively: %s\n", pcapPath)
				pcapRes, err := network.AnalyzePCAP(pcapPath)
				if err != nil {
					return err
				}
				fmt.Fprintf(os.Stdout, "[+] Packets: %d | TLS JA3/JA3S: %d | DNS 0.0.0.0 anomalies: %d\n",
					pcapRes.PacketsProcessed, len(pcapRes.TLSFingerprints), len(pcapRes.DNSZeroAnomalies))

				for _, fp := range pcapRes.TLSFingerprints {
					label := ""
					if fp.KnownC2 != "" {
						label = fmt.Sprintf(" [KNOWN C2: %s]", fp.KnownC2)
					}
					fmt.Fprintf(os.Stdout, "  - %s %s (%s -> %s:%d)%s\n", fp.Type, fp.Hash, fp.SrcIP, fp.DstIP, fp.DstPort, label)
				}
				for _, dns := range pcapRes.DNSZeroAnomalies {
					fmt.Fprintf(os.Stdout, "  - [DNS 0.0.0.0] %s (server=%s, client=%s, count=%d)\n",
						dns.Domain, dns.ServerIP, dns.ClientIP, dns.Count)
				}

				obs := pcapRes.ToObservations()
				engine := correlator.New(reg, cfg.Scoring)
				findings := engine.Correlate(obs)
				rep := reporter.BuildReport(toolVersion, "passive-pcap", 1, len(obs), findings)
				if err := writeReports(rep, outputDir, "c2hunter-pcap", format); err != nil {
					return err
				}
				printSummary(rep)
			}

			if activeScan {
				if proxyURL == "" {
					proxyURL = cfg.OpSec.ProxyURL
				}
				scanner := network.NewActiveScanner()
				res, err := scanner.RunBeaconConfigScan(context.Background(), network.ActiveScanOptions{
					ActiveScan:     activeScan,
					ConfirmedOpSec: confirmOpSec,
					Targets:        targets,
					Ports:          ports,
					NSEScript:      nseScript,
					ProxyURL:       proxyURL,
					DryRun:         dryRun,
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(os.Stdout, "[*] Active Nmap NSE command: %s\n", res.Command)
				if !dryRun {
					if res.Watermark != nil {
						fmt.Fprintf(os.Stdout, "[+] Extracted Beacon Watermark: %d\n", *res.Watermark)
					}
					if res.C2Server != "" {
						fmt.Fprintf(os.Stdout, "[+] Extracted C2 Server: %s\n", res.C2Server)
					}
				}
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&pcapPath, "pcap", "", "Path to .pcap file for offline JA3/JA3S and DNS 0.0.0.0 analysis")
	cmd.Flags().StringVarP(&outputDir, "output", "o", "reports", "Directory to write output reports")
	cmd.Flags().StringVarP(&format, "format", "f", "all", "Report format: json, md, csv, or all")
	cmd.Flags().BoolVar(&activeScan, "active-scan", false, "Enable active Nmap NSE scanning (DISABLED by default for OpSec)")
	cmd.Flags().BoolVar(&confirmOpSec, "i-accept-opsec-risk", false, "Explicit confirmation required to run active Nmap probes")
	cmd.Flags().StringSliceVar(&targets, "targets", nil, "Target IPs or CIDRs (max /24) for isolated active Nmap NSE scan")
	cmd.Flags().StringVar(&ports, "ports", "80,443,8080,8443,50050", "Ports for active Nmap NSE scan")
	cmd.Flags().StringVar(&nseScript, "nse-script", "grab_beacon_config.nse", "Nmap NSE script path or name")
	cmd.Flags().StringVar(&proxyURL, "proxy", "", "Proxy URL for Nmap --proxies (e.g. socks4://127.0.0.1:9050)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the OpSec-validated Nmap command without executing it")

	return cmd
}

func writeReports(rep models.Report, outputDir, prefix, format string) error {
	ts := time.Now().UTC().Format("20060102-150405")
	fmtMode := strings.ToLower(strings.TrimSpace(format))

	if fmtMode == "json" || fmtMode == "both" || fmtMode == "all" {
		p := filepath.Join(outputDir, fmt.Sprintf("%s-%s.json", prefix, ts))
		if err := reporter.WriteJSON(rep, p); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "[+] JSON report written to %s\n", p)
	}
	if fmtMode == "md" || fmtMode == "markdown" || fmtMode == "both" || fmtMode == "all" {
		p := filepath.Join(outputDir, fmt.Sprintf("%s-%s.md", prefix, ts))
		if err := reporter.WriteMarkdown(rep, p); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "[+] Markdown report written to %s\n", p)
	}
	if fmtMode == "csv" || fmtMode == "all" {
		p := filepath.Join(outputDir, fmt.Sprintf("%s-%s.csv", prefix, ts))
		if err := reporter.WriteCSV(rep, p); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "[+] CSV report written to %s\n", p)
	}
	return nil
}

func printSummary(rep models.Report) {
	fmt.Fprintf(os.Stdout, "[*] Done: %d findings (Critical: %d, High: %d, Medium: %d, Low: %d)\n",
		rep.Summary.TotalFindings,
		rep.Summary.CriticalCount,
		rep.Summary.HighCount,
		rep.Summary.MediumCount,
		rep.Summary.LowCount,
	)
}
