// cmd/root.go
package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"FurinaSearch/modules"
	"github.com/spf13/cobra"
)

var (
	domain      string
	ip          string
	url         string
	wordlist    string
	outputFile  string
	verbose     bool
	threads     int
	timeout     time.Duration
	rateLimit   int
)

var rootCmd = &cobra.Command{
	Use:   "furinasearch",
	Short: "FurinaSearch - Comprehensive Reconnaissance Tool",
	Long: `FurinaSearch is a modular reconnaissance tool for ethical hacking and penetration testing.
It provides a comprehensive set of features for gathering information about targets.`,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		fmt.Println(`
███████╗██╗░░░██╗██████╗░██╗███╗░░██╗░█████╗░  ░██████╗███████╗░█████╗░██████╗░░█████╗░██╗░░██╗
██╔════╝██║░░░██║██╔══██╗██║████╗░██║██╔══██╗  ██╔════╝██╔════╝██╔══██╗██╔══██╗██╔══██╗██║░░██║
█████╗░░██║░░░██║██████╔╝██║██╔██╗██║███████║  ╚█████╗░█████╗░░██║░░██║██████╔╝██║░░╚═╝███████║
██╔══╝░░██║░░░██║██╔══██╗██║██║╚████║██╔══██║  ░╚═══██╗██╔══╝░░██║░░██║██╔══██╗██║░░██╗██╔══██║
██║░░░░░╚██████╔╝██║░░██║██║██║░╚███║██║░░██║  ██████╔╝███████╗╚█████╔╝██║░░██║╚█████╔╝██║░░██║
╚═╝░░░░░░╚═════╝░╚═╝░░╚═╝╚═╝╚═╝░░╚══╝╚═╝░░╚═╝  ╚═════╝░╚══════╝░╚════╝░╚═╝░░╚═╝░╚════╝░╚═╝░░╚═╝
`)
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	// Persistent flags (available to all commands)
	rootCmd.PersistentFlags().StringVarP(&outputFile, "output", "o", "", "Save results to file")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.PersistentFlags().IntVarP(&threads, "threads", "t", 20, "Number of threads")
	rootCmd.PersistentFlags().DurationVar(&timeout, "timeout", 5*time.Second, "Timeout for requests")
	rootCmd.PersistentFlags().IntVar(&rateLimit, "rate-limit", 0, "Requests per second limit (0 for no limit)")

	// Subcommands
	initSubdomainCmd()
	initDNSCmd()
	initPortCmd()
	initHeaderCmd()
	initWhoisCmd()
	initGeoCmd()
	initDirbCmd()
	initFingerprintCmd()
	initSSLCmd()
}

func initSubdomainCmd() {
	var useAPI, useBrute, usePermute bool

	cmd := &cobra.Command{
		Use:   "subdomains",
		Short: "Discover subdomains",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.SubdomainConfig{
				Domain:      domain,
				Wordlist:    wordlist,
				Threads:     threads,
				Timeout:     timeout,
				UseAPI:      useAPI,
				UseBrute:    useBrute,
				UsePermute:  usePermute,
				OutputFile:  outputFile,
				RateLimit:   rateLimit,
				Verify:      true,
			}

			results, err := modules.FindSubdomains(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintSubdomainResults(results, verbose)
		},
	}

	cmd.Flags().StringVarP(&domain, "domain", "d", "", "Domain to scan (required)")
	cmd.Flags().BoolVar(&useAPI, "api", true, "Use API sources")
	cmd.Flags().BoolVar(&useBrute, "brute", false, "Use brute-force")
	cmd.Flags().BoolVar(&usePermute, "permute", false, "Use common permutations")
	cmd.Flags().StringVar(&wordlist, "wordlist", "", "Wordlist for brute-force")

	cmd.MarkFlagRequired("domain")
	rootCmd.AddCommand(cmd)
}

func initDNSCmd() {
	var recordTypes []string

	cmd := &cobra.Command{
		Use:   "dns",
		Short: "DNS resolution and record lookup",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.DNSConfig{
				Domain:     domain,
				Types:      recordTypes,
				Threads:    threads,
				Timeout:    timeout,
				OutputFile: outputFile,
				RateLimit:  rateLimit,
			}

			result, err := modules.DNSResolve(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintDNSResults(result, verbose)
		},
	}

	cmd.Flags().StringVarP(&domain, "domain", "d", "", "Domain to query (required)")
	cmd.Flags().StringSliceVarP(&recordTypes, "types", "T", []string{"A", "AAAA", "MX", "TXT", "NS"}, "Record types to lookup")

	cmd.MarkFlagRequired("domain")
	rootCmd.AddCommand(cmd)
}

func initPortCmd() {
	var ports string
	var scanAll, serviceScan, versionScan, osScan, udpScan bool

	cmd := &cobra.Command{
		Use:   "ports",
		Short: "Port scanning",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.PortScanConfig{
				Target:        ip,
				Ports:         ports,
				Timeout:       timeout,
				Threads:       threads,
				ServiceScan:   serviceScan,
				VersionScan:   versionScan,
				OSDetection:   osScan,
				UDPScan:       udpScan,
				OutputFile:    outputFile,
				RateLimit:     rateLimit,
			}

			results, err := modules.PortScan(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintPortResults(results, verbose)
		},
	}

	cmd.Flags().StringVarP(&ip, "ip", "i", "", "IP address to scan (required)")
	cmd.Flags().StringVarP(&ports, "ports", "p", "1-1000", "Ports to scan (ranges or comma-separated)")
	cmd.Flags().BoolVarP(&scanAll, "all", "A", false, "Scan all 65535 ports")
	cmd.Flags().BoolVarP(&serviceScan, "service", "s", false, "Service detection")
	cmd.Flags().BoolVarP(&versionScan, "version", "V", false, "Version detection")
	cmd.Flags().BoolVarP(&osScan, "os", "O", false, "OS detection")
	cmd.Flags().BoolVarP(&udpScan, "udp", "U", false, "UDP scan")

	cmd.MarkFlagRequired("ip")
	rootCmd.AddCommand(cmd)
}

func initHeaderCmd() {
	var followRedirects bool
	var maxRedirects int
	var checkTLS bool

	cmd := &cobra.Command{
		Use:   "headers",
		Short: "HTTP headers analysis",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.HeaderConfig{
				URL:             url,
				Timeout:         timeout,
				FollowRedirects: followRedirects,
				MaxRedirects:    maxRedirects,
				OutputFile:      outputFile,
				Verbose:         verbose,
				CheckTLS:        checkTLS,
			}

			result, err := modules.AnalyzeHeaders(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintHeaderAnalysis(result, verbose)
		},
	}

	cmd.Flags().StringVarP(&url, "url", "u", "", "URL to analyze (required)")
	cmd.Flags().BoolVarP(&followRedirects, "follow", "F", true, "Follow redirects")
	cmd.Flags().IntVarP(&maxRedirects, "max-redirects", "M", 10, "Maximum redirects to follow")
	cmd.Flags().BoolVarP(&checkTLS, "tls", "T", false, "Check TLS certificate")

	cmd.MarkFlagRequired("url")
	rootCmd.AddCommand(cmd)
}

func initWhoisCmd() {
	var raw, historical, checkThreat bool

	cmd := &cobra.Command{
		Use:   "whois",
		Short: "WHOIS domain lookup",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.WhoisConfig{
				Domain:      domain,
				Timeout:     timeout,
				Raw:         raw,
				Historical:  historical,
				CheckThreat: checkThreat,
				OutputFile:  outputFile,
				Verbose:     verbose,
			}

			result, err := modules.WhoisLookup(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintWhoisResult(result, verbose)
		},
	}

	cmd.Flags().StringVarP(&domain, "domain", "d", "", "Domain to query (required)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Show raw WHOIS response")
	cmd.Flags().BoolVar(&historical, "historical", false, "Get historical WHOIS data")
	cmd.Flags().BoolVar(&checkThreat, "threat", false, "Check domain threat score")

	cmd.MarkFlagRequired("domain")
	rootCmd.AddCommand(cmd)
}

func initGeoCmd() {
	var useAPI, batchMode, detailed bool
	var ipFile string

	cmd := &cobra.Command{
		Use:   "geo",
		Short: "IP geolocation",
		Run: func(cmd *cobra.Command, args []string) {
			var ips []string
			if batchMode && ipFile != "" {
				// Read IPs from file
				content, err := os.ReadFile(ipFile)
				if err != nil {
					fmt.Printf("Error reading IP file: %v\n", err)
					return
				}
				ips = strings.Split(string(content), "\n")
			} else {
				ips = []string{ip}
			}

			config := modules.GeoConfig{
				IPs:        ips,
				Timeout:    timeout,
				UseAPI:     useAPI,
				OutputFile: outputFile,
				Detailed:   detailed,
				Threads:    threads,
				RateLimit:  rateLimit,
			}

			if batchMode {
				results, err := modules.BatchLocateIPs(ips, config)
				if err != nil {
					fmt.Printf("Error: %v\n", err)
					return
				}
				modules.PrintBatchGeoResults(results)
			} else {
				result, err := modules.LocateIP(config)
				if err != nil {
					fmt.Printf("Error: %v\n", err)
					return
				}
				modules.PrintGeoLocation(*result, verbose)
			}
		},
	}

	cmd.Flags().StringVarP(&ip, "ip", "i", "", "IP address to locate")
	cmd.Flags().StringVarP(&ipFile, "file", "f", "", "File containing IPs (one per line)")
	cmd.Flags().BoolVar(&useAPI, "api", true, "Use online APIs")
	cmd.Flags().BoolVar(&batchMode, "batch", false, "Batch mode for multiple IPs")
	cmd.Flags().BoolVar(&detailed, "detailed", false, "Show detailed information")

	rootCmd.AddCommand(cmd)
}

func initDirbCmd() {
	var extensions []string
	var followRedirects, ignoreSSL bool

	cmd := &cobra.Command{
		Use:   "dirb",
		Short: "Directory brute-forcing",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.BruteforceConfig{
				BaseURL:         url,
				WordlistPath:    wordlist,
				Threads:         threads,
				Timeout:         timeout,
				Extensions:      extensions,
				FollowRedirects: followRedirects,
				InsecureSSL:     ignoreSSL,
				OutputFile:      outputFile,
				RateLimit:       rateLimit,
			}

			results, err := modules.DirectoryBruteforce(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintDirbResults(results, verbose)
		},
	}

	cmd.Flags().StringVarP(&url, "url", "u", "", "Base URL to scan (required)")
	cmd.Flags().StringVarP(&wordlist, "wordlist", "w", "", "Wordlist file (required)")
	cmd.Flags().StringSliceVarP(&extensions, "extensions", "x", []string{"", ".php", ".html"}, "Extensions to try")
	cmd.Flags().BoolVarP(&followRedirects, "follow", "F", false, "Follow redirects")
	cmd.Flags().BoolVarP(&ignoreSSL, "insecure", "k", false, "Ignore SSL errors")

	cmd.MarkFlagRequired("url")
	cmd.MarkFlagRequired("wordlist")
	rootCmd.AddCommand(cmd)
}

func initFingerprintCmd() {
	var depth int

	cmd := &cobra.Command{
		Use:   "fingerprint",
		Short: "Web technology fingerprinting",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.FingerprintConfig{
				URL:        url,
				Timeout:    timeout,
				Depth:      depth,
				OutputFile: outputFile,
				Verbose:    verbose,
			}

			result, err := modules.FingerprintWebsite(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintFingerprintResults(result, verbose)
		},
	}

	cmd.Flags().StringVarP(&url, "url", "u", "", "URL to fingerprint (required)")
	cmd.Flags().IntVarP(&depth, "depth", "d", 0, "Scan depth for linked resources")

	cmd.MarkFlagRequired("url")
	rootCmd.AddCommand(cmd)
}

func initSSLCmd() {
	var checkWeak, checkProtocols, fullChain bool

	cmd := &cobra.Command{
		Use:   "ssl",
		Short: "SSL certificate inspection",
		Run: func(cmd *cobra.Command, args []string) {
			config := modules.SSLConfig{
				Domain:       domain,
				Timeout:      timeout,
				CheckWeak:    checkWeak,
				CheckProtocols: checkProtocols,
				FullChain:    fullChain,
				OutputFile:   outputFile,
			}

			info, err := modules.GetSSLInfo(config)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				return
			}

			modules.PrintCertInfo(*info, verbose)
		},
	}

	cmd.Flags().StringVarP(&domain, "domain", "d", "", "Domain to check (required)")
	cmd.Flags().BoolVarP(&checkWeak, "weak", "w", false, "Check for weak cipher suites")
	cmd.Flags().BoolVarP(&checkProtocols, "protocols", "p", false, "Check supported SSL/TLS protocols")
	cmd.Flags().BoolVarP(&fullChain, "full-chain", "f", false, "Show full certificate chain")

	cmd.MarkFlagRequired("domain")
	rootCmd.AddCommand(cmd)
}
