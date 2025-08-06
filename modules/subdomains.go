// modules/subdomains.go
package modules

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

type SubdomainResult struct {
	Subdomain string   `json:"subdomain"`
	IPs       []string `json:"ips,omitempty"`
	Source    string   `json:"source,omitempty"`
	Status    string   `json:"status,omitempty"`
}

type SubdomainConfig struct {
	Domain      string
	Wordlist    string
	Threads     int
	Timeout     time.Duration
	UseAPI      bool
	UseBrute    bool
	UsePermute  bool
	OutputFile  string
	RateLimit   int
	Verify      bool
	ConcurrentResolver int
}

var (
	subdomainAPIs = []struct {
		name string
		url  string
	}{
		{"VirusTotal", "https://www.virustotal.com/api/v3/domains/%s/subdomains"},
		{"Crt.sh", "https://crt.sh/?q=%%25.%s&output=json"},
		{"SecurityTrails", "https://api.securitytrails.com/v1/domain/%s/subdomains"},
		{"AlienVault", "https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns"},
	}
)

func FindSubdomains(config SubdomainConfig) ([]SubdomainResult, error) {
	var results []SubdomainResult
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// Validate domain
	if !strings.Contains(config.Domain, ".") {
		return nil, fmt.Errorf("invalid domain format")
	}

	// Channel for subdomains
	subdomainChan := make(chan string, 100)
	resultChan := make(chan SubdomainResult, 100)

	// Start workers
	for i := 0; i < config.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for subdomain := range subdomainChan {
				if config.Verify {
					ips, err := resolveSubdomain(subdomain, config.Timeout)
					if err == nil && len(ips) > 0 {
						resultChan <- SubdomainResult{
							Subdomain: subdomain,
							IPs:       ips,
							Status:    "valid",
						}
					}
				} else {
					resultChan <- SubdomainResult{
						Subdomain: subdomain,
						Status:    "unverified",
					}
				}
			}
		}()
	}

	// Collect results
	go func() {
		for result := range resultChan {
			mutex.Lock()
			results = append(results, result)
			mutex.Unlock()
		}
	}()

	// API-based discovery
	if config.UseAPI {
		wg.Add(1)
		go func() {
			defer wg.Done()
			apiResults := querySubdomainAPIs(config.Domain)
			for _, res := range apiResults {
				subdomainChan <- res.Subdomain
			}
		}()
	}

	// Brute-force discovery
	if config.UseBrute && config.Wordlist != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bruteResults := bruteForceSubdomains(config.Domain, config.Wordlist, config.Threads)
			for _, res := range bruteResults {
				subdomainChan <- res.Subdomain
			}
		}()
	}

	// Permutation discovery
	if config.UsePermute {
		wg.Add(1)
		go func() {
			defer wg.Done()
			permResults := permuteSubdomains(config.Domain)
			for _, res := range permResults {
				subdomainChan <- res.Subdomain
			}
		}()
	}

	// Wait for all producers to finish
	wg.Wait()
	close(subdomainChan)

	// Wait for all workers to finish
	wg.Wait()
	close(resultChan)

	// Remove duplicates
	results = removeDuplicateSubdomains(results)

	// Save results if output file specified
	if config.OutputFile != "" {
		if err := saveSubdomainResults(results, config.OutputFile); err != nil {
			return results, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return results, nil
}

func querySubdomainAPIs(domain string) []SubdomainResult {
	var results []SubdomainResult
	var wg sync.WaitGroup
	var mutex sync.Mutex

	for _, api := range subdomainAPIs {
		wg.Add(1)
		go func(api struct { name string; url string }) {
			defer wg.Done()
			apiResults := queryAPI(domain, api.name, api.url)
			mutex.Lock()
			results = append(results, apiResults...)
			mutex.Unlock()
		}(api)
	}

	wg.Wait()
	return results
}

func queryAPI(domain, apiName, apiURL string) []SubdomainResult {
	url := fmt.Sprintf(apiURL, domain)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil
	}

	// Add API keys if available
	if apiName == "VirusTotal" && os.Getenv("VT_API_KEY") != "" {
		req.Header.Add("x-apikey", os.Getenv("VT_API_KEY"))
	}
	if apiName == "SecurityTrails" && os.Getenv("SECURITYTRAILS_API_KEY") != "" {
		req.Header.Add("APIKEY", os.Getenv("SECURITYTRAILS_API_KEY"))
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	var results []SubdomainResult
	switch apiName {
	case "Crt.sh":
		var certs []struct {
			NameValue string `json:"name_value"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&certs); err == nil {
			for _, cert := range certs {
				for _, name := range strings.Split(cert.NameValue, "\n") {
					if strings.Contains(name, domain) {
						results = append(results, SubdomainResult{
							Subdomain: strings.TrimSpace(name),
							Source:    apiName,
						})
					}
				}
			}
		}
	case "VirusTotal":
		var data struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&data); err == nil {
			for _, item := range data.Data {
				if strings.Contains(item.ID, domain) {
					results = append(results, SubdomainResult{
						Subdomain: item.ID,
						Source:    apiName,
					})
				}
			}
		}
	// Other API parsers would go here
	}

	return results
}

func bruteForceSubdomains(domain, wordlist string, threads int) []SubdomainResult {
	file, err := os.Open(wordlist)
	if err != nil {
		return nil
	}
	defer file.Close()

	var results []SubdomainResult
	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		sub := strings.TrimSpace(scanner.Text())
		if sub != "" {
			results = append(results, SubdomainResult{
				Subdomain: fmt.Sprintf("%s.%s", sub, domain),
				Source:    "bruteforce",
			})
		}
	}

	return results
}

func permuteSubdomains(domain string) []SubdomainResult {
	commonPermutations := []string{
		"www", "mail", "webmail", "ftp", "admin", "test", "dev", "staging",
		"api", "m", "mobile", "app", "beta", "secure", "portal", "cpanel",
	}

	var results []SubdomainResult
	for _, perm := range commonPermutations {
		results = append(results, SubdomainResult{
			Subdomain: fmt.Sprintf("%s.%s", perm, domain),
			Source:    "permutation",
		})
	}

	return results
}

func resolveSubdomain(subdomain string, timeout time.Duration) ([]string, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ips, err := resolver.LookupHost(ctx, subdomain)
	if err != nil {
		return nil, err
	}

	return ips, nil
}

func removeDuplicateSubdomains(results []SubdomainResult) []SubdomainResult {
	seen := make(map[string]bool)
	var unique []SubdomainResult

	for _, result := range results {
		if !seen[result.Subdomain] {
			seen[result.Subdomain] = true
			unique = append(unique, result)
		}
	}

	return unique
}

func saveSubdomainResults(results []SubdomainResult, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(results)
}

func PrintSubdomainResults(results []SubdomainResult, showAll bool) {
	header := color.New(color.FgCyan, color.Bold)
	subdomainColor := color.New(color.FgGreen)
	ipColor := color.New(color.FgYellow)
	sourceColor := color.New(color.FgMagenta)

	header.Printf("\nSubdomain Discovery Results\n")
	header.Printf("==========================\n\n")

	for _, result := range results {
		subdomainColor.Printf("%s\n", result.Subdomain)
		if len(result.IPs) > 0 {
			ipColor.Printf("  IPs: %s\n", strings.Join(result.IPs, ", "))
		}
		if showAll && result.Source != "" {
			sourceColor.Printf("  Source: %s\n", result.Source)
		}
		if showAll && result.Status != "" {
			fmt.Printf("  Status: %s\n", result.Status)
		}
		fmt.Println()
	}

	header.Printf("\nFound %d unique subdomains\n", len(results))
}
