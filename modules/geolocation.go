// modules/geolocation.go
package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/oschwald/geoip2-golang"
)

type GeoLocation struct {
	IP            string    `json:"ip"`
	Valid         bool      `json:"valid"`
	Country       string    `json:"country,omitempty"`
	CountryCode   string    `json:"country_code,omitempty"`
	Continent     string    `json:"continent,omitempty"`
	Region        string    `json:"region,omitempty"`
	City          string    `json:"city,omitempty"`
	PostalCode    string    `json:"postal_code,omitempty"`
	Latitude      float64   `json:"latitude,omitempty"`
	Longitude     float64   `json:"longitude,omitempty"`
	Timezone      string    `json:"timezone,omitempty"`
	ISP           string    `json:"isp,omitempty"`
	Organization  string    `json:"organization,omitempty"`
	ASNumber      string    `json:"as_number,omitempty"`
	ASName        string    `json:"as_name,omitempty"`
	ReverseDNS    string    `json:"reverse_dns,omitempty"`
	ThreatScore   float64   `json:"threat_score,omitempty"`
	IsProxy       bool      `json:"is_proxy,omitempty"`
	IsTorExit     bool      `json:"is_tor_exit,omitempty"`
	IsCloud       bool      `json:"is_cloud,omitempty"`
	LastUpdated   time.Time `json:"last_updated,omitempty"`
	MapURL        string    `json:"map_url,omitempty"`
}

type GeoConfig struct {
	IPs         []string
	Timeout     time.Duration
	MaxRetries  int
	GeoIP2DB    string
	OutputFile  string
	Verbose     bool
	Threads     int
	RateLimit   int
	CheckThreat bool
	CheckProxy  bool
}

var (
	geoAPIs = []struct {
		name   string
		url    string
		apiKey string
	}{
		{"IP-API", "http://ip-api.com/json/%s?fields=66846719", ""},
		{"IPAPI", "https://ipapi.co/%s/json/", ""},
		{"IPWhois", "https://ipwhois.app/json/%s", ""},
		{"IPGeolocation", "https://api.ipgeolocation.io/ipgeo?apiKey=%s&ip=%s", os.Getenv("IPGEOLOCATION_API_KEY")},
	}

	cloudProviders = []string{
		"amazonaws.com",
		"googlecloud.com",
		"azure.com",
		"cloudflare.com",
		"digitalocean.com",
		"linode.com",
		"heroku.com",
	}
)

func LocateIPs(config GeoConfig) ([]GeoLocation, error) {
	var results []GeoLocation
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Set defaults
	if config.Timeout == 0 {
		config.Timeout = 5 * time.Second
	}
	if config.Threads == 0 {
		config.Threads = 10
	}

	// Create work channels
	ipChan := make(chan string, config.Threads)
	resultChan := make(chan GeoLocation, len(config.IPs))
	rateLimiter := time.Tick(time.Second / time.Duration(config.RateLimit))

	// Start worker pool
	for i := 0; i < config.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range ipChan {
				<-rateLimiter
				loc, err := locateSingleIP(ip, config)
				if err != nil && config.Verbose {
					fmt.Printf("Error locating %s: %v\n", ip, err)
				}
				if loc != nil {
					resultChan <- *loc
				}
			}
		}()
	}

	// Feed IPs to workers
	go func() {
		for _, ip := range config.IPs {
			ipChan <- ip
		}
		close(ipChan)
	}()

	// Collect results
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// Process results
	for loc := range resultChan {
		mu.Lock()
		results = append(results, loc)
		mu.Unlock()
	}

	// Save results if output file specified
	if config.OutputFile != "" {
		if err := saveGeoResults(results, config.OutputFile); err != nil {
			return results, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return results, nil
}

func locateSingleIP(ip string, config GeoConfig) (*GeoLocation, error) {
	// Validate IP
	netIP := net.ParseIP(ip)
	if netIP == nil {
		return &GeoLocation{IP: ip, Valid: false}, nil
	}

	loc := &GeoLocation{
		IP:    ip,
		Valid: true,
	}

	// Try local GeoIP2 database first
	if config.GeoIP2DB != "" {
		db, err := geoip2.Open(config.GeoIP2DB)
		if err == nil {
			defer db.Close()
			if record, err := db.City(netIP); err == nil {
				loc.Country = record.Country.Names["en"]
				loc.CountryCode = record.Country.IsoCode
				loc.Continent = record.Continent.Names["en"]
				loc.City = record.City.Names["en"]
				loc.PostalCode = record.Postal.Code
				loc.Latitude = record.Location.Latitude
				loc.Longitude = record.Location.Longitude
				loc.Timezone = record.Location.TimeZone
			}
		}
	}

	// Enhance with API data
	if config.GeoIP2DB == "" || loc.City == "" {
		for i := 0; i < config.MaxRetries; i++ {
			for _, api := range geoAPIs {
				if api.apiKey != "" && api.apiKey == "" {
					continue // Skip APIs that require keys but aren't configured
				}

				apiURL := fmt.Sprintf(api.url, api.apiKey, ip)
				if resp, err := queryGeoAPI(apiURL, config.Timeout); err == nil {
					enhanceFromAPI(loc, resp, api.name)
					break
				}
			}
			if loc.Country != "" {
				break
			}
			time.Sleep(1 * time.Second)
		}
	}

	// Additional checks
	if config.CheckProxy {
		loc.IsProxy = checkIfProxy(ip, config.Timeout)
	}

	if config.CheckThreat {
		loc.ThreatScore = getThreatScore(ip, config.Timeout)
	}

	// Reverse DNS lookup
	names, err := net.LookupAddr(ip)
	if err == nil && len(names) > 0 {
		loc.ReverseDNS = strings.TrimSuffix(names[0], ".")
		loc.IsCloud = isCloudProvider(loc.ReverseDNS)
	}

	// Check for Tor exit node
	loc.IsTorExit = isTorExitNode(ip)

	// Generate map URL
	if loc.Latitude != 0 && loc.Longitude != 0 {
		loc.MapURL = fmt.Sprintf("https://www.google.com/maps/place/%f,%f", loc.Latitude, loc.Longitude)
	}

	loc.LastUpdated = time.Now()

	return loc, nil
}

func queryGeoAPI(url string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API returned status %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

func enhanceFromAPI(loc *GeoLocation, data []byte, apiName string) {
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		return
	}

	switch apiName {
	case "IP-API":
		if country, ok := result["country"].(string); ok {
			loc.Country = country
		}
		if countryCode, ok := result["countryCode"].(string); ok {
			loc.CountryCode = countryCode
		}
		if city, ok := result["city"].(string); ok {
			loc.City = city
		}
		if isp, ok := result["isp"].(string); ok {
			loc.ISP = isp
		}
		if org, ok := result["org"].(string); ok {
			loc.Organization = org
		}
		if as, ok := result["as"].(string); ok {
			parts := strings.Split(as, " ")
			if len(parts) > 0 {
				loc.ASNumber = parts[0]
			}
			if len(parts) > 1 {
				loc.ASName = strings.Join(parts[1:], " ")
			}
		}
		if lat, ok := result["lat"].(float64); ok {
			loc.Latitude = lat
		}
		if lon, ok := result["lon"].(float64); ok {
			loc.Longitude = lon
		}
		if timezone, ok := result["timezone"].(string); ok {
			loc.Timezone = timezone
		}
	// Other API parsers...
	}
}

func isCloudProvider(hostname string) bool {
	for _, provider := range cloudProviders {
		if strings.Contains(hostname, provider) {
			return true
		}
	}
	return false
}

func isTorExitNode(ip string) bool {
	// In a real implementation, you would check against a Tor exit node list
	return false
}

func checkIfProxy(ip string, timeout time.Duration) bool {
	// Implement proxy check using services like Shodan or abuseipdb
	return false
}

func getThreatScore(ip string, timeout time.Duration) float64 {
	// Implement threat score check using services like VirusTotal or AlienVault
	return 0.0
}

func saveGeoResults(results []GeoLocation, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(results)
}

func PrintGeoResults(results []GeoLocation, verbose bool) {
	header := color.New(color.FgCyan, color.Bold)
	ipColor := color.New(color.FgGreen)
	label := color.New(color.FgYellow)
	value := color.New(color.FgWhite)
	warning := color.New(color.FgRed)

	header.Println("\nIP Geolocation Results")
	header.Println("======================")

	for _, loc := range results {
		ipColor.Printf("\n%s\n", loc.IP)
		if !loc.Valid {
			warning.Println("  Invalid IP address")
			continue
		}

		if loc.Country != "" {
			label.Printf("  Location: ")
			value.Printf("%s, %s (%s)\n", loc.City, loc.Country, loc.CountryCode)
		}

		if loc.ISP != "" {
			label.Printf("  ISP: ")
			value.Println(loc.ISP)
		}

		if loc.Organization != "" {
			label.Printf("  Organization: ")
			value.Println(loc.Organization)
		}

		if loc.Latitude != 0 && loc.Longitude != 0 {
			label.Printf("  Coordinates: ")
			value.Printf("%f, %f\n", loc.Latitude, loc.Longitude)
		}

		if verbose {
			if loc.ReverseDNS != "" {
				label.Printf("  Reverse DNS: ")
				value.Println(loc.ReverseDNS)
			}

			if loc.ASNumber != "" {
				label.Printf("  ASN: ")
				value.Printf("%s (%s)\n", loc.ASNumber, loc.ASName)
			}

			if loc.IsProxy {
				warning.Println("  [PROXY DETECTED]")
			}

			if loc.IsTorExit {
				warning.Println("  [TOR EXIT NODE]")
			}

			if loc.ThreatScore > 0 {
				label.Printf("  Threat Score: ")
				if loc.ThreatScore > 7 {
					warning.Printf("%.2f (High Risk)\n", loc.ThreatScore)
				} else if loc.ThreatScore > 3 {
					value.Printf("%.2f (Medium Risk)\n", loc.ThreatScore)
				} else {
					value.Printf("%.2f (Low Risk)\n", loc.ThreatScore)
				}
			}

			if loc.MapURL != "" {
				label.Printf("  Map: ")
				value.Println(loc.MapURL)
			}
		}
	}

	header.Printf("\nFound %d IP locations\n", len(results))
}
