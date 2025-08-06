// modules/whois.go
package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/likexian/whois"
	whoisparser "github.com/likexian/whois-parser"
)

type WhoisResult struct {
	Domain        string            `json:"domain"`
	Registered    bool              `json:"registered"`
	CreatedDate   string            `json:"created_date,omitempty"`
	UpdatedDate   string            `json:"updated_date,omitempty"`
	ExpiresDate   string            `json:"expires_date,omitempty"`
	Registrar     string            `json:"registrar,omitempty"`
	Registrant    ContactInfo       `json:"registrant,omitempty"`
	Admin         ContactInfo       `json:"admin,omitempty"`
	Tech          ContactInfo       `json:"tech,omitempty"`
	NameServers   []string          `json:"name_servers,omitempty"`
	Status        []string          `json:"status,omitempty"`
	DNSSEC        string            `json:"dnssec,omitempty"`
	RawResponse   string            `json:"raw_response,omitempty"`
	ThreatScore   float64           `json:"threat_score,omitempty"`
	Historical    []WhoisHistorical `json:"historical,omitempty"`
	LastUpdated   time.Time         `json:"last_updated"`
}

type ContactInfo struct {
	Name         string `json:"name,omitempty"`
	Organization string `json:"organization,omitempty"`
	Street       string `json:"street,omitempty"`
	City         string `json:"city,omitempty"`
	State        string `json:"state,omitempty"`
	PostalCode   string `json:"postal_code,omitempty"`
	Country      string `json:"country,omitempty"`
	Phone        string `json:"phone,omitempty"`
	Fax          string `json:"fax,omitempty"`
	Email        string `json:"email,omitempty"`
}

type WhoisHistorical struct {
	Date        time.Time `json:"date"`
	Registrar   string    `json:"registrar,omitempty"`
	Nameservers []string  `json:"nameservers,omitempty"`
	IPAddresses []string  `json:"ip_addresses,omitempty"`
}

type WhoisConfig struct {
	Domain      string
	Timeout     time.Duration
	Raw         bool
	Historical  bool
	CheckThreat bool
	OutputFile  string
	Verbose     bool
	Threads     int
	RateLimit   int
}

func WhoisLookup(config WhoisConfig) (*WhoisResult, error) {
	// Validate domain
	if !strings.Contains(config.Domain, ".") {
		return nil, fmt.Errorf("invalid domain format")
	}

	// Set default timeout
	if config.Timeout == 0 {
		config.Timeout = 10 * time.Second
	}

	// Prepare result
	result := &WhoisResult{
		Domain:      config.Domain,
		LastUpdated: time.Now(),
	}

	// Perform WHOIS lookup
	client := whois.NewClient()
	client.SetTimeout(config.Timeout)

	rawResponse, err := client.Whois(config.Domain)
	if err != nil {
		return nil, fmt.Errorf("whois lookup failed: %v", err)
	}

	result.RawResponse = rawResponse

	// Parse the response if not in raw mode
	if !config.Raw {
		parsed, err := whoisparser.Parse(rawResponse)
		if err == nil {
			result.Registered = true
			result.CreatedDate = parsed.Domain.CreatedDate
			result.UpdatedDate = parsed.Domain.UpdatedDate
			result.ExpiresDate = parsed.Domain.ExpirationDate
			result.Registrar = parsed.Registrar.Name
			result.DNSSEC = parsed.Domain.DNSSec

			// Process contacts
			if parsed.Registrant != nil {
				result.Registrant = parseContact(parsed.Registrant)
			}
			if parsed.Administrative != nil {
				result.Admin = parseContact(parsed.Administrative)
			}
			if parsed.Technical != nil {
				result.Tech = parseContact(parsed.Technical)
			}

			// Process name servers
			for _, ns := range parsed.Domain.NameServers {
				if ns != "" {
					result.NameServers = append(result.NameServers, ns)
				}
			}

			// Process status
			for _, status := range parsed.Domain.Status {
				if status != "" {
					result.Status = append(result.Status, status)
				}
			}
		} else {
			// Fallback to simple parsing if full parse fails
			result = simpleWhoisParse(rawResponse, config.Domain)
		}
	}

	// Additional checks
	if config.CheckThreat {
		result.ThreatScore = checkDomainThreat(config.Domain)
	}

	if config.Historical {
		result.Historical = getHistoricalWhois(config.Domain)
	}

	// Save results if output file specified
	if config.OutputFile != "" {
		if err := saveWhoisResults(result, config.OutputFile); err != nil {
			return result, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return result, nil
}

func parseContact(contact *whoisparser.Contact) ContactInfo {
	return ContactInfo{
		Name:         contact.Name,
		Organization: contact.Organization,
		Street:       strings.Join(contact.Street, ", "),
		City:         contact.City,
		State:        contact.Province,
		PostalCode:   contact.PostalCode,
		Country:      contact.Country,
		Phone:        contact.Phone,
		Fax:          contact.Fax,
		Email:        contact.Email,
	}
}

func simpleWhoisParse(raw, domain string) *WhoisResult {
	result := &WhoisResult{
		Domain: domain,
	}

	// Common patterns for simple parsing
	patterns := map[string]*regexp.Regexp{
		"created_date":   regexp.MustCompile(`(?i)(Creation Date|Created On|Registered on)\s*:\s*(.+)`),
		"updated_date":   regexp.MustCompile(`(?i)(Updated Date|Last Updated)\s*:\s*(.+)`),
		"expires_date":   regexp.MustCompile(`(?i)(Expiration Date|Registry Expiry Date|Expires on)\s*:\s*(.+)`),
		"registrar":      regexp.MustCompile(`(?i)(Registrar|Sponsoring Registrar)\s*:\s*(.+)`),
		"registrant_org": regexp.MustCompile(`(?i)(Registrant Organization|Organization)\s*:\s*(.+)`),
		"name_server":    regexp.MustCompile(`(?i)(Name Server|nserver)\s*:\s*(.+)`),
		"status":         regexp.MustCompile(`(?i)(Domain Status)\s*:\s*(.+)`),
	}

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		for key, re := range patterns {
			if matches := re.FindStringSubmatch(line); len(matches) > 2 {
				value := strings.TrimSpace(matches[2])
				switch key {
				case "created_date":
					result.CreatedDate = value
				case "updated_date":
					result.UpdatedDate = value
				case "expires_date":
					result.ExpiresDate = value
				case "registrar":
					result.Registrar = value
				case "registrant_org":
					result.Registrant.Organization = value
				case "name_server":
					result.NameServers = append(result.NameServers, value)
				case "status":
					result.Status = append(result.Status, value)
				}
			}
		}
	}

	if result.CreatedDate != "" || result.Registrar != "" {
		result.Registered = true
	}

	return result
}

func checkDomainThreat(domain string) float64 {
	// Implement threat checking using services like VirusTotal or AbuseIPDB
	// This is a placeholder - in a real implementation you would call an API
	return 0.0
}

func getHistoricalWhois(domain string) []WhoisHistorical {
	// Implement historical WHOIS lookup using services like WhoisHistory or SecurityTrails
	// This is a placeholder - in a real implementation you would call an API
	return nil
}

func saveWhoisResults(result *WhoisResult, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func PrintWhoisResult(result *WhoisResult, verbose bool) {
	header := color.New(color.FgCyan, color.Bold)
	label := color.New(color.FgYellow)
	value := color.New(color.FgGreen)
	warning := color.New(color.FgRed)

	header.Println("\nWHOIS Lookup Results")
	header.Println("===================")

	label.Printf("Domain: ")
	value.Println(result.Domain)

	if !result.Registered {
		warning.Println("Domain is not registered")
		return
	}

	if result.CreatedDate != "" {
		label.Printf("Created Date: ")
		value.Println(result.CreatedDate)
	}

	if result.UpdatedDate != "" {
		label.Printf("Updated Date: ")
		value.Println(result.UpdatedDate)
	}

	if result.ExpiresDate != "" {
		label.Printf("Expires Date: ")
		value.Println(result.ExpiresDate)
	}

	if result.Registrar != "" {
		label.Printf("Registrar: ")
		value.Println(result.Registrar)
	}

	if verbose {
		printContact("Registrant", result.Registrant)
		printContact("Admin", result.Admin)
		printContact("Technical", result.Tech)

		if len(result.NameServers) > 0 {
			label.Println("\nName Servers:")
			for _, ns := range result.NameServers {
				value.Printf("  %s\n", ns)
			}
		}

		if len(result.Status) > 0 {
			label.Println("\nDomain Status:")
			for _, status := range result.Status {
				value.Printf("  %s\n", status)
			}
		}

		if result.DNSSEC != "" {
			label.Printf("\nDNSSEC: ")
			value.Println(result.DNSSEC)
		}

		if result.ThreatScore > 0 {
			label.Printf("\nThreat Score: ")
			if result.ThreatScore > 7 {
				warning.Printf("%.2f (High Risk)\n", result.ThreatScore)
			} else if result.ThreatScore > 3 {
				value.Printf("%.2f (Medium Risk)\n", result.ThreatScore)
			} else {
				value.Printf("%.2f (Low Risk)\n", result.ThreatScore)
			}
		}

		if len(result.Historical) > 0 {
			label.Println("\nHistorical Records:")
			for _, hist := range result.Historical {
				value.Printf("  %s - %s\n", hist.Date.Format("2006-01-02"), hist.Registrar)
				if len(hist.Nameservers) > 0 {
					label.Printf("    Name Servers: ")
					value.Println(strings.Join(hist.Nameservers, ", "))
				}
			}
		}
	}
}

func printContact(role string, contact ContactInfo) {
	if contact.Organization != "" || contact.Name != "" {
		label := color.New(color.FgYellow)
		value := color.New(color.FgGreen)

		label.Printf("\n%s Contact:\n", role)
		if contact.Name != "" {
			label.Printf("  Name: ")
			value.Println(contact.Name)
		}
		if contact.Organization != "" {
			label.Printf("  Organization: ")
			value.Println(contact.Organization)
		}
		if contact.Email != "" {
			label.Printf("  Email: ")
			value.Println(contact.Email)
		}
		if contact.Phone != "" {
			label.Printf("  Phone: ")
			value.Println(contact.Phone)
		}
		if contact.Street != "" {
			label.Printf("  Address: ")
			value.Printf("%s, %s, %s %s, %s\n",
				contact.Street,
				contact.City,
				contact.State,
				contact.PostalCode,
				contact.Country)
		}
	}
}
