// modules/dns_resolver.go
package modules

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/miekg/dns"
)

type DNSRecord struct {
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     uint32   `json:"ttl,omitempty"`
}

type DNSResult struct {
	Domain    string              `json:"domain"`
	Addresses []string            `json:"addresses,omitempty"`
	Records   map[string]DNSRecord `json:"records,omitempty"`
	Resolvers []string            `json:"resolvers,omitempty"`
}

type DNSConfig struct {
	Domain      string
	Types       []string
	Resolvers   []string
	Timeout     time.Duration
	Concurrency int
	ShowAll     bool
	OutputFile  string
	RateLimit   int
}

var (
	dnsTypes = map[string]uint16{
		"A":     dns.TypeA,
		"AAAA":  dns.TypeAAAA,
		"MX":    dns.TypeMX,
		"CNAME": dns.TypeCNAME,
		"TXT":   dns.TypeTXT,
		"NS":    dns.TypeNS,
		"SOA":   dns.TypeSOA,
		"PTR":   dns.TypePTR,
		"SRV":   dns.TypeSRV,
		"DNSKEY": dns.TypeDNSKEY,
		"DS":    dns.TypeDS,
		"RRSIG": dns.TypeRRSIG,
	}
)

func DNSResolve(config DNSConfig) (*DNSResult, error) {
	// Validate domain
	if !strings.Contains(config.Domain, ".") {
		return nil, fmt.Errorf("invalid domain format")
	}

	// Set default DNS types if none specified
	if len(config.Types) == 0 {
		config.Types = []string{"A", "AAAA", "MX", "CNAME", "TXT", "NS"}
	}

	// Set default resolvers if none specified
	if len(config.Resolvers) == 0 {
		config.Resolvers = getSystemResolvers()
		if len(config.Resolvers) == 0 {
			config.Resolvers = []string{"8.8.8.8:53", "1.1.1.1:53"}
		}
	}

	// Normalize domain (remove protocol and path if any)
	config.Domain = normalizeDomain(config.Domain)

	result := &DNSResult{
		Domain:    config.Domain,
		Records:   make(map[string]DNSRecord),
		Resolvers: config.Resolvers,
	}

	var wg sync.WaitGroup
	var mutex sync.Mutex
	semaphore := make(chan struct{}, config.Concurrency)
	rateLimiter := time.Tick(time.Second / time.Duration(config.RateLimit))

	for _, recordType := range config.Types {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			<-rateLimiter
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			if dnsType, ok := dnsTypes[strings.ToUpper(t)]; ok {
				records, err := queryDNS(config.Domain, dnsType, config.Resolvers, config.Timeout)
				if err != nil && config.ShowAll {
					mutex.Lock()
					result.Records[t] = DNSRecord{
						Type:    t,
						Records: []string{"[ERROR] " + err.Error()},
					}
					mutex.Unlock()
					return
				}

				if len(records) > 0 {
					mutex.Lock()
					result.Records[t] = DNSRecord{
						Type:    t,
						Records: records,
					}
					
					// Extract IP addresses for A and AAAA records
					if t == "A" || t == "AAAA" {
						for _, addr := range records {
							if ip := net.ParseIP(addr); ip != nil {
								result.Addresses = append(result.Addresses, addr)
							}
						}
					}
					mutex.Unlock()
				}
			}
		}(recordType)
	}

	wg.Wait()
	return result, nil
}

func queryDNS(domain string, dnsType uint16, resolvers []string, timeout time.Duration) ([]string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dnsType)
	msg.RecursionDesired = true

	client := &dns.Client{Timeout: timeout}
	var lastErr error

	for _, resolver := range resolvers {
		response, _, err := client.Exchange(msg, resolver)
		if err != nil {
			lastErr = err
			continue
		}

		if response.Rcode != dns.RcodeSuccess {
			lastErr = fmt.Errorf("DNS error: %s", dns.RcodeToString[response.Rcode])
			continue
		}

		return parseDNSResponse(response, dnsType), nil
	}

	return nil, lastErr
}

func parseDNSResponse(msg *dns.Msg, dnsType uint16) []string {
	var results []string

	for _, answer := range msg.Answer {
		switch dnsType {
		case dns.TypeA:
			if a, ok := answer.(*dns.A); ok {
				results = append(results, a.A.String())
			}
		case dns.TypeAAAA:
			if aaaa, ok := answer.(*dns.AAAA); ok {
				results = append(results, aaaa.AAAA.String())
			}
		case dns.TypeMX:
			if mx, ok := answer.(*dns.MX); ok {
				results = append(results, fmt.Sprintf("%d %s", mx.Preference, mx.Mx))
			}
		case dns.TypeCNAME:
			if cname, ok := answer.(*dns.CNAME); ok {
				results = append(results, cname.Target)
			}
		case dns.TypeTXT:
			if txt, ok := answer.(*dns.TXT); ok {
				results = append(results, strings.Join(txt.Txt, " "))
			}
		case dns.TypeNS:
			if ns, ok := answer.(*dns.NS); ok {
				results = append(results, ns.Ns)
			}
		case dns.TypeSOA:
			if soa, ok := answer.(*dns.SOA); ok {
				results = append(results, fmt.Sprintf("%s %s %d %d %d %d %d", 
					soa.Ns, soa.Mbox, soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minttl))
			}
		case dns.TypePTR:
			if ptr, ok := answer.(*dns.PTR); ok {
				results = append(results, ptr.Ptr)
			}
		case dns.TypeSRV:
			if srv, ok := answer.(*dns.SRV); ok {
				results = append(results, fmt.Sprintf("%d %d %d %s", 
					srv.Priority, srv.Weight, srv.Port, srv.Target))
			}
		}
	}

	return results
}

func getSystemResolvers() []string {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}

	var resolvers []string
	for _, server := range config.Servers {
		resolvers = append(resolvers, net.JoinHostPort(server, "53"))
	}
	return resolvers
}

func normalizeDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimPrefix(domain, "www.")
	domain = strings.Split(domain, "/")[0]
	return domain
}

func PrintDNSResults(result *DNSResult, showAll bool) {
	header := color.New(color.FgCyan, color.Bold)
	recordType := color.New(color.FgYellow)
	recordValue := color.New(color.FgGreen)

	header.Printf("\nDNS Results for %s\n", result.Domain)
	fmt.Printf("Resolvers: %s\n", strings.Join(result.Resolvers, ", "))

	if len(result.Addresses) > 0 {
		recordType.Println("\nIP Addresses:")
		for _, addr := range result.Addresses {
			recordValue.Printf("  %s\n", addr)
		}
	}

	for _, dnsType := range []string{"A", "AAAA", "NS", "MX", "CNAME", "TXT", "SOA", "PTR", "SRV"} {
		if record, ok := result.Records[dnsType]; ok {
			recordType.Printf("\n%s Records:\n", dnsType)
			for _, value := range record.Records {
				recordValue.Printf("  %s\n", value)
			}
		}
	}

	if showAll {
		for dnsType, record := range result.Records {
			found := false
			for _, commonType := range []string{"A", "AAAA", "NS", "MX", "CNAME", "TXT", "SOA", "PTR", "SRV"} {
				if dnsType == commonType {
					found = true
					break
				}
			}
			if !found {
				recordType.Printf("\n%s Records:\n", dnsType)
				for _, value := range record.Records {
					recordValue.Printf("  %s\n", value)
				}
			}
		}
	}
}
