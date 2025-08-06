// modules/ports.go
package modules

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"github.com/Ullaakut/nmap/v3"
)

type PortScanResult struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Service  string `json:"service,omitempty"`
	Version  string `json:"version,omitempty"`
	Banner   string `json:"banner,omitempty"`
}

type PortScanConfig struct {
	Target        string
	Ports         string
	Timeout       time.Duration
	Threads       int
	SkipPing      bool
	ServiceScan   bool
	VersionScan   bool
	OSDetection   bool
	DefaultScript bool
	UDPScan       bool
	OutputFile    string
	RateLimit     int
	BannerTimeout time.Duration
}

func PortScan(config PortScanConfig) ([]PortScanResult, error) {
	// Validate target
	if _, _, err := net.SplitHostPort(config.Target + ":80"); err != nil && !strings.Contains(err.Error(), "missing port") {
		return nil, fmt.Errorf("invalid target: %v", err)
	}

	// Parse port ranges
	portRanges, err := parsePortRanges(config.Ports)
	if err != nil {
		return nil, fmt.Errorf("invalid port specification: %v", err)
	}

	// Use Nmap for advanced scanning
	if config.ServiceScan || config.VersionScan || config.OSDetection || config.UDPScan {
		return advancedPortScan(config, portRanges)
	}

	// Basic concurrent TCP scan
	return basicPortScan(config, portRanges)
}

func basicPortScan(config PortScanConfig, portRanges []string) ([]PortScanResult, error) {
	var results []PortScanResult
	var mutex sync.Mutex
	var wg sync.WaitGroup

	ports := expandPortRanges(portRanges)
	semaphore := make(chan struct{}, config.Threads)
	rateLimiter := time.Tick(time.Second / time.Duration(config.RateLimit))

	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			<-rateLimiter
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			result := scanPort(config, p)
			if result.State == "open" || result.State == "filtered" {
				mutex.Lock()
				results = append(results, result)
				mutex.Unlock()
			}
		}(port)
	}

	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results, nil
}

func advancedPortScan(config PortScanConfig, portRanges []string) ([]PortScanResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), config.Timeout)
	defer cancel()

	// Configure Nmap scanner
	scanner, err := nmap.NewScanner(
		nmap.WithTargets(config.Target),
		nmap.WithPorts(strings.Join(portRanges, ",")),
		nmap.WithContext(ctx),
		nmap.WithTimingTemplate(nmap.TimingAggressive),
		nmap.WithSkipHostDiscovery(config.SkipPing),
		nmap.WithServiceInfo(config.ServiceScan),
		nmap.WithVersionDetection(config.VersionScan),
		nmap.WithOSDetection(config.OSDetection),
		nmap.WithDefaultScript(config.DefaultScript),
		nmap.WithUDPScan(config.UDPScan),
		nmap.WithVerbosity(2),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create scanner: %v", err)
	}

	result, warnings, err := scanner.Run()
	if err != nil {
		return nil, fmt.Errorf("scan failed: %v", err)
	}
	if len(warnings) > 0 {
		fmt.Printf("Nmap warnings: %v\n", warnings)
	}

	var scanResults []PortScanResult
	for _, host := range result.Hosts {
		for _, port := range host.Ports {
			scanResults = append(scanResults, PortScanResult{
				Port:     int(port.ID),
				Protocol: port.Protocol,
				State:    string(port.State.State),
				Service:  port.Service.Name,
				Version:  port.Service.Product + " " + port.Service.Version,
				Banner:   port.Service.ExtraInfo,
			})
		}
	}

	return scanResults, nil
}

func scanPort(config PortScanConfig, port int) PortScanResult {
	target := net.JoinHostPort(config.Target, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", target, config.Timeout)
	
	result := PortScanResult{
		Port:     port,
		Protocol: "tcp",
	}

	if err != nil {
		if strings.Contains(err.Error(), "too many open files") {
			time.Sleep(config.Timeout)
			return scanPort(config, port)
		}
		result.State = "closed"
		return result
	}
	defer conn.Close()

	result.State = "open"

	// Try to grab banner if port is open
	if config.BannerTimeout > 0 {
		conn.SetReadDeadline(time.Now().Add(config.BannerTimeout))
		buffer := make([]byte, 1024)
		n, _ := conn.Read(buffer)
		if n > 0 {
			result.Banner = string(buffer[:n])
		}
	}

	return result
}

func parsePortRanges(portSpec string) ([]string, error) {
	if portSpec == "" {
		return []string{"1-1000"}, nil
	}

	var ranges []string
	parts := strings.Split(portSpec, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			ports := strings.Split(part, "-")
			if len(ports) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}

			start, err := strconv.Atoi(ports[0])
			if err != nil {
				return nil, fmt.Errorf("invalid port number: %s", ports[0])
			}

			end, err := strconv.Atoi(ports[1])
			if err != nil {
				return nil, fmt.Errorf("invalid port number: %s", ports[1])
			}

			if start > end {
				return nil, fmt.Errorf("invalid range: start > end")
			}

			ranges = append(ranges, part)
		} else {
			_, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port number: %s", part)
			}
			ranges = append(ranges, part)
		}
	}

	return ranges, nil
}

func expandPortRanges(ranges []string) []int {
	var ports []int

	for _, r := range ranges {
		if strings.Contains(r, "-") {
			parts := strings.Split(r, "-")
			start, _ := strconv.Atoi(parts[0])
			end, _ := strconv.Atoi(parts[1])

			for i := start; i <= end; i++ {
				ports = append(ports, i)
			}
		} else {
			port, _ := strconv.Atoi(r)
			ports = append(ports, port)
		}
	}

	return ports
}

func PrintPortResults(results []PortScanResult, verbose bool) {
	openColor := color.New(color.FgGreen)
	closedColor := color.New(color.FgRed)
	filteredColor := color.New(color.FgYellow)

	for _, result := range results {
		switch result.State {
		case "open":
			openColor.Printf("PORT %d/%s %-7s", result.Port, result.Protocol, result.State)
			if verbose || result.Service != "" {
				fmt.Printf(" %-15s", result.Service)
			}
			if verbose || result.Version != "" {
				fmt.Printf(" %s", result.Version)
			}
			if verbose && result.Banner != "" {
				fmt.Printf("\n  Banner: %s", strings.TrimSpace(result.Banner))
			}
			fmt.Println()
		case "filtered":
			filteredColor.Printf("PORT %d/%s %s\n", result.Port, result.Protocol, result.State)
		case "closed":
			if verbose {
				closedColor.Printf("PORT %d/%s %s\n", result.Port, result.Protocol, result.State)
			}
		}
	}
}
