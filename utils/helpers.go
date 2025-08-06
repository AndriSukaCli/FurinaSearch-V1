// utils/helpers.go
package utils

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

// ValidateURL checks and normalizes a URL string
func ValidateURL(rawURL string) (string, error) {
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %v", err)
	}

	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// ResolveDomain resolves a domain to its IP addresses
func ResolveDomain(domain string, timeout time.Duration) ([]string, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return resolver.LookupHost(ctx, domain)
}

// HTTPClient creates a configured HTTP client
func HTTPClient(timeout time.Duration, insecure bool, followRedirects bool) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure},
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: timeout,
		}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          100,
		IdleConnTimeout:       timeout,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}

	if !followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	return client
}

// ReadLinesFromFile reads lines from a file into a slice
func ReadLinesFromFile(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return lines, nil
}

// ConcurrentExecute runs tasks concurrently with rate limiting
func ConcurrentExecute(tasks []func(), threads int, rateLimit int) {
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, threads)
	rateLimiter := time.Tick(time.Second / time.Duration(rateLimit))

	for _, task := range tasks {
		wg.Add(1)
		go func(t func()) {
			defer wg.Done()
			semaphore <- struct{}{}
			if rateLimit > 0 {
				<-rateLimiter
			}
			t()
			<-semaphore
		}(task)
	}

	wg.Wait()
}

// SaveToJSON saves data to a JSON file with pretty printing
func SaveToJSON(data interface{}, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

// ExtractTitleFromHTML extracts the title tag content from HTML
func ExtractTitleFromHTML(html string) string {
	re := regexp.MustCompile(`(?i)<title>(.*?)</title>`)
	matches := re.FindStringSubmatch(html)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

// ParsePortRange parses port range strings like "80,443,8000-9000"
func ParsePortRange(portSpec string) ([]int, error) {
	var ports []int

	if portSpec == "" {
		return nil, fmt.Errorf("empty port specification")
	}

	ranges := strings.Split(portSpec, ",")
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if strings.Contains(r, "-") {
			parts := strings.Split(r, "-")
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", r)
			}

			start, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, fmt.Errorf("invalid port number: %s", parts[0])
			}

			end, err := strconv.Atoi(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid port number: %s", parts[1])
			}

			if start > end {
				return nil, fmt.Errorf("invalid range: %d > %d", start, end)
			}

			for i := start; i <= end; i++ {
				ports = append(ports, i)
			}
		} else {
			port, err := strconv.Atoi(r)
			if err != nil {
				return nil, fmt.Errorf("invalid port number: %s", r)
			}
			ports = append(ports, port)
		}
	}

	return ports, nil
}

// IsCloudProvider checks if a hostname belongs to a known cloud provider
func IsCloudProvider(hostname string) bool {
	cloudDomains := []string{
		"amazonaws.com",
		"googlecloud.com",
		"azure.com",
		"cloudflare.com",
		"digitalocean.com",
		"linode.com",
		"heroku.com",
	}

	for _, domain := range cloudDomains {
		if strings.Contains(hostname, domain) {
			return true
		}
	}
	return false
}

// ColorizeStatus returns a colored string based on HTTP status code
func ColorizeStatus(status int) string {
	statusStr := strconv.Itoa(status)
	switch {
	case status >= 200 && status < 300:
		return color.GreenString(statusStr)
	case status >= 300 && status < 400:
		return color.YellowString(statusStr)
	case status >= 400 && status < 500:
		return color.RedString(statusStr)
	case status >= 500:
		return color.MagentaString(statusStr)
	default:
		return statusStr
	}
}

// DownloadFile downloads a file from a URL to a local path
func DownloadFile(url string, filepath string, timeout time.Duration) error {
	client := HTTPClient(timeout, false, true)
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bad status: %s", resp.Status)
	}

	out, err := os.Create(filepath)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, resp.Body)
	return err
}

// TruncateString shortens a string with ellipsis if too long
func TruncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// ParseHeaders converts http.Header to a map[string]string
func ParseHeaders(headers http.Header) map[string]string {
	result := make(map[string]string)
	for k, v := range headers {
		result[k] = strings.Join(v, ", ")
	}
	return result
}

// GenerateUserAgent returns a random user agent string
func GenerateUserAgent() string {
	agents := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:89.0) Gecko/20100101 Firefox/89.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1",
	}

	return agents[time.Now().Unix()%int64(len(agents))]
}

// IsPrivateIP checks if an IP address is in private ranges
func IsPrivateIP(ip net.IP) bool {
	privateBlocks := []*net.IPNet{
		parseCIDR("10.0.0.0/8"),
		parseCIDR("172.16.0.0/12"),
		parseCIDR("192.168.0.0/16"),
		parseCIDR("fd00::/8"),
	}

	for _, block := range privateBlocks {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

func parseCIDR(cidr string) *net.IPNet {
	_, block, _ := net.ParseCIDR(cidr)
	return block
}

// PrintTable prints data in a formatted table
func PrintTable(headers []string, rows [][]string) {
	// Calculate column widths
	widths := make([]int, len(headers))
	for i, header := range headers {
		widths[i] = len(header)
	}

	for _, row := range rows {
		for i, cell := range row {
			if len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}

	// Print headers
	headerColor := color.New(color.FgCyan, color.Bold)
	for i, header := range headers {
		headerColor.Printf("%-*s", widths[i]+2, header)
	}
	fmt.Println()

	// Print separator
	for _, width := range widths {
		fmt.Printf("%-*s", width+2, strings.Repeat("-", width))
	}
	fmt.Println()

	// Print rows
	valueColor := color.New(color.FgGreen)
	for _, row := range rows {
		for i, cell := range row {
			valueColor.Printf("%-*s", widths[i]+2, cell)
		}
		fmt.Println()
	}
}

// GeneratePassword creates a random password
func GeneratePassword(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()"
	b := make([]byte, length)
	for i := range b {
		b[i] = charset[time.Now().UnixNano()%int64(len(charset))]
	}
	return string(b)
}

// FileExists checks if a file exists
func FileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}

// DirExists checks if a directory exists
func DirExists(dirname string) bool {
	info, err := os.Stat(dirname)
	if os.IsNotExist(err) {
		return false
	}
	return info.IsDir()
}
