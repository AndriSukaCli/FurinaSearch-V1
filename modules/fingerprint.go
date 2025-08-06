// modules/fingerprint.go
package modules

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

type FingerprintResult struct {
	URL         string            `json:"url"`
	Server      string            `json:"server,omitempty"`
	PoweredBy   string            `json:"x_powered_by,omitempty"`
	Cookies     []CookieInfo      `json:"cookies,omitempty"`
	Technologies []Technology     `json:"technologies,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	MetaTags    []MetaTag         `json:"meta_tags,omitempty"`
	StatusCode  int               `json:"status_code"`
	Title       string            `json:"title,omitempty"`
}

type CookieInfo struct {
	Name     string    `json:"name"`
	Value    string    `json:"value,omitempty"`
	Domain   string    `json:"domain,omitempty"`
	Path     string    `json:"path,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
	Secure   bool      `json:"secure"`
	HttpOnly bool      `json:"http_only"`
	SameSite string    `json:"same_site,omitempty"`
}

type Technology struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Type    string `json:"type"` // e.g., "cms", "language", "framework", "server"
	Confidence int `json:"confidence"` // 1-100
}

type MetaTag struct {
	Name    string `json:"name,omitempty"`
	Content string `json:"content,omitempty"`
	Property string `json:"property,omitempty"`
}

type FingerprintConfig struct {
	URL         string
	Timeout     time.Duration
	UserAgent   string
	Depth       int
	CheckAll    bool
	OutputFile  string
	Concurrency int
	RateLimit   int
}

var (
	titleRegex    = regexp.MustCompile(`(?i)<title>(.*?)</title>`)
	metaTagRegex  = regexp.MustCompile(`(?i)<meta\s+([^>]+)>`)
	techPatterns  = map[*regexp.Regexp]Technology{
		regexp.MustCompile(`(?i)wordpress`): {"WordPress", "", "cms", 80},
		regexp.MustCompile(`(?i)laravel`): {"Laravel", "", "framework", 70},
		regexp.MustCompile(`(?i)php/([\d.]+)`): {"PHP", "$1", "language", 90},
		regexp.MustCompile(`(?i)nginx/([\d.]+)`): {"Nginx", "$1", "server", 95},
		regexp.MustCompile(`(?i)apache/([\d.]+)`): {"Apache", "$1", "server", 95},
		regexp.MustCompile(`(?i)express`): {"Express", "", "framework", 60},
		regexp.MustCompile(`(?i)react`): {"React", "", "frontend", 70},
		regexp.MustCompile(`(?i)jquery/([\d.]+)`): {"jQuery", "$1", "javascript", 85},
		regexp.MustCompile(`(?i)bootstrap/([\d.]+)`): {"Bootstrap", "$1", "css-framework", 90},
		regexp.MustCompile(`(?i)asp\.net`): {"ASP.NET", "", "framework", 85},
	}
)

func FingerprintWebsite(config FingerprintConfig) (*FingerprintResult, error) {
	// Validate and normalize URL
	u, err := url.Parse(config.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %v", err)
	}
	if u.Scheme == "" {
		u.Scheme = "http"
	}

	// Create HTTP client
	client := &http.Client{
		Timeout: config.Timeout,
	}

	// Make initial request
	result, err := fingerprintPage(client, u.String(), config.UserAgent)
	if err != nil {
		return nil, fmt.Errorf("failed to fingerprint page: %v", err)
	}

	// If depth > 0, check linked resources
	if config.Depth > 0 {
		checkLinkedResources(client, result, config)
	}

	// Save results if output file specified
	if config.OutputFile != "" {
		if err := saveFingerprintResults(result, config.OutputFile); err != nil {
			return result, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return result, nil
}

func fingerprintPage(client *http.Client, url, userAgent string) (*FingerprintResult, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Read response body
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	body := string(bodyBytes)

	result := &FingerprintResult{
		URL:        url,
		StatusCode: resp.StatusCode,
		Headers:    make(map[string]string),
	}

	// Extract headers
	for k, v := range resp.Header {
		if strings.EqualFold(k, "Server") {
			result.Server = strings.Join(v, ", ")
		} else if strings.EqualFold(k, "X-Powered-By") {
			result.PoweredBy = strings.Join(v, ", ")
		}
		result.Headers[k] = strings.Join(v, ", ")
	}

	// Extract cookies
	for _, cookie := range resp.Cookies() {
		result.Cookies = append(result.Cookies, CookieInfo{
			Name:     cookie.Name,
			Value:    cookie.Value,
			Domain:   cookie.Domain,
			Path:     cookie.Path,
			Expires:  cookie.Expires,
			Secure:   cookie.Secure,
			HttpOnly: cookie.HttpOnly,
			SameSite: cookie.SameSite.String(),
		})
	}

	// Extract title
	if matches := titleRegex.FindStringSubmatch(body); len(matches) > 1 {
		result.Title = strings.TrimSpace(matches[1])
	}

	// Extract meta tags
	result.MetaTags = extractMetaTags(body)

	// Detect technologies
	result.Technologies = detectTechnologies(resp, body)

	return result, nil
}

func extractMetaTags(body string) []MetaTag {
	var metaTags []MetaTag
	matches := metaTagRegex.FindAllStringSubmatch(body, -1)

	for _, match := range matches {
		attrs := parseAttributes(match[1])
		meta := MetaTag{}
		if name, ok := attrs["name"]; ok {
			meta.Name = name
		}
		if property, ok := attrs["property"]; ok {
			meta.Property = property
		}
		if content, ok := attrs["content"]; ok {
			meta.Content = content
		}
		if meta.Name != "" || meta.Property != "" {
			metaTags = append(metaTags, meta)
		}
	}

	return metaTags
}

func parseAttributes(attrStr string) map[string]string {
	attrs := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(attrStr))
	scanner.Split(bufio.ScanWords)

	for scanner.Scan() {
		part := scanner.Text()
		if idx := strings.Index(part, "="); idx > 0 {
			key := strings.TrimSpace(part[:idx])
			value := strings.Trim(strings.TrimSpace(part[idx+1:]), `'"`)
			attrs[strings.ToLower(key)] = value
		}
	}

	return attrs
}

func detectTechnologies(resp *http.Response, body string) []Technology {
	var technologies []Technology

	// Check headers first
	for _, header := range []string{"Server", "X-Powered-By", "X-Generator"} {
		if value := resp.Header.Get(header); value != "" {
			for pattern, tech := range techPatterns {
				if matches := pattern.FindStringSubmatch(value); matches != nil {
					tech.Version = strings.ReplaceAll(tech.Version, "$1", strings.Join(matches[1:], " "))
					technologies = append(technologies, tech)
				}
			}
		}
	}

	// Check HTML content
	for pattern, tech := range techPatterns {
		if matches := pattern.FindStringSubmatch(body); matches != nil {
			tech.Version = strings.ReplaceAll(tech.Version, "$1", strings.Join(matches[1:], " "))
			technologies = append(technologies, tech)
		}
	}

	// Check for common patterns in HTML
	if strings.Contains(body, "wp-content") {
		technologies = append(technologies, Technology{"WordPress", "", "cms", 85})
	}
	if strings.Contains(body, "laravel") {
		technologies = append(technologies, Technology{"Laravel", "", "framework", 75})
	}

	return technologies
}

func checkLinkedResources(client *http.Client, result *FingerprintResult, config FingerprintConfig) {
	// TODO: Implement checking of JS/CSS files for version info
	// This would involve parsing HTML for script/link tags and making additional requests
}

func saveFingerprintResults(result *FingerprintResult, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func PrintFingerprintResults(result *FingerprintResult) {
	header := color.New(color.FgCyan, color.Bold)
	label := color.New(color.FgYellow)
	value := color.New(color.FgGreen)
	techType := color.New(color.FgMagenta)

	header.Printf("\nWebsite Fingerprint Results\n")
	label.Printf("URL: ")
	value.Println(result.URL)

	label.Printf("Status Code: ")
	value.Printf("%d\n", result.StatusCode)

	if result.Title != "" {
		label.Printf("Title: ")
		value.Println(result.Title)
	}

	if result.Server != "" {
		label.Printf("Server: ")
		value.Println(result.Server)
	}

	if result.PoweredBy != "" {
		label.Printf("X-Powered-By: ")
		value.Println(result.PoweredBy)
	}

	if len(result.Technologies) > 0 {
		label.Println("\nDetected Technologies:")
		for _, tech := range result.Technologies {
			value.Printf("  %-20s", tech.Name)
			if tech.Version != "" {
				value.Printf(" v%s", tech.Version)
			}
			techType.Printf(" [%s]", tech.Type)
			value.Printf(" (confidence: %d%%)\n", tech.Confidence)
		}
	}

	if len(result.Cookies) > 0 {
		label.Println("\nCookies:")
		for _, cookie := range result.Cookies {
			value.Printf("  %s", cookie.Name)
			if cookie.Value != "" {
				value.Printf("=%s", cookie.Value)
			}
			if cookie.HttpOnly {
				value.Printf(" [HttpOnly]")
			}
			if cookie.Secure {
				value.Printf(" [Secure]")
			}
			value.Println()
		}
	}

	if len(result.MetaTags) > 0 {
		label.Println("\nInteresting Meta Tags:")
		for _, meta := range result.MetaTags {
			if meta.Name != "" {
				label.Printf("  %s: ", meta.Name)
				value.Println(meta.Content)
			} else if meta.Property != "" {
				label.Printf("  %s: ", meta.Property)
				value.Println(meta.Content)
			}
		}
	}
}
