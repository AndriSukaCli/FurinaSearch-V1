// modules/headers.go
package modules

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fatih/color"
)

type HeaderAnalysis struct {
	URL               string            `json:"url"`
	StatusCode        int               `json:"status_code"`
	Status            string            `json:"status"`
	Headers           map[string]string `json:"headers"`
	Cookies           []CookieInfo      `json:"cookies,omitempty"`
	SecurityHeaders   SecurityAnalysis  `json:"security_headers"`
	ServerInfo        ServerDetails     `json:"server_info"`
	RedirectChain     []RedirectInfo    `json:"redirect_chain,omitempty"`
	ResponseTime      time.Duration     `json:"response_time"`
	TLSCertificate    *TLSCertInfo      `json:"tls_certificate,omitempty"`
	InterestingFields []string          `json:"interesting_fields,omitempty"`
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

type SecurityAnalysis struct {
	MissingHeaders        []string `json:"missing_headers"`
	InsecureHeaders       []string `json:"insecure_headers"`
	SecurityScore         int      `json:"security_score"`
	HasSecureCookies      bool     `json:"has_secure_cookies"`
	HasHttpOnlyCookies    bool     `json:"has_http_only_cookies"`
	HasSameSiteCookies    bool     `json:"has_same_site_cookies"`
	HasHSTS               bool     `json:"has_hsts"`
	HSTSMaxAge            int      `json:"hsts_max_age,omitempty"`
	HasCSP                bool     `json:"has_csp"`
	HasXSSProtection      bool     `json:"has_xss_protection"`
	HasFrameOptions       bool     `json:"has_frame_options"`
	HasContentTypeOptions bool     `json:"has_content_type_options"`
	HasReferrerPolicy     bool     `json:"has_referrer_policy"`
}

type ServerDetails struct {
	Server       string `json:"server,omitempty"`
	PoweredBy    string `json:"powered_by,omitempty"`
	Via          string `json:"via,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
}

type RedirectInfo struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
}

type TLSCertInfo struct {
	Issuer       string    `json:"issuer,omitempty"`
	Subject      string    `json:"subject,omitempty"`
	NotBefore    time.Time `json:"not_before,omitempty"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	KeyAlgorithm string    `json:"key_algorithm,omitempty"`
}

type HeaderConfig struct {
	URL             string
	Timeout         time.Duration
	FollowRedirects bool
	MaxRedirects    int
	InsecureSSL     bool
	UserAgent       string
	OutputFile      string
	Verbose         bool
	CheckTLS        bool
}

var (
	securityHeaders = []string{
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"X-XSS-Protection",
		"Referrer-Policy",
		"Feature-Policy",
		"Permissions-Policy",
	}

	interestingHeaders = []string{
		"Server",
		"X-Powered-By",
		"Via",
		"X-AspNet-Version",
		"X-AspNetMvc-Version",
		"X-Drupal-Cache",
		"X-Generator",
		"X-Runtime",
		"X-Varnish",
	}
)

func AnalyzeHeaders(config HeaderConfig) (*HeaderAnalysis, error) {
	// Validate and normalize URL
	u, err := url.Parse(config.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %v", err)
	}
	if u.Scheme == "" {
		u.Scheme = "http"
	}

	// Create HTTP client with custom transport
	client := &http.Client{
		Timeout: config.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: config.InsecureSSL,
			},
		},
	}

	if !config.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if config.MaxRedirects > 0 {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= config.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", config.MaxRedirects)
			}
			return nil
		}
	}

	// Prepare request
	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	if config.UserAgent != "" {
		req.Header.Set("User-Agent", config.UserAgent)
	} else {
		req.Header.Set("User-Agent", "FurinaSearch/1.0")
	}

	// Make request and measure time
	startTime := time.Now()
	resp, err := client.Do(req)
	responseTime := time.Since(startTime)
	if err != nil {
		return nil, fmt.Errorf("request failed: %v", err)
	}
	defer resp.Body.Close()

	// Process response
	analysis := &HeaderAnalysis{
		URL:          u.String(),
		StatusCode:   resp.StatusCode,
		Status:       resp.Status,
		Headers:      make(map[string]string),
		ResponseTime: responseTime,
	}

	// Collect all headers
	for k, v := range resp.Header {
		analysis.Headers[k] = strings.Join(v, ", ")
	}

	// Process cookies
	for _, cookie := range resp.Cookies() {
		analysis.Cookies = append(analysis.Cookies, CookieInfo{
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

	// Analyze security headers
	analysis.SecurityHeaders = analyzeSecurityHeaders(resp.Header, analysis.Cookies)

	// Extract server information
	analysis.ServerInfo = extractServerInfo(resp.Header)

	// Check for interesting headers
	analysis.InterestingFields = findInterestingHeaders(resp.Header)

	// Handle redirect chain
	if config.FollowRedirects && len(resp.Request.Response.Header["Location"]) > 0 {
		analysis.RedirectChain = buildRedirectChain(resp)
	}

	// Check TLS certificate if HTTPS
	if config.CheckTLS && u.Scheme == "https" {
		if cert := getTLSCertificate(resp); cert != nil {
			analysis.TLSCertificate = cert
		}
	}

	// Save results if output file specified
	if config.OutputFile != "" {
		if err := saveHeaderResults(analysis, config.OutputFile); err != nil {
			return analysis, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return analysis, nil
}

func analyzeSecurityHeaders(headers http.Header, cookies []CookieInfo) SecurityAnalysis {
	analysis := SecurityAnalysis{}
	securityScore := 100

	// Check for presence of security headers
	for _, header := range securityHeaders {
		if _, ok := headers[header]; !ok {
			analysis.MissingHeaders = append(analysis.MissingHeaders, header)
			securityScore -= 10
		}
	}

	// Check HSTS details
	if hsts := headers.Get("Strict-Transport-Security"); hsts != "" {
		analysis.HasHSTS = true
		if strings.Contains(hsts, "max-age=") {
			// Parse max-age value
			analysis.HSTSMaxAge = 31536000 // default if we can't parse
		}
		securityScore += 15
	}

	// Check CSP
	if csp := headers.Get("Content-Security-Policy"); csp != "" {
		analysis.HasCSP = true
		securityScore += 15
	}

	// Check XSS Protection
	if xss := headers.Get("X-XSS-Protection"); xss != "" {
		analysis.HasXSSProtection = true
		if xss == "0" {
			analysis.InsecureHeaders = append(analysis.InsecureHeaders, "X-XSS-Protection disabled")
			securityScore -= 5
		} else {
			securityScore += 5
		}
	}

	// Check Frame Options
	if frame := headers.Get("X-Frame-Options"); frame != "" {
		analysis.HasFrameOptions = true
		securityScore += 10
	}

	// Check Content Type Options
	if cto := headers.Get("X-Content-Type-Options"); cto != "" {
		analysis.HasContentTypeOptions = true
		securityScore += 5
	}

	// Check Referrer Policy
	if ref := headers.Get("Referrer-Policy"); ref != "" {
		analysis.HasReferrerPolicy = true
		securityScore += 5
	}

	// Analyze cookies
	for _, cookie := range cookies {
		if cookie.Secure {
			analysis.HasSecureCookies = true
		}
		if cookie.HttpOnly {
			analysis.HasHttpOnlyCookies = true
		}
		if cookie.SameSite != "" {
			analysis.HasSameSiteCookies = true
		}
	}

	// Adjust score based on cookie security
	if analysis.HasSecureCookies {
		securityScore += 10
	}
	if analysis.HasHttpOnlyCookies {
		securityScore += 10
	}
	if analysis.HasSameSiteCookies {
		securityScore += 5
	}

	// Ensure score is within bounds
	if securityScore < 0 {
		securityScore = 0
	} else if securityScore > 100 {
		securityScore = 100
	}

	analysis.SecurityScore = securityScore

	return analysis
}

func extractServerInfo(headers http.Header) ServerDetails {
	info := ServerDetails{
		Server:    headers.Get("Server"),
		PoweredBy: headers.Get("X-Powered-By"),
		Via:       headers.Get("Via"),
	}

	// Detect technologies from headers
	if strings.Contains(info.Server, "nginx") {
		info.Technologies = append(info.Technologies, "Nginx")
	} else if strings.Contains(info.Server, "apache") {
		info.Technologies = append(info.Technologies, "Apache")
	}

	if strings.Contains(info.PoweredBy, "PHP") {
		info.Technologies = append(info.Technologies, "PHP")
	} else if strings.Contains(info.PoweredBy, "ASP.NET") {
		info.Technologies = append(info.Technologies, "ASP.NET")
	}

	return info
}

func findInterestingHeaders(headers http.Header) []string {
	var interesting []string

	for _, header := range interestingHeaders {
		if val := headers.Get(header); val != "" {
			interesting = append(interesting, fmt.Sprintf("%s: %s", header, val))
		}
	}

	return interesting
}

func buildRedirectChain(resp *http.Response) []RedirectInfo {
	var chain []RedirectInfo

	for r := resp.Request.Response; r != nil; r = r.Request.Response {
		chain = append(chain, RedirectInfo{
			URL:    r.Request.URL.String(),
			Status: r.StatusCode,
		})
	}

	// Reverse to show in chronological order
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}

	return chain
}

func getTLSCertificate(resp *http.Response) *TLSCertInfo {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return nil
	}

	cert := resp.TLS.PeerCertificates[0]
	return &TLSCertInfo{
		Issuer:       cert.Issuer.String(),
		Subject:      cert.Subject.String(),
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		DNSNames:     cert.DNSNames,
		KeyAlgorithm: cert.PublicKeyAlgorithm.String(),
	}
}

func saveHeaderResults(analysis *HeaderAnalysis, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(analysis)
}

func PrintHeaderAnalysis(analysis *HeaderAnalysis, verbose bool) {
	header := color.New(color.FgCyan, color.Bold)
	label := color.New(color.FgYellow)
	value := color.New(color.FgGreen)
	warning := color.New(color.FgRed)
	good := color.New(color.FgGreen, color.Bold)

	header.Println("\nHTTP Header Analysis")
	header.Println("====================")

	label.Printf("URL: ")
	value.Println(analysis.URL)

	label.Printf("Status: ")
	value.Printf("%d %s\n", analysis.StatusCode, analysis.Status)

	label.Printf("Response Time: ")
	value.Printf("%v\n", analysis.ResponseTime)

	// Print security summary
	header.Println("\nSecurity Headers Analysis:")
	printSecurityScore(analysis.SecurityHeaders.SecurityScore)

	if len(analysis.SecurityHeaders.MissingHeaders) > 0 {
		label.Println("\nMissing Security Headers:")
		for _, h := range analysis.SecurityHeaders.MissingHeaders {
			warning.Printf("  %s\n", h)
		}
	}

	if len(analysis.SecurityHeaders.InsecureHeaders) > 0 {
		label.Println("\nInsecure Headers:")
		for _, h := range analysis.SecurityHeaders.InsecureHeaders {
			warning.Printf("  %s\n", h)
		}
	}

	// Print server information
	if analysis.ServerInfo.Server != "" || analysis.ServerInfo.PoweredBy != "" {
		header.Println("\nServer Information:")
		if analysis.ServerInfo.Server != "" {
			label.Printf("  Server: ")
			value.Println(analysis.ServerInfo.Server)
		}
		if analysis.ServerInfo.PoweredBy != "" {
			label.Printf("  Powered By: ")
			value.Println(analysis.ServerInfo.PoweredBy)
		}
		if len(analysis.ServerInfo.Technologies) > 0 {
			label.Printf("  Detected Technologies: ")
			value.Println(strings.Join(analysis.ServerInfo.Technologies, ", "))
		}
	}

	// Print cookies summary
	if len(analysis.Cookies) > 0 {
		header.Println("\nCookies Summary:")
		label.Printf("  Total Cookies: ")
		value.Printf("%d\n", len(analysis.Cookies))

		if analysis.SecurityHeaders.HasSecureCookies {
			good.Println("  ✓ Secure flag present")
		} else {
			warning.Println("  ✗ Secure flag missing")
		}

		if analysis.SecurityHeaders.HasHttpOnlyCookies {
			good.Println("  ✓ HttpOnly flag present")
		} else {
			warning.Println("  ✗ HttpOnly flag missing")
		}

		if analysis.SecurityHeaders.HasSameSiteCookies {
			good.Println("  ✓ SameSite attribute present")
		} else {
			warning.Println("  ✗ SameSite attribute missing")
		}
	}

	// Print interesting headers
	if len(analysis.InterestingFields) > 0 && verbose {
		header.Println("\nInteresting Headers:")
		for _, h := range analysis.InterestingFields {
			value.Printf("  %s\n", h)
		}
	}

	// Print redirect chain
	if len(analysis.RedirectChain) > 0 {
		header.Println("\nRedirect Chain:")
		for _, r := range analysis.RedirectChain {
			label.Printf("  %d: ", r.Status)
			value.Println(r.URL)
		}
	}

	// Print TLS certificate info
	if analysis.TLSCertificate != nil && verbose {
		header.Println("\nTLS Certificate:")
		label.Printf("  Issuer: ")
		value.Println(analysis.TLSCertificate.Issuer)
		label.Printf("  Subject: ")
		value.Println(analysis.TLSCertificate.Subject)
		label.Printf("  Validity: ")
		value.Printf("%s to %s\n",
			analysis.TLSCertificate.NotBefore.Format("2006-01-02"),
			analysis.TLSCertificate.NotAfter.Format("2006-01-02"))
		if len(analysis.TLSCertificate.DNSNames) > 0 {
			label.Printf("  DNS Names: ")
			value.Println(strings.Join(analysis.TLSCertificate.DNSNames, ", "))
		}
	}
}

func printSecurityScore(score int) {
	label := color.New(color.FgYellow)
	value := color.New(color.FgGreen)
	warning := color.New(color.FgRed)
	good := color.New(color.FgGreen, color.Bold)

	label.Printf("Security Score: ")
	switch {
	case score >= 80:
		good.Printf("%d/100 (Excellent)\n", score)
	case score >= 60:
		value.Printf("%d/100 (Good)\n", score)
	case score >= 40:
		warning.Printf("%d/100 (Fair)\n", score)
	default:
		warning.Printf("%d/100 (Poor)\n", score)
	}
}
