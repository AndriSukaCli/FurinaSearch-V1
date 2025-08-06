// modules/directory_bruteforce.go
package modules

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

type DirectoryBruteforceResult struct {
	URL          string `json:"url"`
	StatusCode   int    `json:"status_code"`
	Size         int64  `json:"size,omitempty"`
	ResponseTime int64  `json:"response_time_ms,omitempty"`
	Title        string `json:"title,omitempty"`
	RedirectURL  string `json:"redirect_url,omitempty"`
	IsDirectory  bool   `json:"is_directory"`
	ContentType  string `json:"content_type,omitempty"`
}

type BruteforceConfig struct {
	BaseURL         string
	WordlistPath    string
	Threads         int
	Timeout         time.Duration
	UserAgent       string
	Extensions      []string
	FollowRedirects bool
	InsecureSSL     bool
	ShowAll         bool
	FilterSize      []int64
	FilterCode      []int
	MatchRegex      string
	OutputFile      string
	RateLimit       int
	Headers         map[string]string
}

var (
	titleRegex = regexp.MustCompile(`(?i)<title>(.*?)</title>`)
)

func DirectoryBruteforce(config BruteforceConfig) ([]DirectoryBruteforceResult, error) {
	// Validate and normalize URL
	baseURL, err := normalizeURL(config.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %v", err)
	}

	// Open wordlist file
	file, err := os.Open(config.WordlistPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open wordlist: %v", err)
	}
	defer file.Close()

	// Create HTTP client with custom transport
	client := &http.Client{
		Timeout: config.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: config.InsecureSSL},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !config.FollowRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	// Setup workers and channels
	var wg sync.WaitGroup
	workChan := make(chan string)
	resultsChan := make(chan DirectoryBruteforceResult)
	errorChan := make(chan error)
	doneChan := make(chan bool)
	rateLimiter := time.Tick(time.Second / time.Duration(config.RateLimit))

	// Start workers
	for i := 0; i < config.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range workChan {
				<-rateLimiter // Rate limiting
				checkPaths := generatePaths(baseURL, path, config.Extensions)
				for _, checkPath := range checkPaths {
					result, err := checkDirectory(client, checkPath, config)
					if err != nil {
						errorChan <- err
						continue
					}
					if shouldIncludeResult(result, config) {
						resultsChan <- result
					}
				}
			}
		}()
	}

	// Collect results
	var results []DirectoryBruteforceResult
	go func() {
		for result := range resultsChan {
			results = append(results, result)
			printResult(result, config.ShowAll)
		}
		doneChan <- true
	}()

	// Feed workers with paths from wordlist
	go func() {
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			path := strings.TrimSpace(scanner.Text())
			if path != "" && !strings.HasPrefix(path, "#") {
				workChan <- path
			}
		}
		close(workChan)
	}()

	// Wait for completion
	wg.Wait()
	close(resultsChan)
	<-doneChan

	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("error closing wordlist: %v", err)
	}

	// Save to file if specified
	if config.OutputFile != "" {
		if err := saveResultsToFile(results, config.OutputFile); err != nil {
			return nil, fmt.Errorf("failed to save results: %v", err)
		}
	}

	return results, nil
}

func normalizeURL(rawURL string) (*url.URL, error) {
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

func generatePaths(baseURL *url.URL, path string, extensions []string) []string {
	var paths []string
	cleanPath := strings.Trim(path, "/")

	// Original path
	paths = append(paths, filepath.Join(baseURL.Path, cleanPath))

	// Path with extensions
	for _, ext := range extensions {
		if ext != "" {
			paths = append(paths, filepath.Join(baseURL.Path, cleanPath+ext))
		}
	}

	// Generate full URLs
	var fullURLs []string
	for _, p := range paths {
		u := *baseURL
		u.Path = p
		fullURLs = append(fullURLs, u.String())
	}

	return fullURLs
}

func checkDirectory(client *http.Client, url string, config BruteforceConfig) (DirectoryBruteforceResult, error) {
	startTime := time.Now()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return DirectoryBruteforceResult{}, err
	}

	// Set headers
	if config.UserAgent != "" {
		req.Header.Set("User-Agent", config.UserAgent)
	}
	for k, v := range config.Headers {
		req.Header.Set(k, v)
	}

	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	req = req.WithContext(ctx)

	resp, err := client.Do(req)
	if err != nil {
		return DirectoryBruteforceResult{}, err
	}
	defer resp.Body.Close()

	// Extract title from response
	var title string
	if bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*10)); err == nil {
		if matches := titleRegex.FindSubmatch(bodyBytes); len(matches) > 1 {
			title = string(matches[1])
		}
	}

	// Check if directory by looking for common patterns
	isDir := false
	if resp.Header.Get("Content-Type") == "text/html" {
		if strings.Contains(strings.ToLower(string(bodyBytes)), "<title>index of") || 
		   strings.Contains(strings.ToLower(string(bodyBytes)), "directory listing for") {
			isDir = true
		}
	}

	return DirectoryBruteforceResult{
		URL:          url,
		StatusCode:   resp.StatusCode,
		Size:         resp.ContentLength,
		ResponseTime: time.Since(startTime).Milliseconds(),
		Title:        title,
		RedirectURL:  resp.Header.Get("Location"),
		IsDirectory:  isDir,
		ContentType:  resp.Header.Get("Content-Type"),
	}, nil
}

func shouldIncludeResult(result DirectoryBruteforceResult, config BruteforceConfig) bool {
	// Filter by status code
	if len(config.FilterCode) > 0 {
		found := false
		for _, code := range config.FilterCode {
			if result.StatusCode == code {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Filter by size
	if len(config.FilterSize) > 0 {
		found := false
		for _, size := range config.FilterSize {
			if result.Size == size {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Filter by regex
	if config.MatchRegex != "" {
		re, err := regexp.Compile(config.MatchRegex)
		if err == nil {
			if !re.MatchString(result.URL) && 
			   !re.MatchString(result.Title) && 
			   !re.MatchString(result.ContentType) {
				return false
			}
		}
	}

	return true
}

func printResult(result DirectoryBruteforceResult, showAll bool) {
	statusColor := color.New(color.FgWhite)
	switch {
	case result.StatusCode >= 200 && result.StatusCode < 300:
		statusColor = color.New(color.FgGreen)
	case result.StatusCode >= 300 && result.StatusCode < 400:
		statusColor = color.New(color.FgYellow)
	case result.StatusCode >= 400:
		statusColor = color.New(color.FgRed)
	}

	statusColor.Printf("[%d]", result.StatusCode)
	fmt.Printf(" %-60s", result.URL)

	if showAll {
		fmt.Printf(" %-8d bytes", result.Size)
		fmt.Printf(" %-6d ms", result.ResponseTime)
		if result.Title != "" {
			fmt.Printf(" [%s]", truncateString(result.Title, 30))
		}
		if result.IsDirectory {
			fmt.Printf(" [DIR]")
		}
	}

	fmt.Println()
}

func truncateString(str string, length int) string {
	if len(str) > length {
		return str[:length] + "..."
	}
	return str
}

func saveResultsToFile(results []DirectoryBruteforceResult, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(results)
}
