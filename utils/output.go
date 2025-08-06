// utils/output.go
package utils

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fatih/color"
)

// Color definitions
var (
	HeaderColor    = color.New(color.FgCyan, color.Bold)
	LabelColor     = color.New(color.FgYellow)
	ValueColor     = color.New(color.FgGreen)
	WarningColor   = color.New(color.FgRed)
	SuccessColor   = color.New(color.FgGreen, color.Bold)
	NoticeColor    = color.New(color.FgBlue)
	SecondaryColor = color.New(color.FgMagenta)
)

// PrintBanner displays the FurinaSearch ASCII art banner
func PrintBanner() {
	banner := `
███████╗██╗░░░██╗██████╗░██╗███╗░░██╗░█████╗░  ░██████╗███████╗░█████╗░██████╗░░█████╗░██╗░░██╗
██╔════╝██║░░░██║██╔══██╗██║████╗░██║██╔══██╗  ██╔════╝██╔════╝██╔══██╗██╔══██╗██╔══██╗██║░░██║
█████╗░░██║░░░██║██████╔╝██║██╔██╗██║███████║  ╚█████╗░█████╗░░██║░░██║██████╔╝██║░░╚═╝███████║
██╔══╝░░██║░░░██║██╔══██╗██║██║╚████║██╔══██║  ░╚═══██╗██╔══╝░░██║░░██║██╔══██╗██║░░██╗██╔══██║
██║░░░░░╚██████╔╝██║░░██║██║██║░╚███║██║░░██║  ██████╔╝███████╗╚█████╔╝██║░░██║╚█████╔╝██║░░██║
╚═╝░░░░░░╚═════╝░╚═╝░░╚═╝╚═╝╚═╝░░╚══╝╚═╝░░╚═╝  ╚═════╝░╚══════╝░╚════╝░╚═╝░░╚═╝░╚════╝░╚═╝░░╚═╝
`
	HeaderColor.Println(banner)
	NoticeColor.Printf("FurinaSearch v1.0 - Comprehensive Reconnaissance Tool\n\n")
}

// PrintSectionHeader prints a formatted section header
func PrintSectionHeader(title string) {
	HeaderColor.Printf("\n%s\n", title)
	HeaderColor.Println(strings.Repeat("=", len(title)))
}

// PrintKeyValue prints a key-value pair with consistent formatting
func PrintKeyValue(key, value string, indent int) {
	indentStr := strings.Repeat(" ", indent)
	LabelColor.Printf("%s%s: ", indentStr, key)
	ValueColor.Println(value)
}

// PrintStatus prints a status message with appropriate coloring
func PrintStatus(status string, ok bool) {
	if ok {
		SuccessColor.Printf("[✓] %s\n", status)
	} else {
		WarningColor.Printf("[✗] %s\n", status)
	}
}

// PrintWarning prints a warning message
func PrintWarning(message string) {
	WarningColor.Printf("WARNING: %s\n", message)
}

// PrintError prints an error message
func PrintError(err error) {
	WarningColor.Printf("ERROR: %v\n", err)
}

// PrintJSON prints data as formatted JSON
func PrintJSON(data interface{}) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

// PrintTable prints tabular data with aligned columns
func PrintTable(headers []string, rows [][]string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	
	// Print headers
	headerLine := strings.Join(headers, "\t")
	HeaderColor.Fprintln(w, headerLine)

	// Print rows
	for _, row := range rows {
		line := strings.Join(row, "\t")
		ValueColor.Fprintln(w, line)
	}
	
	w.Flush()
}

// PrintProgressBar displays a progress bar
func PrintProgressBar(current, total int, description string) {
	const barWidth = 50
	progress := float64(current) / float64(total)
	pos := int(barWidth * progress)

	bar := strings.Repeat("=", pos) + ">" + strings.Repeat(" ", barWidth-pos)
	percent := int(progress * 100)

	fmt.Printf("\r%s [%s] %d%% %d/%d", description, bar, percent, current, total)
	if current == total {
		fmt.Println()
	}
}

// PrintTimestamp prints a formatted timestamp
func PrintTimestamp() {
	NoticeColor.Printf("[%s] ", time.Now().Format("2006-01-02 15:04:05"))
}

// PrintResult prints a standard result line
func PrintResult(result string) {
	PrintTimestamp()
	ValueColor.Println(result)
}

// PrintBullet prints a bullet-point item
func PrintBullet(text string, indent int) {
	indentStr := strings.Repeat(" ", indent)
	SecondaryColor.Printf("%s• ", indentStr)
	ValueColor.Println(text)
}

// PrintTechStack prints technology stack information
func PrintTechStack(name, version, techType string, confidence int) {
	LabelColor.Printf("  %-20s", name)
	if version != "" {
		ValueColor.Printf(" v%s", version)
	}
	SecondaryColor.Printf(" [%s]", techType)
	
	// Print confidence indicator
	switch {
	case confidence >= 80:
		SuccessColor.Printf(" (confidence: %d%%)", confidence)
	case confidence >= 50:
		ValueColor.Printf(" (confidence: %d%%)", confidence)
	default:
		WarningColor.Printf(" (confidence: %d%%)", confidence)
	}
	fmt.Println()
}

// PrintSecurityScore prints a security score with appropriate coloring
func PrintSecurityScore(score int) {
	LabelColor.Printf("Security Score: ")
	switch {
	case score >= 90:
		SuccessColor.Printf("%d/100 (Excellent)\n", score)
	case score >= 70:
		ValueColor.Printf("%d/100 (Good)\n", score)
	case score >= 50:
		NoticeColor.Printf("%d/100 (Fair)\n", score)
	default:
		WarningColor.Printf("%d/100 (Poor)\n", score)
	}
}

// PrintResponseCode prints an HTTP response code with appropriate coloring
func PrintResponseCode(code int) {
	codeStr := fmt.Sprintf("%d", code)
	switch {
	case code >= 200 && code < 300:
		SuccessColor.Print(codeStr)
	case code >= 300 && code < 400:
		NoticeColor.Print(codeStr)
	case code >= 400 && code < 500:
		WarningColor.Print(codeStr)
	case code >= 500:
		WarningColor.Print(codeStr)
	default:
		ValueColor.Print(codeStr)
	}
}

// PrintDuration prints a duration in human-readable format
func PrintDuration(d time.Duration) {
	if d < time.Second {
		ValueColor.Printf("%dms", d.Milliseconds())
	} else if d < time.Minute {
		ValueColor.Printf("%.2fs", d.Seconds())
	} else {
		ValueColor.Printf("%.2fm", d.Minutes())
	}
}

// SaveResultsToFile saves results to a specified file in JSON format
func SaveResultsToFile(data interface{}, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

// PrintMap prints a map as key-value pairs
func PrintMap(data map[string]string, indent int) {
	indentStr := strings.Repeat(" ", indent)
	for k, v := range data {
		LabelColor.Printf("%s%s: ", indentStr, k)
		ValueColor.Println(v)
	}
}

// PrintList prints a list of items
func PrintList(items []string, indent int) {
	indentStr := strings.Repeat(" ", indent)
	for _, item := range items {
		SecondaryColor.Printf("%s• ", indentStr)
		ValueColor.Println(item)
	}
}

// PrintCertificateInfo prints TLS certificate details
func PrintCertificateInfo(issuer, subject string, validFrom, validTo time.Time, dnsNames []string) {
	PrintKeyValue("Issuer", issuer, 2)
	PrintKeyValue("Subject", subject, 2)
	PrintKeyValue("Valid From", validFrom.Format("2006-01-02 15:04:05"), 2)
	PrintKeyValue("Valid To", validTo.Format("2006-01-02 15:04:05"), 2)
	
	if len(dnsNames) > 0 {
		LabelColor.Printf("  DNS Names:\n")
		for _, name := range dnsNames {
			ValueColor.Printf("    • %s\n", name)
		}
	}
}

// PrintPortStatus prints port status with appropriate coloring
func PrintPortStatus(port int, protocol, status string) {
	LabelColor.Printf("%d/%s: ", port, protocol)
	switch status {
	case "open":
		SuccessColor.Print("open")
	case "filtered":
		NoticeColor.Print("filtered")
	case "closed":
		WarningColor.Print("closed")
	default:
		ValueColor.Print(status)
	}
	fmt.Println()
}
