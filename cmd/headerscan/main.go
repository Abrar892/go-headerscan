// Command headerscan audits a site's HTTP security headers and scores them.
//
// Usage:
//
//	headerscan check <url> [--json] [--fail-below N] [--timeout 10s]
//	                   [--user-agent ...] [--max-redirects 10]
//
// Exit codes: 0 = score met the threshold, 1 = score below --fail-below
// (CI gate), 2 = usage or fetch error.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Abrar892/go-headerscan/internal/audit"
	"github.com/Abrar892/go-headerscan/internal/fetch"
	"github.com/Abrar892/go-headerscan/internal/report"
)

const usage = `headerscan — audit a site's HTTP security headers

Usage:
  headerscan check <url> [flags]

Flags:
  --json             print the report as JSON
  --fail-below N     exit 1 when the score is below N (default 0, never fails)
  --timeout D        request timeout, e.g. 10s (default 10s)
  --user-agent S     User-Agent header to send
  --max-redirects N  maximum redirects to follow (default 10)

Exit codes:
  0  score met the threshold
  1  score below --fail-below
  2  usage or fetch error
`

func main() {
	if len(os.Args) < 2 || os.Args[1] != "check" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "print the report as JSON")
	failBelow := fs.Int("fail-below", 0, "exit 1 when the score is below N")
	timeout := fs.Duration("timeout", 10*time.Second, "request timeout")
	userAgent := fs.String("user-agent", "", "User-Agent header to send")
	maxRedirects := fs.Int("max-redirects", 10, "maximum redirects to follow")
	// Go's flag package stops at the first non-flag argument, so flags
	// placed after the URL would be misread as extra URLs. Split the
	// arguments first so flags work on either side of the URL. A flag
	// without "=" takes its value from the next argument unless it is a
	// boolean flag.
	boolFlags := map[string]bool{"-json": true, "--json": true}
	var flagArgs, positional []string
	args := os.Args[2:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		flagArgs = append(flagArgs, a)
		if strings.Contains(a, "=") || boolFlags[a] {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		os.Exit(2)
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "error: exactly one URL is required")
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	rawURL := positional[0]
	if _, err := url.ParseRequestURI(rawURL); err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid URL %q: %v\n", rawURL, err)
		os.Exit(2)
	}
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		fmt.Fprintf(os.Stderr, "error: URL must start with http:// or https://\n")
		os.Exit(2)
	}

	client := &fetch.Client{
		Timeout:      *timeout,
		UserAgent:    *userAgent,
		MaxRedirects: *maxRedirects,
	}
	ctx := context.Background()
	res, err := client.Fetch(ctx, rawURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	chain := make([]audit.Hop, len(res.Chain))
	for i, h := range res.Chain {
		chain[i] = audit.Hop{URL: h.URL, StatusCode: h.StatusCode, Secure: h.Secure}
	}
	rep := audit.Audit(audit.Input{
		URL:     rawURL,
		Final:   res.FinalURL,
		Status:  res.Status,
		Secure:  res.Secure,
		Headers: res.Headers,
		Chain:   chain,
		Elapsed: res.Duration.Round(time.Millisecond).String(),
	})

	if *jsonOut {
		if err := report.JSON(os.Stdout, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
	} else {
		if err := report.Text(os.Stdout, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
	}

	if rep.Score < *failBelow {
		os.Exit(1)
	}
}
