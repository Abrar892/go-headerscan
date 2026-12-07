// Package report renders an audit.Report as human-readable text or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Abrar892/go-headerscan/internal/audit"
)

var statusIcon = map[audit.Status]string{
	audit.Pass: "PASS",
	audit.Warn: "WARN",
	audit.Fail: "FAIL",
	audit.Skip: "SKIP",
}

// Text writes the report in a compact, scannable layout.
func Text(w io.Writer, r audit.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "headerscan  %s\n", r.URL)
	if r.Final != r.URL {
		fmt.Fprintf(&b, "final URL  %s\n", r.Final)
	}
	fmt.Fprintf(&b, "status     %d   (%s)\n", r.Status, r.Elapsed)
	fmt.Fprintf(&b, "score      %d/100  grade %s\n", r.Score, r.Grade)
	if len(r.Chain) > 1 {
		fmt.Fprintf(&b, "redirects  %d hop(s)\n", len(r.Chain)-1)
		for _, h := range r.Chain {
			scheme := "http"
			if h.Secure {
				scheme = "https"
			}
			fmt.Fprintf(&b, "  %d %s %s\n", h.StatusCode, scheme, h.URL)
		}
	}
	b.WriteString("\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "[%s] %-42s %2d/%-2d  %s\n",
			statusIcon[c.Status], c.Name, c.Earned, c.Weight, c.Detail)
		if c.Advice != "" {
			fmt.Fprintf(&b, "       -> %s\n", c.Advice)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// JSON writes the report as indented JSON.
func JSON(w io.Writer, r audit.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
