package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Abrar892/go-headerscan/internal/audit"
)

func sampleReport() audit.Report {
	return audit.Report{
		URL:     "https://example.com",
		Final:   "https://example.com",
		Status:  200,
		Secure:  true,
		Score:   85,
		Grade:   "B",
		Elapsed: "42ms",
		Checks: []audit.Check{
			{ID: "hsts", Name: "Strict-Transport-Security", Status: audit.Pass, Detail: "max-age=31536000", Weight: 20, Earned: 20},
			{ID: "csp", Name: "Content-Security-Policy", Status: audit.Fail, Detail: "header missing", Weight: 20, Earned: 0, Advice: "add a Content-Security-Policy"},
		},
	}
}

func TestTextContainsScoreAndChecks(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sampleReport()); err != nil {
		t.Fatalf("Text failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"https://example.com", "85/100", "grade B",
		"Strict-Transport-Security", "PASS",
		"Content-Security-Policy", "FAIL", "header missing",
		"add a Content-Security-Policy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
}

func TestTextShowsRedirectChain(t *testing.T) {
	r := sampleReport()
	r.URL = "http://example.com"
	r.Chain = []audit.Hop{
		{URL: "http://example.com", StatusCode: 301, Secure: false},
		{URL: "https://example.com", StatusCode: 200, Secure: true},
	}
	var buf bytes.Buffer
	if err := Text(&buf, r); err != nil {
		t.Fatalf("Text failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "redirects  1 hop(s)") {
		t.Errorf("expected redirect line in output:\n%s", out)
	}
	if !strings.Contains(out, "301 http http://example.com") {
		t.Errorf("expected first hop in output:\n%s", out)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sampleReport()); err != nil {
		t.Fatalf("JSON failed: %v", err)
	}
	var decoded audit.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON output is not valid: %v", err)
	}
	if decoded.Score != 85 || decoded.Grade != "B" {
		t.Fatalf("decoded report mismatch: %+v", decoded)
	}
	if len(decoded.Checks) != 2 || decoded.Checks[1].Status != audit.Fail {
		t.Fatalf("decoded checks mismatch: %+v", decoded.Checks)
	}
}
