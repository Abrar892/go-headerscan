// Package audit evaluates a site's HTTP response headers against a set of
// well-known security-header best practices and turns the findings into a
// weighted score and a letter grade.
package audit

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Status is the verdict of a single check.
type Status string

const (
	// Pass means the header is present and correctly configured.
	Pass Status = "pass"
	// Warn means the header is present but weakly configured, or a
	// low-severity information leak was found.
	Warn Status = "warn"
	// Fail means the header is missing or dangerously misconfigured.
	Fail Status = "fail"
	// Skip means the check did not apply (for example, cookie checks on a
	// response that sets no cookies).
	Skip Status = "skip"
)

// Check is one audit finding.
type Check struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Weight int    `json:"weight"`
	Earned int    `json:"earned"`
	Advice string `json:"advice,omitempty"`
}

// Report is the full audit result for one URL.
type Report struct {
	URL     string  `json:"url"`
	Final   string  `json:"final_url"`
	Status  int     `json:"status"`
	Secure  bool    `json:"https"`
	Score   int     `json:"score"`
	Grade   string  `json:"grade"`
	Checks  []Check `json:"checks"`
	Chain   []Hop   `json:"redirect_chain"`
	Elapsed string  `json:"elapsed"`
}

// Hop mirrors fetch.Hop so the audit package stays decoupled from fetch.
type Hop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Secure     bool   `json:"secure"`
}

// Input is everything the auditor needs.
type Input struct {
	URL     string
	Final   string
	Status  int
	Secure  bool
	Headers http.Header
	Chain   []Hop
	Elapsed string
}

// Audit runs every check and scores the result.
func Audit(in Input) Report {
	checks := []Check{
		checkHSTS(in),
		checkCSP(in),
		checkFrameOptions(in),
		checkContentTypeOptions(in),
		checkReferrerPolicy(in),
		checkPermissionsPolicy(in),
		checkCrossOrigin(in),
		checkServerLeak(in),
		checkCookies(in),
		checkHTTPSRedirect(in),
	}

	score := 0
	max := 0
	for i := range checks {
		if checks[i].Status == Skip {
			continue
		}
		max += checks[i].Weight
		switch checks[i].Status {
		case Pass:
			checks[i].Earned = checks[i].Weight
		case Warn:
			checks[i].Earned = checks[i].Weight / 2
		}
		score += checks[i].Earned
	}
	if max == 0 {
		max = 1
	}
	pct := score * 100 / max

	return Report{
		URL:     in.URL,
		Final:   in.Final,
		Status:  in.Status,
		Secure:  in.Secure,
		Score:   pct,
		Grade:   Grade(pct),
		Checks:  checks,
		Chain:   in.Chain,
		Elapsed: in.Elapsed,
	}
}

// Grade maps a 0-100 score to a letter grade.
func Grade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func newCheck(id, name string, weight int) Check {
	return Check{ID: id, Name: name, Weight: weight}
}

func checkHSTS(in Input) Check {
	c := newCheck("hsts", "Strict-Transport-Security", 20)
	if !in.Secure {
		c.Status = Skip
		c.Detail = "not evaluated: final URL is plain HTTP"
		return c
	}
	v := in.Headers.Get("Strict-Transport-Security")
	if v == "" {
		c.Status = Fail
		c.Detail = "header missing"
		c.Advice = "add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
		return c
	}
	d := parseDirectives(v)
	maxAge, err := strconv.Atoi(d["max-age"])
	if err != nil || maxAge < 31536000 {
		c.Status = Warn
		c.Detail = fmt.Sprintf("max-age=%s is below one year", d["max-age"])
		c.Advice = "raise max-age to at least 31536000 (one year)"
		return c
	}
	if _, ok := d["includesubdomains"]; !ok {
		c.Status = Warn
		c.Detail = "max-age is fine but includeSubDomains is missing"
		c.Advice = "add includeSubDomains so subdomains are covered too"
		return c
	}
	c.Status = Pass
	c.Detail = v
	if _, ok := d["preload"]; ok {
		c.Detail += " (preload ready)"
	}
	return c
}

func checkCSP(in Input) Check {
	c := newCheck("csp", "Content-Security-Policy", 20)
	v := in.Headers.Get("Content-Security-Policy")
	if v == "" {
		c.Status = Fail
		c.Detail = "header missing"
		c.Advice = "add a Content-Security-Policy, e.g. default-src 'self'"
		return c
	}
	lower := strings.ToLower(v)
	if strings.Contains(lower, "unsafe-inline") || strings.Contains(lower, "unsafe-eval") {
		c.Status = Warn
		c.Detail = "present but allows 'unsafe-inline' or 'unsafe-eval'"
		c.Advice = "replace unsafe-inline/unsafe-eval with nonces or hashes"
		return c
	}
	c.Status = Pass
	c.Detail = v
	return c
}

func checkFrameOptions(in Input) Check {
	c := newCheck("frame-options", "X-Frame-Options", 10)
	v := strings.ToUpper(in.Headers.Get("X-Frame-Options"))
	// frame-ancestors in CSP covers the same risk; accept it as equivalent.
	if v == "" && strings.Contains(strings.ToLower(in.Headers.Get("Content-Security-Policy")), "frame-ancestors") {
		c.Status = Pass
		c.Detail = "covered by CSP frame-ancestors"
		return c
	}
	switch v {
	case "DENY", "SAMEORIGIN":
		c.Status = Pass
		c.Detail = v
	case "":
		c.Status = Fail
		c.Detail = "header missing"
		c.Advice = "add: X-Frame-Options: DENY (or SAMEORIGIN)"
	default:
		c.Status = Warn
		c.Detail = fmt.Sprintf("unusual value %q", v)
		c.Advice = "use DENY or SAMEORIGIN"
	}
	return c
}

func checkContentTypeOptions(in Input) Check {
	c := newCheck("content-type-options", "X-Content-Type-Options", 10)
	v := strings.ToLower(in.Headers.Get("X-Content-Type-Options"))
	switch v {
	case "nosniff":
		c.Status = Pass
		c.Detail = "nosniff"
	case "":
		c.Status = Fail
		c.Detail = "header missing"
		c.Advice = "add: X-Content-Type-Options: nosniff"
	default:
		c.Status = Warn
		c.Detail = fmt.Sprintf("unusual value %q", v)
		c.Advice = "use nosniff"
	}
	return c
}

func checkReferrerPolicy(in Input) Check {
	c := newCheck("referrer-policy", "Referrer-Policy", 5)
	v := strings.ToLower(in.Headers.Get("Referrer-Policy"))
	strong := map[string]bool{
		"no-referrer": true, "same-origin": true, "strict-origin": true,
		"strict-origin-when-cross-origin": true, "origin": true,
	}
	switch {
	case v == "":
		c.Status = Fail
		c.Detail = "header missing"
		c.Advice = "add: Referrer-Policy: strict-origin-when-cross-origin"
	case strong[v]:
		c.Status = Pass
		c.Detail = v
	case v == "no-referrer-when-downgrade":
		// The browser default; not wrong, just not hardened.
		c.Status = Warn
		c.Detail = v + " (browser default, not hardened)"
		c.Advice = "prefer strict-origin-when-cross-origin"
	default:
		c.Status = Warn
		c.Detail = fmt.Sprintf("unusual value %q", v)
	}
	return c
}

func checkPermissionsPolicy(in Input) Check {
	c := newCheck("permissions-policy", "Permissions-Policy", 5)
	v := in.Headers.Get("Permissions-Policy")
	if v == "" {
		c.Status = Fail
		c.Detail = "header missing"
		c.Advice = "add a Permissions-Policy restricting powerful features, e.g. camera=(), microphone=()"
		return c
	}
	c.Status = Pass
	c.Detail = v
	return c
}

func checkCrossOrigin(in Input) Check {
	c := newCheck("cross-origin", "Cross-Origin-Opener/Embedder/Resource-Policy", 10)
	coop := in.Headers.Get("Cross-Origin-Opener-Policy")
	coep := in.Headers.Get("Cross-Origin-Embedder-Policy")
	corp := in.Headers.Get("Cross-Origin-Resource-Policy")
	missing := []string{}
	if coop == "" {
		missing = append(missing, "Cross-Origin-Opener-Policy")
	}
	if coep == "" {
		missing = append(missing, "Cross-Origin-Embedder-Policy")
	}
	if corp == "" {
		missing = append(missing, "Cross-Origin-Resource-Policy")
	}
	switch len(missing) {
	case 0:
		c.Status = Pass
		c.Detail = fmt.Sprintf("COOP=%s, COEP=%s, CORP=%s", coop, coep, corp)
	case 3:
		c.Status = Fail
		c.Detail = "all three cross-origin headers missing"
		c.Advice = "add COOP: same-origin and COEP: require-corp to enable cross-origin isolation"
	default:
		c.Status = Warn
		c.Detail = "missing: " + strings.Join(missing, ", ")
	}
	return c
}

func checkServerLeak(in Input) Check {
	c := newCheck("server-leak", "Server information disclosure", 5)
	leaks := []string{}
	if v := in.Headers.Get("Server"); v != "" {
		leaks = append(leaks, "Server: "+v)
	}
	if v := in.Headers.Get("X-Powered-By"); v != "" {
		leaks = append(leaks, "X-Powered-By: "+v)
	}
	if v := in.Headers.Get("X-AspNet-Version"); v != "" {
		leaks = append(leaks, "X-AspNet-Version: "+v)
	}
	if len(leaks) == 0 {
		c.Status = Pass
		c.Detail = "no version-disclosing headers"
		return c
	}
	c.Status = Warn
	c.Detail = "exposes: " + strings.Join(leaks, "; ")
	c.Advice = "strip Server / X-Powered-By version details at the proxy"
	return c
}

func checkCookies(in Input) Check {
	c := newCheck("cookies", "Cookie flags (Secure, HttpOnly, SameSite)", 10)
	cookies := in.Headers.Values("Set-Cookie")
	if len(cookies) == 0 {
		c.Status = Skip
		c.Detail = "no Set-Cookie headers in this response"
		return c
	}
	bad := []string{}
	for _, raw := range cookies {
		name := strings.SplitN(raw, "=", 2)[0]
		lower := strings.ToLower(raw)
		flags := []string{}
		if in.Secure && !strings.Contains(lower, "secure") {
			flags = append(flags, "Secure")
		}
		if !strings.Contains(lower, "httponly") {
			flags = append(flags, "HttpOnly")
		}
		if !strings.Contains(lower, "samesite") {
			flags = append(flags, "SameSite")
		}
		if len(flags) > 0 {
			bad = append(bad, name+" ("+strings.Join(flags, ", ")+" missing)")
		}
	}
	if len(bad) == 0 {
		c.Status = Pass
		c.Detail = fmt.Sprintf("%d cookie(s), all flags set", len(cookies))
		return c
	}
	c.Status = Fail
	c.Detail = fmt.Sprintf("%d of %d cookie(s) missing flags: %s", len(bad), len(cookies), strings.Join(bad, "; "))
	c.Advice = "set Secure, HttpOnly and SameSite=Lax (or Strict) on every cookie"
	return c
}

func checkHTTPSRedirect(in Input) Check {
	c := newCheck("https-redirect", "HTTP redirects to HTTPS", 5)
	// Only meaningful when the scan started on plain HTTP.
	if len(in.Chain) == 0 || in.Chain[0].Secure {
		c.Status = Skip
		c.Detail = "scan started on HTTPS"
		return c
	}
	if in.Secure {
		c.Status = Pass
		c.Detail = "plain HTTP redirected to HTTPS"
		return c
	}
	c.Status = Fail
	c.Detail = "plain HTTP does not redirect to HTTPS"
	c.Advice = "redirect all HTTP traffic to HTTPS with a 301"
	return c
}

// parseDirectives splits a semicolon-separated header value into a
// lower-cased key map (e.g. "max-age=31536000; includeSubDomains").
func parseDirectives(v string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, val, _ := strings.Cut(part, "=")
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(val)
	}
	return out
}
