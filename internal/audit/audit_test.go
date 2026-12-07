package audit

import (
	"net/http"
	"testing"
)

func headers(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

// perfectHeaders is a response that should score 100.
func perfectHeaders() http.Header {
	return headers(
		"Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload",
		"Content-Security-Policy", "default-src 'self'",
		"X-Frame-Options", "DENY",
		"X-Content-Type-Options", "nosniff",
		"Referrer-Policy", "strict-origin-when-cross-origin",
		"Permissions-Policy", "camera=(), microphone=()",
		"Cross-Origin-Opener-Policy", "same-origin",
		"Cross-Origin-Embedder-Policy", "require-corp",
		"Cross-Origin-Resource-Policy", "same-origin",
	)
}

func baseInput(h http.Header) Input {
	return Input{
		URL:     "https://example.com",
		Final:   "https://example.com",
		Status:  200,
		Secure:  true,
		Headers: h,
		Chain:   []Hop{{URL: "https://example.com", StatusCode: 200, Secure: true}},
		Elapsed: "12ms",
	}
}

func find(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found", id)
	return Check{}
}

func TestPerfectSiteScores100(t *testing.T) {
	r := Audit(baseInput(perfectHeaders()))
	if r.Score != 100 {
		t.Fatalf("expected score 100, got %d", r.Score)
	}
	if r.Grade != "A+" {
		t.Fatalf("expected grade A+, got %s", r.Grade)
	}
	for _, c := range r.Checks {
		if c.Status == Fail {
			t.Errorf("check %s unexpectedly failed: %s", c.ID, c.Detail)
		}
	}
}

func TestEmptyHeadersScoresZero(t *testing.T) {
	// With no headers at all, the only passing check is "no version leak"
	// (5 of 85 counted weight), so the score is 5, not 0.
	r := Audit(baseInput(headers()))
	if r.Score != 5 {
		t.Fatalf("expected score 5, got %d", r.Score)
	}
	if r.Grade != "F" {
		t.Fatalf("expected grade F, got %s", r.Grade)
	}
	if got := find(t, r, "hsts").Status; got != Fail {
		t.Errorf("hsts: expected fail, got %s", got)
	}
	if got := find(t, r, "csp").Status; got != Fail {
		t.Errorf("csp: expected fail, got %s", got)
	}
}

func TestHSTSShortMaxAgeWarns(t *testing.T) {
	h := perfectHeaders()
	h.Set("Strict-Transport-Security", "max-age=86400")
	r := Audit(baseInput(h))
	c := find(t, r, "hsts")
	if c.Status != Warn {
		t.Fatalf("expected warn, got %s", c.Status)
	}
	if c.Earned != c.Weight/2 {
		t.Fatalf("warn should earn half weight: got %d/%d", c.Earned, c.Weight)
	}
}

func TestHSTSWithoutSubdomainsWarns(t *testing.T) {
	h := perfectHeaders()
	h.Set("Strict-Transport-Security", "max-age=31536000")
	r := Audit(baseInput(h))
	if got := find(t, r, "hsts").Status; got != Warn {
		t.Fatalf("expected warn, got %s", got)
	}
}

func TestHSTSSkippedOnPlainHTTP(t *testing.T) {
	in := baseInput(perfectHeaders())
	in.Secure = false
	in.URL = "http://example.com"
	in.Final = "http://example.com"
	in.Chain = []Hop{{URL: "http://example.com", StatusCode: 200, Secure: false}}
	r := Audit(in)
	if got := find(t, r, "hsts").Status; got != Skip {
		t.Fatalf("expected skip, got %s", got)
	}
}

func TestCSPUnsafeInlineWarns(t *testing.T) {
	h := perfectHeaders()
	h.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
	r := Audit(baseInput(h))
	if got := find(t, r, "csp").Status; got != Warn {
		t.Fatalf("expected warn, got %s", got)
	}
}

func TestFrameOptionsCoveredByCSP(t *testing.T) {
	h := perfectHeaders()
	h.Del("X-Frame-Options")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	r := Audit(baseInput(h))
	if got := find(t, r, "frame-options").Status; got != Pass {
		t.Fatalf("expected pass via frame-ancestors, got %s", got)
	}
}

func TestFrameOptionsBadValueWarns(t *testing.T) {
	h := perfectHeaders()
	h.Set("X-Frame-Options", "ALLOW-FROM https://example.com")
	r := Audit(baseInput(h))
	if got := find(t, r, "frame-options").Status; got != Warn {
		t.Fatalf("expected warn, got %s", got)
	}
}

func TestReferrerPolicyDefaultWarns(t *testing.T) {
	h := perfectHeaders()
	h.Set("Referrer-Policy", "no-referrer-when-downgrade")
	r := Audit(baseInput(h))
	if got := find(t, r, "referrer-policy").Status; got != Warn {
		t.Fatalf("expected warn, got %s", got)
	}
}

func TestCrossOriginPartialWarns(t *testing.T) {
	h := perfectHeaders()
	h.Del("Cross-Origin-Embedder-Policy")
	r := Audit(baseInput(h))
	c := find(t, r, "cross-origin")
	if c.Status != Warn {
		t.Fatalf("expected warn, got %s", c.Status)
	}
}

func TestServerLeakWarns(t *testing.T) {
	h := perfectHeaders()
	h.Set("Server", "nginx/1.24.0")
	h.Set("X-Powered-By", "PHP/8.2.0")
	r := Audit(baseInput(h))
	c := find(t, r, "server-leak")
	if c.Status != Warn {
		t.Fatalf("expected warn, got %s", c.Status)
	}
	if c.Earned != c.Weight/2 {
		t.Fatalf("warn should earn half weight: got %d/%d", c.Earned, c.Weight)
	}
}

func TestCookiesAllFlagsPass(t *testing.T) {
	h := perfectHeaders()
	h.Add("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
	r := Audit(baseInput(h))
	if got := find(t, r, "cookies").Status; got != Pass {
		t.Fatalf("expected pass, got %s", got)
	}
}

func TestCookiesMissingFlagsFail(t *testing.T) {
	h := perfectHeaders()
	h.Add("Set-Cookie", "session=abc; Path=/")
	r := Audit(baseInput(h))
	c := find(t, r, "cookies")
	if c.Status != Fail {
		t.Fatalf("expected fail, got %s", c.Status)
	}
}

func TestCookiesSkippedWhenNone(t *testing.T) {
	r := Audit(baseInput(perfectHeaders()))
	if got := find(t, r, "cookies").Status; got != Skip {
		t.Fatalf("expected skip, got %s", got)
	}
}

func TestHTTPSRedirectPass(t *testing.T) {
	in := baseInput(perfectHeaders())
	in.URL = "http://example.com"
	in.Chain = []Hop{
		{URL: "http://example.com", StatusCode: 301, Secure: false},
		{URL: "https://example.com", StatusCode: 200, Secure: true},
	}
	r := Audit(in)
	if got := find(t, r, "https-redirect").Status; got != Pass {
		t.Fatalf("expected pass, got %s", got)
	}
}

func TestHTTPSRedirectFail(t *testing.T) {
	in := baseInput(perfectHeaders())
	in.Secure = false
	in.URL = "http://example.com"
	in.Final = "http://example.com"
	in.Chain = []Hop{{URL: "http://example.com", StatusCode: 200, Secure: false}}
	r := Audit(in)
	if got := find(t, r, "https-redirect").Status; got != Fail {
		t.Fatalf("expected fail, got %s", got)
	}
}

func TestGradeBoundaries(t *testing.T) {
	cases := []struct {
		score int
		grade string
	}{
		{100, "A+"}, {95, "A+"}, {94, "A"}, {90, "A"}, {89, "B"},
		{80, "B"}, {79, "C"}, {70, "C"}, {69, "D"}, {60, "D"}, {59, "F"}, {0, "F"},
	}
	for _, tc := range cases {
		if got := Grade(tc.score); got != tc.grade {
			t.Errorf("Grade(%d) = %s, want %s", tc.score, got, tc.grade)
		}
	}
}

func TestParseDirectives(t *testing.T) {
	d := parseDirectives("max-age=31536000; includeSubDomains; preload")
	if d["max-age"] != "31536000" {
		t.Errorf("max-age = %q", d["max-age"])
	}
	if _, ok := d["includesubdomains"]; !ok {
		t.Error("includeSubDomains not parsed")
	}
	if _, ok := d["preload"]; !ok {
		t.Error("preload not parsed")
	}
}
