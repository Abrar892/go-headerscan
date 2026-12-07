package fetch

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Hop records one step of the redirect chain.
type Hop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Secure     bool   `json:"secure"`
}

// Result is what a fetch returns: the final response headers plus the
// redirect chain that led to them.
type Result struct {
	FinalURL string      `json:"final_url"`
	Status   int         `json:"status"`
	Headers  http.Header `json:"-"`
	Chain    []Hop       `json:"redirect_chain"`
	Secure   bool        `json:"secure"`
	Duration time.Duration
}

// Client fetches a URL and records the redirect chain. Redirects are
// followed manually (one request per hop) so the status code of every hop
// is known exactly, instead of relying on the default client's silent
// redirect handling.
type Client struct {
	Timeout      time.Duration
	UserAgent    string
	MaxRedirects int
	HTTPClient   *http.Client // optional override, used by tests
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{
		Timeout: c.Timeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		// Never follow redirects automatically; Fetch handles them hop by hop.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Fetch performs a GET and returns the final headers and redirect chain.
// The response body is drained (capped at 1 MiB) and discarded so the
// scan stays cheap on large pages.
func (c *Client) Fetch(ctx context.Context, rawURL string) (*Result, error) {
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	if c.MaxRedirects <= 0 {
		c.MaxRedirects = 10
	}
	if c.UserAgent == "" {
		c.UserAgent = "headerscan/1.0 (+https://github.com/Abrar892/go-headerscan)"
	}

	hc := c.httpClient()
	start := time.Now()
	current := rawURL
	var chain []Hop

	for i := 0; i <= c.MaxRedirects; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("User-Agent", c.UserAgent)

		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", current, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		u, _ := url.Parse(current)
		secure := u != nil && strings.EqualFold(u.Scheme, "https")
		chain = append(chain, Hop{URL: current, StatusCode: resp.StatusCode, Secure: secure})

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			if loc == "" {
				return nil, fmt.Errorf("%s returned %d without a Location header", current, resp.StatusCode)
			}
			next, err := u.Parse(loc)
			if err != nil {
				return nil, fmt.Errorf("bad redirect target %q: %w", loc, err)
			}
			if i == c.MaxRedirects {
				return nil, fmt.Errorf("too many redirects (max %d)", c.MaxRedirects)
			}
			current = next.String()
			continue
		}

		return &Result{
			FinalURL: current,
			Status:   resp.StatusCode,
			Headers:  resp.Header,
			Chain:    chain,
			Secure:   secure,
			Duration: time.Since(start),
		}, nil
	}
	return nil, fmt.Errorf("too many redirects (max %d)", c.MaxRedirects)
}
