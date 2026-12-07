package fetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFetchNoRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	c := &Client{Timeout: 5 * time.Second}
	res, err := c.Fetch(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if res.Status != 200 {
		t.Fatalf("expected status 200, got %d", res.Status)
	}
	if res.Headers.Get("X-Test") != "yes" {
		t.Fatal("expected X-Test header to survive")
	}
	if len(res.Chain) != 1 {
		t.Fatalf("expected 1 hop, got %d", len(res.Chain))
	}
	if res.FinalURL != srv.URL {
		t.Fatalf("expected final URL %s, got %s", srv.URL, res.FinalURL)
	}
}

func TestFetchFollowsRedirectChain(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/b", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/c", http.StatusFound)
	})
	mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Final", "1")
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &Client{Timeout: 5 * time.Second}
	res, err := c.Fetch(context.Background(), srv.URL+"/a")
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if res.Status != 200 {
		t.Fatalf("expected final status 200, got %d", res.Status)
	}
	if len(res.Chain) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(res.Chain))
	}
	if res.Chain[0].StatusCode != 301 || res.Chain[1].StatusCode != 302 || res.Chain[2].StatusCode != 200 {
		t.Fatalf("unexpected chain statuses: %+v", res.Chain)
	}
	if res.Headers.Get("X-Final") != "1" {
		t.Fatal("expected final response headers")
	}
}

func TestFetchRedirectLoopErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	c := &Client{Timeout: 5 * time.Second, MaxRedirects: 3}
	_, err := c.Fetch(context.Background(), srv.URL+"/loop")
	if err == nil {
		t.Fatal("expected redirect-limit error, got nil")
	}
}

func TestFetchMissingLocationErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMovedPermanently) // no Location header
	}))
	defer srv.Close()

	c := &Client{Timeout: 5 * time.Second}
	_, err := c.Fetch(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("expected error for redirect without Location, got nil")
	}
}

func TestFetchConnectionRefused(t *testing.T) {
	c := &Client{Timeout: 2 * time.Second}
	_, err := c.Fetch(context.Background(), "http://127.0.0.1:1/")
	if err == nil {
		t.Fatal("expected connection error, got nil")
	}
}

func TestFetchRelativeRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "final", http.StatusFound) // relative
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := &Client{Timeout: 5 * time.Second}
	res, err := c.Fetch(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if res.Status != 200 {
		t.Fatalf("expected 200, got %d", res.Status)
	}
}
