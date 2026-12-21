package scanner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unidoc/unisupply/internal/netlog"
)

func TestHTTPClient_BodyCappedAtMaxBytes(t *testing.T) {
	const maxBytes = 1024
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Send 10 * maxBytes worth of payload.
		w.WriteHeader(http.StatusOK)
		payload := bytes.Repeat([]byte("a"), 10*maxBytes)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	c := NewClient(ClientOptions{})
	host := mustHost(t, srv.URL)
	body, resp, err := c.Get(context.Background(), srv.URL, GetOptions{
		Host:     host,
		MaxBytes: maxBytes,
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if int64(len(body)) != maxBytes {
		t.Fatalf("body len = %d, want %d", len(body), maxBytes)
	}
}

func TestHTTPClient_HostPinRejectsMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(ClientOptions{})
	_, _, err := c.Get(context.Background(), srv.URL, GetOptions{
		Host: "evil.example.com",
	})
	if err == nil {
		t.Fatal("expected host pin mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "host pin mismatch") {
		t.Fatalf("expected host pin error, got: %v", err)
	}
}

func TestHTTPClient_RedirectsBlocked(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	c := NewClient(ClientOptions{})
	_, resp, err := c.Get(context.Background(), redirector.URL, GetOptions{
		Host: mustHost(t, redirector.URL),
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected to see 302 (redirect not followed), got %d", resp.StatusCode)
	}
	if targetHit.Load() {
		t.Fatal("target server was hit — redirect was followed")
	}
}

// captureTransport records every request that reaches the inner transport.
// Used to verify hostPinTransport rejects BEFORE the inner transport runs,
// so Authorization is never sent to a mismatched host.
type captureTransport struct {
	requests []*http.Request
}

func (ct *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone to preserve headers — req is mutated downstream.
	clone := req.Clone(req.Context())
	ct.requests = append(ct.requests, clone)
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     http.Header{},
	}, nil
}

func TestHTTPClient_AuthNotSentOnHostMismatch(t *testing.T) {
	capture := &captureTransport{}
	c := NewClient(ClientOptions{})
	c.Transport = capture

	_, _, err := c.Get(context.Background(), "https://attacker.example.com/secret", GetOptions{
		Host:       "trusted.example.com",
		AuthHeader: "Bearer super-secret-token",
	})
	if err == nil {
		t.Fatal("expected host pin mismatch error, got nil")
	}
	if len(capture.requests) != 0 {
		t.Fatalf("inner transport was called %d times — auth would have leaked", len(capture.requests))
	}
}

func TestHTTPClient_AuthSentWhenHostMatches(t *testing.T) {
	capture := &captureTransport{}
	c := NewClient(ClientOptions{})
	c.Transport = capture

	_, _, err := c.Get(context.Background(), "https://trusted.example.com/data", GetOptions{
		Host:       "trusted.example.com",
		AuthHeader: "Bearer good-token",
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(capture.requests) != 1 {
		t.Fatalf("inner transport called %d times, want 1", len(capture.requests))
	}
	got := capture.requests[0].Header.Get("Authorization")
	if got != "Bearer good-token" {
		t.Fatalf("Authorization header = %q, want %q", got, "Bearer good-token")
	}
}

func TestHTTPClient_TimeoutEnforced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(ClientOptions{Timeout: 50 * time.Millisecond})
	_, _, err := c.Get(context.Background(), srv.URL, GetOptions{
		Host: mustHost(t, srv.URL),
	})
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	// http.Client.Timeout wraps the underlying cancel as context.DeadlineExceeded.
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "Client.Timeout") {
		t.Fatalf("expected deadline-exceeded/timeout, got: %v", err)
	}
}

// ClientOptions.Timeout bounds one request and nothing else: it fires on a context with no deadline, and a shorter
// deadline on the scan's context still wins over a longer Timeout. A caller must therefore pass its scan limit as the
// context deadline, not as the timeout.
func TestHTTPClient_TimeoutIsPerRequestAndTheContextDeadlineStillWins(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// never answers; release only lets the server shut down when a request outlives its limit
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	host := mustHost(t, srv.URL)

	// get runs the request off the test goroutine, so a client with no limit fails the test instead of hanging it.
	get := func(t *testing.T, ctx context.Context, c *Client) (time.Duration, error) {
		type result struct{ err error }
		done := make(chan result, 1)
		start := time.Now()
		go func() {
			_, _, err := c.Get(ctx, srv.URL, GetOptions{Host: host})
			done <- result{err}
		}()
		select {
		case r := <-done:
			return time.Since(start), r.err
		case <-time.After(2 * time.Second):
			t.Fatal("the request was still running after 2s: nothing bounded it")
			return 0, nil
		}
	}

	t.Run("client timeout fires without a context deadline", func(t *testing.T) {
		c := NewClient(ClientOptions{Timeout: 200 * time.Millisecond})
		_, err := get(t, context.Background(), c)
		// The context has no deadline, so a deadline error can only be the client's own timeout. net/http words it
		// either way ("... (Client.Timeout exceeded ...)" or a plain "context deadline exceeded"), so match the error.
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the client's own timeout", err)
		}
	})

	t.Run("context deadline wins over a longer client timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		c := NewClient(ClientOptions{Timeout: 10 * time.Second})
		_, err := get(t, ctx, c)
		if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Client.Timeout") {
			t.Errorf("err = %v, want the context's deadline, not the client's timeout", err)
		}
	})
}

func TestHTTPClient_HostMatchesIgnoresPort(t *testing.T) {
	if !hostMatches("example.com:8080", "example.com") {
		t.Error("host-with-port should match host-without-port")
	}
	if !hostMatches("Example.COM", "example.com") {
		t.Error("host match should be case-insensitive")
	}
	if hostMatches("evil.com", "good.com") {
		t.Error("different hosts must not match")
	}
	// IPv6 literals must round-trip through net.SplitHostPort and bracket-strip.
	if !hostMatches("[::1]:8080", "[::1]") {
		t.Error("IPv6 host-with-port should match bracketed IPv6 without port")
	}
	if !hostMatches("[::1]:8080", "::1") {
		t.Error("IPv6 host-with-port should match unbracketed IPv6 without port")
	}
	if !hostMatches("[2001:db8::1]:443", "2001:db8::1") {
		t.Error("IPv6 host-with-port should match canonical IPv6 host")
	}
	if hostMatches("[::1]:80", "[::2]") {
		t.Error("different IPv6 hosts must not match")
	}
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u.Host
}

// TestHTTPClient_PurposeReachesNetlog verifies the --network-log wiring:
// GetOptions.Purpose must travel through the request context so the netlog
// transport can label the line. Without a purpose the line falls back to
// the host-derived label.
func TestHTTPClient_PurposeReachesNetlog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host := mustHost(t, srv.URL)

	tests := []struct {
		name    string
		purpose string
		want    string
	}{
		{"labeled", "maintenance:latest", "maintenance:latest"},
		{"unlabeled", "", "unlabeled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := NewClient(ClientOptions{})
			c.Transport = netlog.NewTransport(http.DefaultTransport, &buf)

			if _, _, err := c.Get(context.Background(), srv.URL, GetOptions{
				Host:    host,
				Purpose: tc.purpose,
			}); err != nil {
				t.Fatalf("Get: %v", err)
			}
			if !strings.Contains(buf.String(), tc.want) {
				t.Errorf("log line %q missing purpose %q", buf.String(), tc.want)
			}
		})
	}
}

// TestHTTPClient_NoLogWhenNetlogDisabled asserts the flag-off path is silent:
// a plain client installs no logging transport at all.
func TestHTTPClient_NoLogWhenNetlogDisabled(t *testing.T) {
	if netlog.Enabled() {
		t.Fatal("netlog must not be enabled unless --network-log is passed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(ClientOptions{})
	if _, _, err := c.Get(context.Background(), srv.URL, GetOptions{
		Host:    mustHost(t, srv.URL),
		Purpose: "maintenance:latest",
	}); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, ok := http.DefaultTransport.(*http.Transport); !ok {
		t.Errorf("http.DefaultTransport was replaced without --network-log: %T", http.DefaultTransport)
	}
}

func TestHTTPClient_APIKeySentWhenHostMatches(t *testing.T) {
	capture := &captureTransport{}
	c := NewClient(ClientOptions{})
	c.Transport = capture

	_, _, err := c.Get(context.Background(), "https://trusted.example.com/data", GetOptions{
		Host:         "trusted.example.com",
		APIKeyHeader: "apiKey",
		APIKey:       "key-abc",
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(capture.requests) != 1 {
		t.Fatalf("inner transport called %d times, want 1", len(capture.requests))
	}
	if got := capture.requests[0].Header.Get("apiKey"); got != "key-abc" {
		t.Fatalf("apiKey header = %q, want key-abc", got)
	}
	if got := capture.requests[0].Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization header = %q, want empty", got)
	}
}

func TestHTTPClient_APIKeyNotSentOnHostMismatch(t *testing.T) {
	capture := &captureTransport{}
	c := NewClient(ClientOptions{})
	c.Transport = capture

	_, _, err := c.Get(context.Background(), "https://attacker.example.com/secret", GetOptions{
		Host:         "trusted.example.com",
		APIKeyHeader: "apiKey",
		APIKey:       "key-abc",
	})
	if err == nil {
		t.Fatal("expected host pin mismatch error, got nil")
	}
	if len(capture.requests) != 0 {
		t.Fatalf("inner transport was called %d times — API key would have leaked", len(capture.requests))
	}
}

func TestHTTPClient_EmptyAPIKeySendsNoHeader(t *testing.T) {
	capture := &captureTransport{}
	c := NewClient(ClientOptions{})
	c.Transport = capture

	_, _, err := c.Get(context.Background(), "https://trusted.example.com/data", GetOptions{
		Host:         "trusted.example.com",
		APIKeyHeader: "apiKey",
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got := capture.requests[0].Header.Get("apiKey"); got != "" {
		t.Fatalf("apiKey header = %q, want empty", got)
	}
}
