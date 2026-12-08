// headercheck worker: asks the api for a pending scan, checks the site's
// security headers and TLS certificate, then sends the result back.
//
// Usage:
//
//	worker            run the job loop (needs API_URL and WORKER_TOKEN)
//	worker check URL  check one URL and print the result (no api needed)
//	worker version    print the build version
//
// Env: API_URL (default http://api:8000), WORKER_TOKEN, POLL_INTERVAL (default 3s),
// ALLOWED_PRIVATE_HOSTS (comma list of hosts that may resolve to private IPs).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "dev" // set at build time: -ldflags "-X main.version=..."

type job struct {
	ID  int64  `json:"id"`
	URL string `json:"url"`
}

type check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

type report struct {
	Grade  string         `json:"grade,omitempty"`
	Score  int            `json:"score"`
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	allowed := splitList(os.Getenv("ALLOWED_PRIVATE_HOSTS"))

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println(version)
			return
		case "check":
			if len(os.Args) != 3 {
				fmt.Fprintln(os.Stderr, "usage: worker check URL")
				os.Exit(2)
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(scan(context.Background(), os.Args[2], allowed))
			return
		default:
			fmt.Fprintln(os.Stderr, "usage: worker [check URL | version]")
			os.Exit(2)
		}
	}

	apiURL := strings.TrimRight(getenv("API_URL", "http://api:8000"), "/")
	token := os.Getenv("WORKER_TOKEN")
	if token == "" {
		log.Fatal("WORKER_TOKEN is required")
	}
	interval, err := time.ParseDuration(getenv("POLL_INTERVAL", "3s"))
	if err != nil {
		log.Fatalf("bad POLL_INTERVAL: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	log.Printf("worker %s started, api=%s", version, apiURL)

	for ctx.Err() == nil {
		j, err := claim(ctx, apiURL, token)
		if err != nil {
			log.Printf("claim failed: %v", err)
		}
		if j == nil {
			wait(ctx, interval)
			continue
		}
		log.Printf("job %d: checking %s", j.ID, j.URL)
		r := scan(ctx, j.URL, allowed)
		if err := send(ctx, apiURL, token, j.ID, r); err != nil {
			log.Printf("job %d: saving result failed: %v", j.ID, err)
		} else if r.Error != "" {
			log.Printf("job %d: failed: %s", j.ID, r.Error)
		} else {
			log.Printf("job %d: grade %s (%d)", j.ID, r.Grade, r.Score)
		}
	}
	log.Print("worker stopped")
}

// ---------- talking to the api ----------

var apiClient = &http.Client{Timeout: 10 * time.Second}

func claim(ctx context.Context, apiURL, token string) (*job, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/internal/jobs/claim", nil)
	req.Header.Set("X-Worker-Token", token)
	resp, err := apiClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
		var j job
		if err := json.NewDecoder(resp.Body).Decode(&j); err != nil {
			return nil, err
		}
		return &j, nil
	default:
		return nil, fmt.Errorf("api answered %s", resp.Status)
	}
}

func send(ctx context.Context, apiURL, token string, id int64, r report) error {
	body, _ := json.Marshal(r)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/internal/jobs/%d/result", apiURL, id), bytes.NewReader(body))
	req.Header.Set("X-Worker-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("api answered %s", resp.Status)
	}
	return nil
}

// ---------- checking a site ----------

func scan(ctx context.Context, rawURL string, allowedHosts []string) report {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return report{Error: "invalid url"}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	req.Header.Set("User-Agent", "headercheck/"+version)
	resp, err := guardedClient(resolve(allowedHosts)).Do(req)
	if err != nil {
		return report{Error: shorten(err.Error())}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	checks, certDays := grade(resp)
	score := 0
	for _, c := range checks {
		if c.Passed {
			score += c.Points
		}
	}
	result := map[string]any{
		"final_url":   resp.Request.URL.String(),
		"status_code": resp.StatusCode,
		"checks":      checks,
	}
	if certDays != nil {
		result["cert_days_left"] = *certDays
	}
	return report{Grade: letter(score), Score: score, Result: result}
}

func grade(resp *http.Response) ([]check, *int) {
	h := resp.Header
	var checks []check
	add := func(name string, points int, passed bool, detail string) {
		checks = append(checks, check{Name: name, Points: points, Passed: passed, Detail: detail})
	}

	isHTTPS := resp.TLS != nil
	add("HTTPS", 15, isHTTPS, "site is served over https")

	var certDays *int
	if isHTTPS && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		pool := x509.NewCertPool()
		for _, c := range resp.TLS.PeerCertificates[1:] {
			pool.AddCert(c)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{DNSName: resp.Request.URL.Hostname(), Intermediates: pool})
		detail := "certificate is trusted"
		if verr != nil {
			detail = shorten(verr.Error())
		}
		add("Trusted certificate", 15, verr == nil, detail)
		days := int(time.Until(leaf.NotAfter).Hours() / 24)
		certDays = &days
		add("Certificate valid > 14 days", 5, days > 14, fmt.Sprintf("%d days left", days))
	} else {
		add("Trusted certificate", 15, false, "no https")
		add("Certificate valid > 14 days", 5, false, "no https")
	}

	hsts := h.Get("Strict-Transport-Security")
	add("Strict-Transport-Security", 15, isHTTPS && hstsMaxAge(hsts) >= 15552000,
		valueOr(hsts, "missing (needs max-age >= 15552000 over https)"))

	csp := h.Get("Content-Security-Policy")
	add("Content-Security-Policy", 15, csp != "", valueOr(csp, "missing"))

	xcto := h.Get("X-Content-Type-Options")
	add("X-Content-Type-Options", 10, strings.EqualFold(xcto, "nosniff"), valueOr(xcto, "missing (should be nosniff)"))

	xfo := strings.ToUpper(h.Get("X-Frame-Options"))
	frameOK := xfo == "DENY" || xfo == "SAMEORIGIN" || strings.Contains(csp, "frame-ancestors")
	add("Clickjacking protection", 10, frameOK, valueOr(h.Get("X-Frame-Options"), "no X-Frame-Options or CSP frame-ancestors"))

	rp := h.Get("Referrer-Policy")
	add("Referrer-Policy", 5, rp != "", valueOr(rp, "missing"))

	pp := h.Get("Permissions-Policy")
	add("Permissions-Policy", 5, pp != "", valueOr(pp, "missing"))

	server := h.Get("Server")
	add("Server version hidden", 5, !strings.ContainsAny(server, "0123456789"), valueOr(server, "no Server header"))

	return checks, certDays
}

func letter(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func hstsMaxAge(v string) int {
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(strings.ToLower(part))
		if n, ok := strings.CutPrefix(part, "max-age="); ok {
			age, _ := strconv.Atoi(strings.Trim(n, `"`))
			return age
		}
	}
	return 0
}

// ---------- SSRF guard ----------

// guardedClient only connects to public IPs (plus the allowed ones), checked
// after DNS lookup, so tricks like a domain that points to 127.0.0.1 fail.
func guardedClient(allowedIPs map[string]bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return fmt.Errorf("bad address %q", host)
			}
			if allowedIPs[ip.String()] || isPublic(ip) {
				return nil
			}
			return fmt.Errorf("blocked: %s is not a public address", ip)
		},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DisableKeepAlives:     true,
		// We only read headers. The certificate is verified by hand in grade()
		// so an untrusted cert lowers the score instead of failing the scan.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402
	}
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func isPublic(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}

func resolve(hosts []string) map[string]bool {
	ips := map[string]bool{}
	for _, h := range hosts {
		addrs, err := net.LookupIP(h)
		if err != nil {
			log.Printf("allowed host %s: %v", h, err)
			continue
		}
		for _, a := range addrs {
			ips[a.String()] = true
		}
	}
	return ips
}

// ---------- small helpers ----------

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func valueOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return shorten(v)
}

func shorten(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
