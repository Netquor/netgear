// Package detect works out which management interface an address serves.
//
// The three UI families NETGEAR ships all answer on port 80 and all present a
// login page, but nothing in the HTTP response says which family it is: the
// login path and the password field are the only clues. Posting the wrong one
// is not a clean 404 either. A Plus switch closes the connection when it is
// handed the ProSAFE 5.4 login path, which surfaces as a bare "EOF" and reads
// like a network fault.
//
// Detect reads the unauthenticated root page and names the family from its
// login form. That is one request with no credentials, so it can run before the
// password prompt.
package detect

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Family names a management interface.
type Family string

const (
	// Unknown means the root page carried none of the markers below.
	Unknown Family = ""
	// ProSafe54 is the frameset UI under /base/, firmware 5.4.x.
	ProSafe54 Family = "prosafe-5.4"
	// ProSafe63 is the grid form UI, firmware 6.3.x.
	ProSafe63 Family = "prosafe-6.3"
	// Plus is the small web UI that posts to *.cgi with a per-session hash.
	Plus Family = "plus"
)

// Result is what the root page said about the device.
type Result struct {
	Family Family
	// Login is the path of the form that sets the session cookie, empty when
	// the family was not recognised.
	Login string
	// Field is the password field that path expects.
	Field string
	// Status is the HTTP status of the root page.
	Status int
	// Note explains an Unknown result in terms of what the page did contain.
	Note string
}

// Classify names the family from a root page. It is deliberately string based:
// the pages are hand-written HTML and every family keeps its login form action
// stable across models and firmware revisions.
func Classify(page string) Result {
	s := strings.ToLower(page)
	switch {
	case strings.Contains(s, "cheetah_login.html"):
		return Result{Family: ProSafe63, Login: "/base/cheetah_login.html", Field: "pwd"}
	case strings.Contains(s, "main_login.html"):
		return Result{Family: ProSafe54, Login: "/base/main_login.html", Field: "pwd"}
	case strings.Contains(s, "login.cgi"), strings.Contains(s, "prosafe plus"):
		return Result{Family: Plus, Login: "/login.cgi", Field: "password"}
	}
	return Result{Note: describe(s)}
}

// describe says what the page looks like, so an unrecognised device produces a
// report someone can act on instead of "unknown".
func describe(s string) string {
	var hints []string
	for _, probe := range []struct{ marker, what string }{
		{"<title>", "a title"},
		{"prosafe", "\"prosafe\" in the text"},
		{"sign in", "a sign-in form"},
		{"password", "a password field"},
	} {
		if strings.Contains(s, probe.marker) {
			hints = append(hints, probe.what)
		}
	}
	if len(s) == 0 {
		return "the page was empty"
	}
	if len(hints) == 0 {
		return fmt.Sprintf("%d bytes, with no login form this tool knows", len(s))
	}
	return fmt.Sprintf("%d bytes containing %s, but no known login form", len(s), strings.Join(hints, ", "))
}

// Options configures Probe.
type Options struct {
	// Timeout bounds the request. Default 10s.
	Timeout time.Duration
	// Insecure skips TLS verification, for a switch behind an HTTPS proxy.
	Insecure bool
}

// ErrNoAnswer is returned when the root page could not be fetched at all.
var ErrNoAnswer = errors.New("detect: no answer from the root page")

// Probe fetches the root page and classifies it. It sends no credentials.
func Probe(ctx context.Context, host string, opt Options) (Result, error) {
	if strings.TrimSpace(host) == "" {
		return Result{}, errors.New("detect: no host given")
	}
	base, err := normalize(host)
	if err != nil {
		return Result{}, err
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	if opt.Insecure {
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+"/", nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", "netgear-cli")
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrNoAnswer, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil && len(body) == 0 {
		return Result{}, fmt.Errorf("%w: %v", ErrNoAnswer, err)
	}
	res := Classify(string(body))
	res.Status = resp.StatusCode
	if res.Family == Unknown && res.Status != http.StatusOK {
		res.Note = fmt.Sprintf("HTTP %d, %s", resp.StatusCode, res.Note)
	}
	return res, nil
}

// normalize turns "host", "host:80" or "http://host:80/base/" into a base URL.
func normalize(host string) (*url.URL, error) {
	h := strings.TrimSpace(host)
	if !strings.Contains(h, "://") {
		h = "http://" + h
	}
	u, err := url.Parse(h)
	if err != nil {
		return nil, fmt.Errorf("detect: %q is not an address: %w", host, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("detect: %q has no host", host)
	}
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return u, nil
}

// Command names the command group that speaks to this family.
func (r Result) Command() string {
	switch r.Family {
	case Plus:
		return "plus"
	case ProSafe54, ProSafe63:
		return "prosafe"
	}
	return ""
}
