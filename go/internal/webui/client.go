// Package webui is the HTTP transport for NETGEAR's embedded web interface.
//
// Every NETGEAR smart switch serves the same kind of management UI: a login
// form that sets a session cookie, server-rendered HTML pages, and forms that
// post back to the page that rendered them. Those details differ between
// firmware families; what they share is this transport.
//
// The package deliberately does no model-specific work. It knows how to open a
// session, fetch a page as text, read the forms off it, and submit one back
// with a set of overridden values. That is the whole contract the drivers need.
package webui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Netquor/netgear/go/internal/htmlx"
)

// Session is one logged-in connection to a switch.
type Session struct {
	// Base is the scheme and authority, without a trailing slash.
	Base *url.URL
	// LoginPath is the form that sets the session cookie.
	LoginPath string
	// PasswordField is the form field the login page expects.
	PasswordField string
	// Referer is sent with form posts. Some firmware rejects a post without
	// one, matching what a browser sends.
	Referer bool

	http     *http.Client
	password string
	user     string
	logf     func(string, ...any)

	// manual cookies are replayed verbatim from the Set-Cookie response
	// header. Go's cookiejar drops a cookie whose value contains a character
	// RFC 6265 forbids; several Plus firmwares hand out exactly such a SID.
	manual  bool
	minimal bool
	mu      sync.Mutex
	cookies map[string]string
	order   []string
}

// Options configures a Session.
type Options struct {
	// Host is an address, with or without scheme, and an optional port.
	Host string
	// Password is the login password. Required.
	Password string
	// User is the login name on firmware that has one. Most ProSAFE
	// switches ignore it.
	User string
	// LoginPath defaults to /base/main_login.html.
	LoginPath string
	// PasswordField defaults to "pwd".
	PasswordField string
	// Timeout is the per-request timeout. Default 15s.
	Timeout time.Duration
	// Insecure skips TLS verification for the self-signed certificate the
	// switch presents.
	Insecure bool
	// Logf receives request traces; nil discards them.
	Logf func(string, ...any)
	// ManualCookies replays Set-Cookie values verbatim instead of relying on
	// net/http/cookiejar, which refuses values that RFC 6265 disallows. The
	// Plus firmware issues such a session cookie.
	ManualCookies bool
	// MinimalLogin posts only the password field. The Plus login form has no
	// hidden error fields and rejects nothing, but a minimal body is what the
	// browser sends.
	MinimalLogin bool
}

// New validates the options and returns a Session. It does not connect.
func New(opt Options) (*Session, error) {
	if strings.TrimSpace(opt.Host) == "" {
		return nil, errors.New("webui: no host given")
	}
	raw := opt.Host
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	base, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("webui: %q: %w", opt.Host, err)
	}
	if base.Host == "" {
		return nil, fmt.Errorf("webui: %q has no host", opt.Host)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("webui: scheme %q is not http or https", base.Scheme)
	}
	base.Path = strings.TrimSuffix(base.Path, "/")

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if opt.ManualCookies {
		// The jar would drop invalid values and then send nothing; replay the
		// headers ourselves instead.
		jar = nil
	}
	var clientJar http.CookieJar
	if jar != nil {
		clientJar = jar
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     false,
		MaxIdleConnsPerHost:   2,
	}
	if opt.Insecure {
		tr.TLSClientConfig = insecureTLS()
	}
	login := opt.LoginPath
	if login == "" {
		login = "/base/main_login.html"
	}
	field := opt.PasswordField
	if field == "" {
		field = "pwd"
	}
	return &Session{
		Base:          base,
		LoginPath:     login,
		PasswordField: field,
		Referer:       true,
		password:      opt.Password,
		user:          opt.User,
		logf:          opt.Logf,
		manual:        opt.ManualCookies,
		minimal:       opt.MinimalLogin,
		cookies:       map[string]string{},
		http: &http.Client{
			Jar:       clientJar,
			Timeout:   timeout,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("webui: too many redirects")
				}
				return nil
			},
		},
	}, nil
}

// Page is one fetched page, decoded to text.
type Page struct {
	Path   string
	Status int
	Body   string
	// Forms are parsed from Body in document order.
	Forms []*htmlx.Form
}

// Form returns form i, or nil when the page has fewer forms.
func (p *Page) Form(i int) *htmlx.Form {
	if i < 0 || i >= len(p.Forms) {
		return nil
	}
	return p.Forms[i]
}

// Text returns the page body, for callers that only need to read it.
func (p *Page) Text() string { return p.Body }

// Login opens a session. NETGEAR firmware answers 200 with a Set-Cookie and no
// redirect, older builds redirect to the shell, so success is judged by the
// cookie first and by a shell probe second.
func (s *Session) Login(ctx context.Context) error {
	if s.password == "" {
		return errors.New("webui: no password supplied")
	}
	// A browser visits the site root first; the login handler hands out a
	// pre-session cookie there and expects that request to have happened.
	if _, err := s.do(ctx, http.MethodGet, "/", nil, false); err != nil {
		return fmt.Errorf("webui: login page: %w", err)
	}
	form := url.Values{}
	form.Set(s.PasswordField, s.password)
	if !s.minimal {
		form.Set("err_flag", "0")
		form.Set("err_msg", "")
		form.Set("login.x", "10")
		form.Set("login.y", "10")
	}
	if s.user != "" {
		form.Set("user", s.user)
		form.Set("username", s.user)
	}
	resp, err := s.do(ctx, http.MethodPost, s.LoginPath, form, false)
	if err != nil {
		return fmt.Errorf("webui: login: %w", err)
	}
	if s.hasSessionCookie() {
		return nil
	}
	if resp.Status >= 300 && resp.Status < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			return nil
		}
	}
	// Last resort: the shell opens only with a valid session.
	if page, err := s.Get(ctx, "/base/web_main.html"); err == nil && looksLoggedIn(page.Body) {
		return nil
	}
	msg := "webui: login rejected"
	if m := errMessage(resp.Body); m != "" {
		msg += ": " + m
	}
	return errors.New(msg)
}

func (s *Session) hasSessionCookie() bool {
	if s.manual {
		s.mu.Lock()
		defer s.mu.Unlock()
		for name := range s.cookies {
			if strings.HasSuffix(strings.ToUpper(name), "SID") {
				return true
			}
		}
		return false
	}
	if s.http.Jar == nil {
		return false
	}
	u := *s.Base
	u.Path = "/"
	cookies := s.http.Jar.Cookies(&u)
	for _, c := range cookies {
		if strings.HasSuffix(strings.ToUpper(c.Name), "SID") && c.Value != "" {
			return true
		}
	}
	return false
}

// StatusError is a response the switch refused with an HTTP status.
type StatusError struct {
	Path   string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("webui: %s: HTTP %d", e.Path, e.Status)
}

// IsNotFound reports whether err is a 404. Firmware families move pages
// between releases, and several models serve only the read/write variant of a
// page, so callers use this to try the other spelling.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}

// Get fetches a page and parses its forms.
func (s *Session) Get(ctx context.Context, path string) (*Page, error) {
	resp, err := s.do(ctx, http.MethodGet, path, nil, true)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, &StatusError{Path: path, Status: resp.Status}
	}
	return pageFrom(path, resp), nil
}

// Submit posts values to a path, keeping the session's cookies.
func (s *Session) Submit(ctx context.Context, path string, values url.Values) (*Page, error) {
	resp, err := s.do(ctx, http.MethodPost, path, values, true)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, &StatusError{Path: path, Status: resp.Status}
	}
	return pageFrom(path, resp), nil
}

// Apply fills in the form the page rendered and posts it back. Values are
// matched by field name; anything not named keeps the value the page shows, so
// checked boxes, selected options and hidden tokens survive.
func (s *Session) Apply(ctx context.Context, path string, formIndex int, values url.Values) (*Page, error) {
	page, err := s.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	form := page.Form(formIndex)
	if form == nil {
		return nil, fmt.Errorf("webui: %s: no form %d (session expired?)", path, formIndex)
	}
	unknown := UnknownFields(form, values)
	if len(unknown) > 0 {
		return nil, fmt.Errorf("webui: %s: unknown field(s) %s; known: %s",
			path, strings.Join(unknown, ", "), strings.Join(FieldNames(form), ", "))
	}
	body := form.Values()
	for k := range values {
		body.Del(k)
	}
	for k, vs := range values {
		for _, v := range vs {
			body.Add(k, v)
		}
	}
	action := form.Action
	if action == "" {
		action = path
	}
	return s.Submit(ctx, resolve(path, action), body)
}

// UnknownFields reports the names in values that the form does not have.
func UnknownFields(form *htmlx.Form, values url.Values) []string {
	known := map[string]bool{}
	for _, f := range form.Fields {
		if f.Name != "" {
			known[f.Name] = true
		}
	}
	var out []string
	for k := range values {
		if !known[k] {
			out = append(out, k)
		}
	}
	return out
}

// FieldNames lists the form's submit-capable field names, deduplicated.
func FieldNames(form *htmlx.Form) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range form.Fields {
		if f.Name == "" || f.Disabled || seen[f.Name] {
			continue
		}
		seen[f.Name] = true
		out = append(out, f.Name)
	}
	return out
}

func pageFrom(path string, resp *Response) *Page {
	return &Page{Path: path, Status: resp.Status, Body: resp.Body,
		Forms: htmlx.Forms(resp.Body)}
}

// Response is the decoded result of one request.
type Response struct {
	Status int
	Header http.Header
	Body   string
}

func (s *Session) do(ctx context.Context, method, path string, form url.Values, allowRedirect bool) (*Response, error) {
	ref := *s.Base
	ref.Path = resolve("/", path)
	ref.RawQuery = ""
	target := ref.String()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "netgear-cli/0.1")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if s.Referer {
		ref := *s.Base
		ref.Path = path
		req.Header.Set("Referer", ref.String())
		req.Header.Set("Origin", s.Base.String())
	}
	if s.manual {
		if c := s.cookieHeader(); c != "" {
			req.Header.Set("Cookie", c)
		}
	}
	if !allowRedirect {
		// Keep the login exchange intact: a redirect here is information,
		// not something to follow.
		client := *s.http
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return s.roundTrip(&client, req, method, path)
	}
	return s.roundTrip(s.http, req, method, path)
}

// rememberCookies records Set-Cookie values verbatim. Only the name/value
// pair is kept; attributes are the browser's business.
func (s *Session) rememberCookies(h http.Header) {
	for _, line := range h.Values("Set-Cookie") {
		pair, _, _ := strings.Cut(line, ";")
		name, val, ok := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			continue
		}
		s.mu.Lock()
		if _, seen := s.cookies[name]; !seen {
			s.order = append(s.order, name)
		}
		s.cookies[name] = val
		s.mu.Unlock()
	}
}

func (s *Session) cookieHeader() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	for _, name := range s.order {
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(s.cookies[name])
	}
	return b.String()
}

// Logout drops the session. The Plus firmware allows exactly one logged-in
// session and holds a stale one open until it times out, so a client that
// exits without this blocks the next run.
func (s *Session) Logout(ctx context.Context, path string) error {
	if path == "" {
		return nil
	}
	_, err := s.do(ctx, http.MethodGet, path, nil, true)
	s.mu.Lock()
	s.cookies = map[string]string{}
	s.order = nil
	s.mu.Unlock()
	return err
}

func (s *Session) roundTrip(client *http.Client, req *http.Request, method, path string) (*Response, error) {
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if s.logf != nil {
			s.logf("%s %s: %v", method, path, err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	if s.manual {
		s.rememberCookies(resp.Header)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if s.logf != nil {
		s.logf("%s %s -> %d, %d bytes, %s", method, path, resp.StatusCode, len(raw),
			time.Since(start).Round(time.Millisecond))
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: Latin1(raw)}, nil
}

// Latin1 decodes a page. Every ProSAFE firmware serves iso-8859-1 and does not
// always say so in the Content-Type header.
func Latin1(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c < 0x80 {
			sb.WriteByte(c)
			continue
		}
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

// resolve turns a form action into an absolute request path. Actions are
// sometimes relative to the page's directory and sometimes absolute.
func resolve(pagePath, action string) string {
	action = strings.TrimSpace(action)
	if i := strings.IndexByte(action, '?'); i >= 0 {
		action = action[:i]
	}
	if action == "" {
		return pagePath
	}
	u, err := url.Parse(action)
	if err != nil {
		return action
	}
	if u.IsAbs() {
		return u.RequestURI()
	}
	basePath := pagePath
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	ref := &url.URL{Path: basePath}
	abs := ref.ResolveReference(u)
	return abs.RequestURI()
}

func looksLoggedIn(body string) bool {
	low := strings.ToLower(body)
	for _, marker := range []string{"headdiv", "<iframe", "waitpreloadpage"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// errMessage pulls the rejection text out of the login page. The firmware
// renders it into a hidden field and redraws the form with it.
func errMessage(body string) string {
	for _, name := range []string{"err_msg", "errorMsg", "errMsg"} {
		if v := inputValue(body, name); v != "" {
			return v
		}
	}
	return ""
}

// inputValue returns the value of the first input element with this name.
func inputValue(body, name string) string {
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		if n, _ := t.Attr("name"); !strings.EqualFold(n, name) {
			continue
		}
		v, _ := t.Attr("value")
		return htmlx.Clean(v)
	}
	return ""
}

// Failure is an error the switch reported on a page rather than in the HTTP
// status. The firmware returns 200 and paints a red message.
type Failure struct {
	Path    string
	Message string
}

func (f *Failure) Error() string {
	return "switch reported: " + f.Message
}

// Quoted returns an error when a page carries one of the UI's error markers
// with a non-empty message.
func Quoted(path, body string) error {
	for _, name := range []string{"err_msg", "errorMsg", "errMsg", "error_msg"} {
		if v := inputValue(body, name); v != "" {
			return &Failure{Path: path, Message: v}
		}
	}
	return nil
}

func portOf(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// Addr is the host:port the session talks to.
func (s *Session) Addr() string {
	host := s.Base.Hostname()
	return net.JoinHostPort(host, portOf(s.Base))
}
