package webui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLatin1(t *testing.T) {
	// 0xE9 is é in iso-8859-1; the firmware writes device names that way and
	// never sets a charset.
	got := Latin1([]byte{'c', 'a', 'f', 0xE9})
	if got != "café" {
		t.Fatalf("Latin1 = %q", got)
	}
	if Latin1([]byte("plain ascii")) != "plain ascii" {
		t.Fatal("ascii changed")
	}
}

func TestResolve(t *testing.T) {
	for _, tc := range []struct{ page, action, want string }{
		{"/base/system/port/port_cfg.html", "port_cfg_rw.html", "/base/system/port/port_cfg_rw.html"},
		{"/switching/dot1q/qnp_port_cfg.html", "/switching/dot1q/qnp_port_cfg_rw.html", "/switching/dot1q/qnp_port_cfg_rw.html"},
		{"/a/b.html", "", "/a/b.html"},
		{"/a/b.html", "?x=1", "/a/b.html"},
		{"/a/b.html", "../../c.html", "/c.html"},
	} {
		if got := resolve(tc.page, tc.action); got != tc.want {
			t.Errorf("resolve(%q, %q) = %q, want %q", tc.page, tc.action, got, tc.want)
		}
	}
}

// newTestServer enforces a SID cookie on every page but the login form.
func newTestServer(t *testing.T, password string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html>login</html>")
	})
	mux.HandleFunc("/base/main_login.html", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("pwd") != password {
			fmt.Fprint(w, `<html><form><input type="hidden" name="err_msg" value="Invalid password"></form></html>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "abc", Path: "/"})
		fmt.Fprint(w, "<html>ok</html>")
	})
	mux.HandleFunc("/page.html", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("SID"); err != nil || c.Value != "abc" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			fmt.Fprintf(w, "<html><body>got %s</body></html>", r.Form.Get("value"))
			return
		}
		fmt.Fprint(w, `<html><body>
<form method="post" action="/page.html">
<input type="text" name="value" value="old">
<input type="hidden" name="submt" value="">
</form></body></html>`)
	})
	return httptest.NewServer(mux)
}

func TestLoginAndApply(t *testing.T) {
	srv := newTestServer(t, "secret")
	defer srv.Close()

	sess, err := New(Options{Host: srv.URL, Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	page, err := sess.Get(context.Background(), "/page.html")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Forms) != 1 || !page.Forms[0].Has("value") {
		t.Fatalf("form not parsed: %+v", page.Forms)
	}

	// An override replaces the rendered value and keeps the rest.
	out, err := sess.Apply(context.Background(), "/page.html", 0, url.Values{"value": {"new"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Body, "got new") {
		t.Fatalf("apply sent %q", out.Body)
	}

	if _, err := sess.Apply(context.Background(), "/page.html", 0, url.Values{"nope": {"1"}}); err == nil {
		t.Fatal("unknown field accepted")
	} else if !strings.Contains(err.Error(), "nope") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoginWithoutCookieIsRejected(t *testing.T) {
	srv := newTestServer(t, "secret")
	defer srv.Close()
	sess, err := New(Options{Host: srv.URL, Password: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	err = sess.Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Invalid password") {
		t.Fatalf("err = %v", err)
	}
}

func TestGetRequiresHost(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, err := New(Options{Host: "ftp://switch"}); err == nil {
		t.Fatal("non-http scheme accepted")
	}
	// A bare address gets http:// and the default port.
	s, err := New(Options{Host: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Base.String() != "http://192.0.2.10" || s.Addr() != "192.0.2.10:80" {
		t.Fatalf("base = %q addr = %q", s.Base, s.Addr())
	}
	s, err = New(Options{Host: "https://192.0.2.10:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Addr() != "192.0.2.10:8443" {
		t.Fatalf("addr = %q", s.Addr())
	}
}
