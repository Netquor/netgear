package detect

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	plusPage = `<html><head><title>Netgear Prosafe Plus Switch</title></head>
<body><form method="post" action="login.cgi" name="login">
<input type="password" name="password"></form></body></html>`

	prosafe54Page = `<html><body><form method="post" action="/base/main_login.html">
<input type="password" name="pwd"></form></body></html>`

	prosafe63Page = `<html><body><form method="post" action="/base/cheetah_login.html">
<input type="password" name="pwd"></form></body></html>`
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name  string
		page  string
		want  Family
		login string
		field string
	}{
		{"plus", plusPage, Plus, "/login.cgi", "password"},
		{"prosafe 5.4", prosafe54Page, ProSafe54, "/base/main_login.html", "pwd"},
		{"prosafe 6.3", prosafe63Page, ProSafe63, "/base/cheetah_login.html", "pwd"},
		// 6.3 wins over 5.4 when a page mentions both, because its own login
		// path is the more specific marker.
		{"6.3 page that also links 5.4 help", prosafe63Page + prosafe54Page, ProSafe63, "/base/cheetah_login.html", "pwd"},
		{"a printer", "<html><body>HP LaserJet</body></html>", Unknown, "", ""},
		{"empty", "", Unknown, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(tt.page)
			if got.Family != tt.want || got.Login != tt.login || got.Field != tt.field {
				t.Fatalf("Classify = %+v, want family %q login %q field %q",
					got, tt.want, tt.login, tt.field)
			}
			if tt.want == Unknown && got.Note == "" {
				t.Fatal("unknown family has no note explaining what it saw")
			}
		})
	}
}

func TestProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(plusPage))
	}))
	defer srv.Close()

	got, err := Probe(context.Background(), srv.URL, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Family != Plus || got.Login != "/login.cgi" || got.Status != 200 {
		t.Fatalf("Probe = %+v, want the Plus login page", got)
	}
	if got.Command() != "plus" {
		t.Fatalf("Command = %q, want plus", got.Command())
	}
}

func TestProbeUnrecognised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html><body>no such page</body></html>"))
	}))
	defer srv.Close()

	got, err := Probe(context.Background(), srv.URL, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Family != Unknown {
		t.Fatalf("Probe = %+v, want Unknown", got)
	}
	if got.Status != http.StatusNotFound {
		t.Fatalf("Status = %d, want 404", got.Status)
	}
}

func TestProbeNoAnswer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()

	if _, err := Probe(context.Background(), addr, Options{}); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("Probe on a closed port = %v, want ErrNoAnswer", err)
	}
}

func TestNormalize(t *testing.T) {
	u, err := normalize("192.0.2.10:8080/base/")
	if err != nil {
		t.Fatal(err)
	}
	if got := u.String(); got != "http://192.0.2.10:8080" {
		t.Fatalf("normalize = %q", got)
	}
}
