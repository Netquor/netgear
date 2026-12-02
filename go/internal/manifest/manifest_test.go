package manifest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuiltinIsValid(t *testing.T) {
	m, err := LoadBytes(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Models) < 10 {
		t.Fatalf("builtin manifest has %d models", len(m.Models))
	}
	var supported int
	for _, md := range m.Models {
		if md.Status == StatusSupported {
			supported++
			if _, err := m.ProfileFor(&md); err != nil {
				t.Errorf("%s: %v", md.Name, err)
			}
		}
	}
	if supported == 0 {
		t.Fatal("no supported model")
	}
}

func TestMatchByNameAndOID(t *testing.T) {
	m, err := LoadBytes(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GS108Tv2", "gs108t v2", "GS108Tv2 "} {
		if got := m.Match(name, ""); got == nil || got.ID != "gs108tv2" {
			t.Errorf("Match(%q) = %v", name, got)
		}
	}
	if got := m.Match("", "1.3.6.1.4.1.4526.100.4.18"); got == nil || got.ID != "gs108tv2" {
		t.Errorf("Match by sysObjectID = %v", got)
	}
	if got := m.Match("GS999X", ""); got != nil {
		t.Errorf("unknown model matched %v", got)
	}
}

func TestPlannedModelIsNotUsable(t *testing.T) {
	m, err := LoadBytes(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	md := m.ByID("gs716tv3")
	if md == nil {
		t.Fatal("gs716tv3 missing")
	}
	if md.Usable() {
		t.Fatal("planned model reported usable")
	}
	if _, err := m.ProfileFor(md); err == nil {
		t.Fatal("planned model returned a profile")
	}
}

func TestCapabilityOrderIsComplete(t *testing.T) {
	for _, md := range mustManifest(t).Models {
		for _, c := range md.Capabilities {
			if !knownCapability(c) {
				t.Errorf("%s: capability %q not in AllCapabilities", md.Name, c)
			}
		}
	}
}

func TestSuggest(t *testing.T) {
	m := mustManifest(t)
	got := m.Suggest("GS108TV", 3)
	found := false
	for _, name := range got {
		if name == "GS108Tv2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Suggest = %v, want GS108Tv2 among them", got)
	}
}

func mustManifest(t *testing.T) *Manifest {
	t.Helper()
	m, err := LoadBytes(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad.json" {
			io.WriteString(w, `{"schema": 1, "models": [`)
			return
		}
		w.Write(Builtin())
	}))
	defer srv.Close()

	b, err := Fetch(context.Background(), srv.URL+"/manifest.json", srv.Client())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, err := LoadBytes(b); err != nil {
		t.Fatalf("fetched manifest does not load: %v", err)
	}

	if _, err := Fetch(context.Background(), srv.URL+"/bad.json", srv.Client()); err == nil {
		t.Fatal("Fetch accepted a truncated manifest")
	}
}
