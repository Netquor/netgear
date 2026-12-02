package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeSwitch is the smallest device the CLI can talk to: a login form, a port
// table and a PVID page.
func fakeSwitch(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/base/main_login.html", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("pwd") != "secret" {
			fmt.Fprint(w, `<form><input type="hidden" name="err_msg" value="Invalid password"></form>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "abc", Path: "/"})
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/base/system/management/sysInfo.html", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<table>
<tr><td>Serial Number</td><td>SN000001</td></tr>
<tr><td>Model Name</td><td>Boot Version</td><td>Software Version</td></tr>
<tr><td>GS108Tv2</td><td>B5.1.0.2</td><td>5.4.2.30</td></tr>
</table>`)
	})
	mux.HandleFunc("/base/system/port/port_cfg.html", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<table>
<tr><td></td><td>Port</td><td>Description</td><td>Admin Mode</td><td>Port Speed</td></tr>
<tr><td></td><td>g1</td><td></td><td>Enable</td><td>Auto</td></tr>
<tr><td></td><td>g2</td><td>uplink</td><td>Disable</td><td>100 Mbps Full Duplex</td></tr>
</table>`)
	})
	mux.HandleFunc("/switching/dot1q/qnp_port_cfg.html", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<table>
<tr><td></td><td>Interface</td><td>PVID Configured  (1 to 4093)</td><td>Current PVID</td><td>Acceptable Frame Types</td><td>Ingress Filtering</td><td>Port Priority  (0 to 7)</td></tr>
<tr><td></td><td>g1</td><td>1</td><td>1</td><td>Admit All</td><td>Disable</td><td>0</td></tr>
</table>`)
	})
	return httptest.NewServer(mux)
}

func runCLI(t *testing.T, srv *httptest.Server, env string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv(passwordEnv, env)
	var out, errw bytes.Buffer
	full := append([]string{}, args...)
	full = append(full, "--host", srv.URL)
	code := run(context.Background(), full, &out, &errw)
	return code, out.String(), errw.String()
}

func TestCLIPortsJSON(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()

	code, out, errw := runCLI(t, srv, "secret", "ports", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errw)
	}
	var got struct {
		Count int `json:"count"`
		Ports []struct {
			Name        string `json:"name"`
			Admin       string `json:"admin"`
			Link        string `json:"link"`
			Description string `json:"description"`
		} `json:"ports"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, out)
	}
	if got.Count != 2 || got.Ports[0].Name != "g1" || got.Ports[0].Admin != "Enable" {
		t.Fatalf("ports = %+v", got)
	}
	if got.Ports[1].Description != "uplink" {
		t.Fatalf("description lost: %+v", got.Ports[1])
	}
}

func TestCLIPortsTable(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()
	code, out, errw := runCLI(t, srv, "secret", "ports")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if !strings.Contains(out, "PORT") || !strings.Contains(out, "g2") {
		t.Fatalf("table = %q", out)
	}
}

func TestCLIInfoUsesManifest(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()
	code, out, errw := runCLI(t, srv, "secret", "info")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if !strings.Contains(out, "GS108Tv2 (supported)") {
		t.Fatalf("manifest note missing: %q", out)
	}
}

func TestCLIRejectsBadPassword(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()
	code, _, errw := runCLI(t, srv, "wrong", "ports")
	if code == 0 {
		t.Fatal("bad password accepted")
	}
	if !strings.Contains(errw, "Invalid password") {
		t.Fatalf("stderr = %q", errw)
	}
}

func TestCLISetNeedsPorts(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()
	code, _, errw := runCLI(t, srv, "secret", "pvid", "set", "--native", "10")
	if code == 0 || !strings.Contains(errw, "--port") {
		t.Fatalf("exit %d stderr %q", code, errw)
	}
}

func TestCLISetNeedsAChange(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()
	code, _, errw := runCLI(t, srv, "secret", "pvid", "set", "--port", "g1")
	if code == 0 || !strings.Contains(errw, "--native") {
		t.Fatalf("exit %d stderr %q", code, errw)
	}
}

func TestCLISaveNeedsConfirmation(t *testing.T) {
	srv := fakeSwitch(t)
	defer srv.Close()
	code, _, errw := runCLI(t, srv, "secret", "save")
	if code == 0 || !strings.Contains(errw, "--yes") {
		t.Fatalf("exit %d stderr %q", code, errw)
	}
}

func TestCLIModels(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	code := run(context.Background(), []string{"models", "--status", "supported"}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errBuf.String())
	}
	out := outBuf.String()
	if !strings.Contains(out, "GS108Tv2") || strings.Contains(out, "GS716Tv3") {
		t.Fatalf("models = %q", out)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run(context.Background(), []string{"nope"}, &out, &errw); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errw.String(), "unknown command") {
		t.Fatalf("stderr = %q", errw.String())
	}
}
