package main

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Netquor/netgear/go/internal/conf"
)

// TestCLIPlusFamilyHint covers the wrong-family failure that reads like a
// network fault: a Plus switch closes the connection instead of answering the
// ProSAFE login path, and the CLI names the right command group instead of
// printing a bare EOF.
func TestCLIPlusFamilyHint(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`<html><head><title>Netgear Prosafe Plus Switch</title></head>
<body><form method="post" action="login.cgi"><input type="password" name="password"></form></body></html>`))
	})
	mux.HandleFunc("/base/main_login.html", func(w http.ResponseWriter, r *http.Request) {
		// The firmware's own behaviour: end the connection with no reply.
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("test server cannot hijack")
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	code, out, errw := runCLI(t, srv, "secret", "info")
	if code == 0 {
		t.Fatalf("info against a Plus switch succeeded: %s", out)
	}
	if !strings.Contains(errw, "Plus family") {
		t.Fatalf("stderr = %q, want a Plus-family hint", errw)
	}
	if !strings.Contains(errw, "netgear-cli plus info") {
		t.Fatalf("stderr = %q, want the plus command named", errw)
	}
}

// TestCLINoHintForWrongPassword guards the hint's trigger: a rejected password
// is an answer, not a dropped connection, so no second request is made.
func TestCLINoHintForWrongPassword(t *testing.T) {
	srv := fakeSwitch(t)
	code, _, errw := runCLI(t, srv, "wrong", "info")
	if code == 0 {
		t.Fatal("info with a bad password succeeded")
	}
	if strings.Contains(errw, "Plus family") {
		t.Fatalf("stderr = %q, want no Plus hint for an auth failure", errw)
	}
}

// newTestShell builds a shell over an empty four-port switch. Edits, compare
// and the commit guard never touch the backend, so it stays nil.
func newTestShell(t *testing.T) (*shell, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	c := conf.New(conf.Mode8021Q, []string{"g1", "g2", "g3", "g4"})
	out, errw := &bytes.Buffer{}, &bytes.Buffer{}
	return &shell{
		ctx:       context.Background(),
		running:   c,
		candidate: c.Clone(),
		in:        bufio.NewReader(strings.NewReader("")),
		out:       out,
		errOut:    errw,
		name:      "testswitch",
	}, out, errw
}

func TestShellSetAndCompare(t *testing.T) {
	sh, out, errw := newTestShell(t)
	for _, line := range []string{
		"set vlan 10 tagged g3-g4",
		"set vlan 10 untagged g1",
		"set pvid g1 10",
		"set interface g2 speed 100m-full",
		"compare",
	} {
		sh.execute(line)
	}
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	got := out.String()
	for _, want := range []string{"+ vlan 10", "tagged g3-g4", "untagged g1", "pvid g1", "interface g2", "3 changes"} {
		if !strings.Contains(got, want) {
			t.Errorf("compare output missing %q:\n%s", want, got)
		}
	}
}

func TestShellContextEdits(t *testing.T) {
	sh, out, errw := newTestShell(t)
	for _, line := range []string{
		"edit vlan 20",
		"tagged g2",
		"show",
		"top",
		"edit interface g1",
		"flow enable",
		"top",
		"show",
	} {
		sh.execute(line)
	}
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	got := out.String()
	if !strings.Contains(got, "g2 tagged") {
		t.Errorf("vlan subtree show missing the staged port:\n%s", got)
	}
	if !strings.Contains(got, "set vlan 20 tagged g2") {
		t.Errorf("candidate missing the staged VLAN:\n%s", got)
	}
	if !strings.Contains(got, "set interface g1 flow enable") {
		t.Errorf("candidate missing the staged flow setting:\n%s", got)
	}
}

func TestShellCommitNeedsYesWithoutTerminal(t *testing.T) {
	sh, out, errw := newTestShell(t)
	sh.execute("set vlan 30 tagged g4")
	sh.execute("commit")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	if !strings.Contains(out.String(), "not applied") {
		t.Fatalf("commit without a terminal should not apply:\n%s", out.String())
	}
	// The candidate survives the refusal, so the work is not lost.
	if _, ok := sh.candidate.VLANs[30]; !ok {
		t.Fatal("refused commit dropped the staged VLAN")
	}
}

func TestShellRejectsUnknownPort(t *testing.T) {
	sh, _, errw := newTestShell(t)
	sh.execute("set vlan 10 tagged g9")
	if !strings.Contains(errw.String(), "no port g9") {
		t.Fatalf("stderr = %q, want a port error", errw)
	}
	if len(sh.candidate.VLANs) != 0 {
		t.Fatal("a rejected port still created the VLAN")
	}
}

func TestShellVLANNames(t *testing.T) {
	sh, _, errw := newTestShell(t)
	sh.execute("set vlan 10 name office")
	if !strings.Contains(errw.String(), "no VLAN names") {
		t.Fatalf("stderr = %q, want the VLAN-name refusal", errw)
	}
}

func TestShellDiscard(t *testing.T) {
	sh, _, errw := newTestShell(t)
	sh.execute("set vlan 10 tagged g1")
	sh.execute("discard")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	if len(sh.candidate.VLANs) != 0 {
		t.Fatal("discard kept the staged VLAN")
	}
}

func TestLoginArgs(t *testing.T) {
	tests := []struct {
		args []string
		want string
		pw   string
		tr   string
	}{
		{[]string{"192.0.2.10"}, "192.0.2.10", "", "auto"},
		{[]string{"192.0.2.10", "password", "hunter2"}, "192.0.2.10", "hunter2", "auto"},
		{[]string{"192.0.2.10", "--transport", "nsdp"}, "192.0.2.10", "", "nsdp"},
		{[]string{"--transport=web", "192.0.2.10"}, "192.0.2.10", "", "web"},
		{[]string{"192.0.2.10", "password", "hunter2", "--transport", "web"}, "192.0.2.10", "hunter2", "web"},
	}
	for _, tt := range tests {
		got, err := parseLoginArgs(tt.args)
		if err != nil {
			t.Fatalf("parseLoginArgs(%v) = %v", tt.args, err)
		}
		if got.host != tt.want || got.password != tt.pw || got.transport != tt.tr {
			t.Errorf("parseLoginArgs(%v) = %+v", tt.args, got)
		}
	}
}

func TestLoginArgsErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--bogus", "192.0.2.10"},
		{"192.0.2.10", "192.0.2.11"},
		{"192.0.2.10", "--transport", "telnet"},
		{"192.0.2.10", "password"},
	} {
		if _, err := parseLoginArgs(args); err == nil {
			t.Errorf("parseLoginArgs(%v) accepted a bad invocation", args)
		}
	}
}

// newPortBasedShell is the state that caused the first real failure: taking a
// VLAN command on a switch with no VLAN table. Naming a member has to stage the
// mode change too, and compare has to say what that erases.
func newPortBasedShell(t *testing.T) (*shell, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	c := conf.New(conf.ModePortBased, []string{"g1", "g2", "g3", "g4"})
	c.Groups = [][]string{{"g1", "g2"}}
	c.GroupsKnown = true
	out, errw := &bytes.Buffer{}, &bytes.Buffer{}
	return &shell{
		ctx:       context.Background(),
		running:   c,
		candidate: c.Clone(),
		in:        bufio.NewReader(strings.NewReader("")),
		out:       out,
		errOut:    errw,
		name:      "testswitch",
	}, out, errw
}

func TestShellVLANStagesModeChange(t *testing.T) {
	sh, out, errw := newPortBasedShell(t)
	sh.execute("set vlan 10 tagged g3")
	sh.execute("compare")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	got := out.String()
	for _, want := range []string{
		"vlan mode        port-based -> 8021q",
		"+ vlan 10          tagged g3",
		"erases the 1 port-based group: g1-g2",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("compare output missing %q:\n%s", want, got)
		}
	}
}

func TestShellShowVLANsPortBased(t *testing.T) {
	sh, out, errw := newPortBasedShell(t)
	sh.execute("show vlans")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	got := out.String()
	if !strings.Contains(got, "PORTS") || !strings.Contains(got, "g1-g2") {
		t.Fatalf("show vlans missing the port-based group:\n%s", got)
	}
	if !strings.Contains(got, "erased if the switch moves to 802.1q") {
		t.Fatalf("show vlans missing the warning:\n%s", got)
	}
}

// A mode-only commit is risky on this firmware, so a piped run without the
// word `yes` must not post anything.
func TestShellCommitModeNeedsYes(t *testing.T) {
	sh, out, errw := newPortBasedShell(t)
	sh.execute("set vlan 10 tagged g3")
	sh.execute("commit")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	if !strings.Contains(out.String(), "not applied") {
		t.Fatalf("commit without `yes` applied a mode change:\n%s", out.String())
	}
	if sh.candidate.Mode != conf.Mode8021Q {
		t.Fatal("refused commit dropped the staged mode change")
	}
}

func TestShellClearIsQuietWhenPiped(t *testing.T) {
	sh, out, errw := newTestShell(t)
	sh.execute("clear")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	if out.Len() != 0 {
		t.Fatalf("clear wrote %q when input is not a terminal", out.String())
	}
}

// The firmware rejects a PVID for a VLAN the port is not a member of, so the
// shell stages the untagged membership along with it. One command, one plan.
func TestShellPVIDStagesMembership(t *testing.T) {
	sh, out, errw := newTestShell(t)
	sh.execute("set pvid g2 20")
	sh.execute("compare")
	if errw.Len() != 0 {
		t.Fatalf("unexpected errors: %s", errw)
	}
	got := out.String()
	for _, want := range []string{"+ vlan 20", "untagged g2", "pvid g2", "2 changes"} {
		if !strings.Contains(got, want) {
			t.Errorf("compare missing %q:\n%s", want, got)
		}
	}
}
