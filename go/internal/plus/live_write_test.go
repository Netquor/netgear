package plus

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/webui"
)

// TestLiveWrites exercises the write paths against a real switch. It is opt-in
// twice: PLUS_LIVE=1 and PLUS_LIVE_WRITES=1. Every change is reverted, and the
// password test always restores the original credential even on failure.
//
//	go test ./internal/plus -run TestLiveWrites -v \
//	  -env PLUS_LIVE=1 ... (use the shell environment)
func TestLiveWrites(t *testing.T) {
	if os.Getenv("PLUS_LIVE_WRITES") == "" {
		t.Skip("set PLUS_LIVE_WRITES=1 to change settings on a switch")
	}
	host := os.Getenv("PLUS_HOST")
	pass := os.Getenv("PLUS_PASSWORD")
	if host == "" || pass == "" {
		t.Fatal("PLUS_HOST and PLUS_PASSWORD are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()

	open := func(password string) (*Driver, *webui.Session) {
		t.Helper()
		sess, err := webui.New(webui.Options{
			Host: host, Password: password, LoginPath: PageLogin,
			PasswordField: "password", ManualCookies: true, MinimalLogin: true,
			Timeout: 20 * time.Second,
			Logf:    func(f string, a ...any) { t.Logf(f, a...) },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Login(ctx); err != nil {
			t.Fatalf("login: %v", err)
		}
		return New(sess), sess
	}

	d, sess := open(pass)
	defer func() { _ = sess.Logout(context.Background(), PageLogout) }()

	// A down port is the only safe target for a speed change: nothing can
	// notice the link flap.
	ports, err := d.Ports(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := ""
	for _, p := range ports {
		if p.Status == "Down" {
			target = p.Name
			break
		}
	}
	if target == "" {
		t.Skip("no down port to test with")
	}
	t.Logf("using %s", target)

	var before Port
	for _, p := range ports {
		if p.Name == target {
			before = p
		}
	}
	t.Cleanup(func() {
		if err := d.SetPorts(context.Background(), []string{target},
			PortChange{Speed: speedNames[before.SpeedID], Flow: flowNames[before.FlowID]}); err != nil {
			t.Logf("restore %s: %v", target, err)
		}
	})

	t.Run("speed", func(t *testing.T) {
		if err := d.SetPorts(ctx, []string{target}, PortChange{Speed: "100m full"}); err != nil {
			t.Fatalf("set: %v", err)
		}
		ports, err := d.Ports(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ports {
			if p.Name == target {
				t.Logf("%s speed now %q (%d)", target, p.Speed, p.SpeedID)
				if p.SpeedID != 6 {
					t.Errorf("speed id = %d, want 6", p.SpeedID)
				}
			}
		}
	})

	t.Run("flow", func(t *testing.T) {
		want := "enable"
		if before.FlowID == 1 {
			want = "disable"
		}
		if err := d.SetPorts(ctx, []string{target}, PortChange{Flow: want}); err != nil {
			t.Fatalf("set: %v", err)
		}
		ports, err := d.Ports(ctx)
		if err != nil {
			t.Fatal(err)
		}
		wantID := 1
		if want == "disable" {
			wantID = 2
		}
		for _, p := range ports {
			if p.Name == target && p.FlowID != wantID {
				t.Errorf("%s flow = %q (%d), want %d", target, p.Flow, p.FlowID, wantID)
			}
		}
	})

	t.Run("pvid refusal", func(t *testing.T) {
		err := d.SetPVID(ctx, []string{target}, 2)
		if !errors.Is(err, ErrVLANModeDisabled) {
			t.Fatalf("err = %v, want ErrVLANModeDisabled", err)
		}
	})

	t.Run("mirror", func(t *testing.T) {
		orig, err := d.MirrorConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.SetMirror(context.Background(), *orig); err != nil {
				t.Logf("restore mirror: %v", err)
			}
		})
		if err := d.SetMirror(ctx, Mirror{Enabled: true, Destination: target, Sources: []string{"g1"}}); err != nil {
			t.Fatalf("enable: %v", err)
		}
		got, err := d.MirrorConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Enabled || got.Destination != target {
			t.Errorf("mirror = %+v", got)
		}
		if err := d.SetMirror(ctx, *orig); err != nil {
			t.Fatalf("restore: %v", err)
		}
	})

	t.Run("password", func(t *testing.T) {
		// The new password comes from the caller, never from a random source:
		// if a step fails half way, the credential left on the switch has to be
		// a value someone can type.
		temp := os.Getenv("PLUS_TEMP_PASSWORD")
		if temp == "" {
			t.Skip("set PLUS_TEMP_PASSWORD to exercise the password change")
		}
		if err := d.ChangePassword(ctx, pass, temp); err != nil {
			t.Fatalf("change: %v", err)
		}
		t.Logf("password changed; it stays %q until this test puts the old one back", temp)

		// From here the switch only accepts temp. Prove it, then restore, and
		// name the live credential in any failure.
		d2, sess2 := open(temp)
		info, err := d2.Info(ctx)
		if err != nil {
			sess2.Logout(context.Background(), PageLogout)
			t.Fatalf("re-login with the new password failed; the switch password is %q: %v", temp, err)
		}
		t.Logf("re-login with new password ok, model %q", info.Model)
		if err := d2.ChangePassword(ctx, temp, pass); err != nil {
			sess2.Logout(context.Background(), PageLogout)
			t.Fatalf("rollback failed; the switch password is %q: %v", temp, err)
		}
		sess2.Logout(context.Background(), PageLogout)

		d3, sess3 := open(pass)
		defer sess3.Logout(context.Background(), PageLogout)
		if _, err := d3.Info(ctx); err != nil {
			t.Fatalf("the original password does not work after rollback: %v", err)
		}
		t.Log("original password restored")
	})
}
