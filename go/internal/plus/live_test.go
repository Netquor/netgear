package plus

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/webui"
)

// The live tests talk to a real switch and are opt-in:
//
//	PLUS_LIVE=1 PLUS_HOST=192.0.2.10 PLUS_PASSWORD=... go test ./internal/plus -run Live -v
//
// They only read unless PLUS_LIVE_WRITES=1. Credentials come from the
// environment so nothing is baked into the tree.
func liveDriver(t *testing.T) (*Driver, *webui.Session) {
	t.Helper()
	if os.Getenv("PLUS_LIVE") == "" {
		t.Skip("set PLUS_LIVE=1 to talk to a switch")
	}
	host := os.Getenv("PLUS_HOST")
	pass := os.Getenv("PLUS_PASSWORD")
	if host == "" || pass == "" {
		t.Fatal("PLUS_HOST and PLUS_PASSWORD are required")
	}
	sess, err := webui.New(webui.Options{
		Host:          host,
		Password:      pass,
		LoginPath:     PageLogin,
		PasswordField: "password",
		ManualCookies: true,
		MinimalLogin:  true,
		Timeout:       20 * time.Second,
		Logf:          func(f string, a ...any) { t.Logf(f, a...) },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := sess.Login(ctx); err != nil {
		t.Fatalf("login: %v", err)
	}
	return New(sess), sess
}

func dump(t *testing.T, label string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %s", label, b)
}

func TestLiveReads(t *testing.T) {
	d, sess := liveDriver(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	info, err := d.Info(ctx)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	dump(t, "info", info)
	if info.Model == "" {
		t.Error("no model in the information page")
	}

	ports, err := d.Ports(ctx)
	if err != nil {
		t.Fatalf("ports: %v", err)
	}
	dump(t, "ports", ports)

	on, err := d.VLANMode(ctx)
	if err != nil {
		t.Fatalf("vlan mode: %v", err)
	}
	t.Logf("advanced 802.1Q enabled: %v", on)

	vlans, err := d.VLANs(ctx)
	if err != nil {
		t.Fatalf("vlans: %v", err)
	}
	dump(t, "vlans", vlans)

	pvids, err := d.PVIDs(ctx)
	if err != nil {
		t.Fatalf("pvids: %v", err)
	}
	dump(t, "pvids", pvids)

	if len(vlans) > 0 {
		members, err := d.Members(ctx, vlans[0].ID)
		if err != nil {
			t.Fatalf("members: %v", err)
		}
		dump(t, "members", members)
	}

	stats, err := d.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	dump(t, "stats", stats)

	mir, err := d.MirrorConfig(ctx)
	if err != nil {
		t.Fatalf("mirror: %v", err)
	}
	dump(t, "mirror", mir)

	cable, err := d.CableTest(ctx, []string{"g1"})
	if err != nil {
		t.Fatalf("cable test: %v", err)
	}
	dump(t, "cable", cable)

	if err := d.KeepAlive(ctx); err != nil {
		t.Errorf("keepalive: %v", err)
	}
	if err := sess.Logout(context.Background(), PageLogout); err != nil {
		t.Logf("logout: %v", err)
	}
}
