// Two transports answer for the Plus family. The web UI is what every model
// serves; NSDP is the UDP protocol NETGEAR's own utility uses, with no session,
// no page rendering and no per-page hash. Both are wrapped in Backend so the
// command line does not care which one is answering.
package plus

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Netquor/netgear/go/internal/nsdp"
	"github.com/Netquor/netgear/go/internal/webui"
)

// Backend is the read and write surface the command line uses. Both Driver
// (web UI) and the NSDP client implement it.
type Backend interface {
	// Kind reports the transport: "web" or "nsdp".
	Kind() string
	Info(context.Context) (*Info, error)
	Ports(context.Context) ([]Port, error)
	PVIDs(context.Context) ([]PVID, error)
	VLANs(context.Context) ([]VLAN, error)
	VLANModeName(context.Context) (string, error)
	Stats(context.Context) ([]PortStats, error)
	MirrorConfig(context.Context) (*Mirror, error)
	SetPVID(ctx context.Context, ports []string, vid int) error
	SetPorts(ctx context.Context, ports []string, change PortChange) error
	SetMirror(ctx context.Context, m Mirror) error
	// VLANMode reports whether Advanced 802.1Q is on. In port-based mode the
	// switch has no VLAN table to read and no PVID to write.
	VLANMode(context.Context) (bool, error)
	// SetVLANMode turns Advanced 802.1Q on or off. Turning it on erases the
	// port-based configuration; nothing here does that implicitly.
	SetVLANMode(ctx context.Context, enable bool) error
	// Members returns one entry per port for a VLAN, including the ports that
	// are not members.
	Members(ctx context.Context, vlan int) ([]Member, error)
	// SetMembers changes the named ports of one VLAN and leaves the rest as the
	// page rendered them.
	SetMembers(ctx context.Context, vlan int, changes []MemberChange) error
	// CreateVLAN adds a VLAN with its membership in one call.
	CreateVLAN(ctx context.Context, id int, tagged, untagged []int) error
	// DeleteVLAN removes one VLAN. VLAN 1 is refused: it carries the
	// management address.
	DeleteVLAN(ctx context.Context, id int) error
	ChangePassword(ctx context.Context, old, new string) error
	Reboot(context.Context) error
	Logout(context.Context) error
}

// Kind names the web transport.
func (d *Driver) Kind() string { return "web" }

// ErrUnsupported reports an operation the chosen transport cannot perform. The
// message names the transport to use instead.
type ErrUnsupported struct {
	Transport string
	Operation string
	Reason    string
}

func (e *ErrUnsupported) Error() string {
	msg := fmt.Sprintf("plus: the %s transport cannot %s", e.Transport, e.Operation)
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	return msg
}

// PortBasedReporter is the optional capability behind port-based VLAN groups.
// The web UI has a page for them and NSDP carries them in TypePortVLAN, but a
// transport that cannot read them must not stop a session from starting.
type PortBasedReporter interface {
	PortBasedGroups(context.Context) ([][]string, error)
}

// PortBasedGroups returns the groups a switch in port-based mode has, and
// whether the transport could read them at all.
func PortBasedGroups(ctx context.Context, b Backend) ([][]string, bool, error) {
	r, ok := b.(PortBasedReporter)
	if !ok {
		return nil, false, nil
	}
	groups, err := r.PortBasedGroups(ctx)
	return groups, true, err
}

// sessionHint explains the switch's session table failure. The firmware keeps
// a few manager slots and only its own idle timeout frees one, so a client that
// dies without logging out leaves a slot behind and every later login is
// answered with this page instead of a session cookie. It is also the cause of
// writes that are accepted and then quietly discarded, which is why the hint
// matters more than the login failure itself.
func sessionHint(err error) error {
	if !strings.Contains(strings.ToLower(err.Error()), "maximum sessions") {
		return err
	}
	return fmt.Errorf("%w\n\nthe switch's session table is full: a capture or another manager did not log out.\n"+
		"writes are discarded while it is full. wait for the idle timeout, or reboot the switch to clear it.", err)
}

// Options configures a connection to one switch.
type Options struct {
	// Host is the switch's address. For the web transport it may carry a
	// scheme and port; for NSDP those are ignored.
	Host string
	// MAC addresses the device for NSDP. It is optional: an empty value lets
	// whichever device answers at Host reply.
	MAC string
	// Password is the administrator password. Reads over NSDP do not need it.
	Password string
	// Timeout bounds one request.
	Timeout time.Duration
	// NoVerify skips the read-back after a write. Verification is on by
	// default because a Plus switch answers a dropped write with the same
	// page it answers a good one.
	NoVerify bool
	// Logf, when set, receives request and retry detail.
	Logf func(string, ...any)
}

// Open connects over the named transport: "web", "nsdp", or "auto" to try NSDP
// first and fall back to the web interface.
func Open(ctx context.Context, transport string, o Options) (Backend, error) {
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	switch transport {
	case "", "auto":
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if b, err := openNSDP(probe, o); err == nil {
			return b, nil
		} else if o.Logf != nil {
			o.Logf("nsdp: %v; falling back to the web interface", err)
		}
		return openWeb(ctx, o)
	case "web":
		return openWeb(ctx, o)
	case "nsdp":
		return openNSDP(ctx, o)
	}
	return nil, fmt.Errorf("unknown transport %q (want auto, web or nsdp)", transport)
}

// openWeb logs in to the web interface.
func openWeb(ctx context.Context, o Options) (Backend, error) {
	if strings.TrimSpace(o.Host) == "" {
		return nil, errors.New("no switch address")
	}
	sess, err := webui.New(webui.Options{
		Host:          o.Host,
		Password:      o.Password,
		LoginPath:     PageLogin,
		PasswordField: "password",
		ManualCookies: true,
		MinimalLogin:  true,
		Timeout:       o.Timeout,
		Logf:          o.Logf,
	})
	if err != nil {
		return nil, err
	}
	if err := sess.Login(ctx); err != nil {
		return nil, sessionHint(err)
	}
	d := New(sess)
	d.Logf = o.Logf
	if o.NoVerify {
		d.Verify = false
	}
	return d, nil
}

// nsdpBackend adapts the NSDP client to Backend.
type nsdpBackend struct {
	client *nsdp.Client
	// loginTimeout bounds the wait for the switch to come back after a reboot.
	loginTimeout time.Duration
}

func (b *nsdpBackend) Kind() string { return "nsdp" }

// openNSDP connects over NSDP. The address may carry a scheme or port, which
// are ignored: NSDP does not run on HTTP.
func openNSDP(ctx context.Context, o Options) (Backend, error) {
	ip, err := nsdpAddress(o.Host)
	if err != nil {
		return nil, err
	}
	var mac net.HardwareAddr
	if strings.TrimSpace(o.MAC) != "" {
		mac, err = net.ParseMAC(strings.TrimSpace(o.MAC))
		if err != nil {
			return nil, fmt.Errorf("plus: %q is not a MAC address", o.MAC)
		}
	}
	c := nsdp.New(mac, ip, o.Password)
	// NSDP is a single datagram each way, so the HTTP timeout is far too
	// generous; a switch that has not answered in two seconds will not.
	c.Timeout = 2 * time.Second
	if o.Logf != nil {
		c.Logf = o.Logf
	}
	if _, err := c.Ping(ctx); err != nil {
		return nil, err
	}
	return &nsdpBackend{client: c, loginTimeout: 60 * time.Second}, nil
}

// nsdpAddress pulls the host out of whatever the user typed and resolves it to
// an IPv4 address. NSDP is a layer-2 protocol, so the address only selects the
// interface route; it cannot reach a switch behind a router.
func nsdpAddress(addr string) (net.IP, error) {
	s := strings.TrimSpace(addr)
	if s == "" {
		return nil, errors.New("plus: no switch address")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("plus: %q is not an address: %w", addr, err)
		}
		s = u.Host
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	ip := net.ParseIP(s)
	if ip == nil {
		ips, err := net.LookupIP(s)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("plus: cannot resolve %q", addr)
		}
		ip = ips[0]
	}
	if v4 := ip.To4(); v4 != nil {
		return v4, nil
	}
	return ip, nil
}

// --- NSDP backend ---------------------------------------------------------

func (b *nsdpBackend) Info(ctx context.Context) (*Info, error) {
	raw, err := b.client.Info(ctx)
	if err != nil {
		return nil, err
	}
	return &Info{
		Name:     raw.Name,
		Model:    raw.Model,
		Serial:   raw.Serial,
		MAC:      raw.MAC,
		Firmware: raw.Firmware,
		DHCP:     raw.DHCP,
		IP:       raw.IP,
		Mask:     raw.Mask,
		Gateway:  raw.Gateway,
	}, nil
}

func (b *nsdpBackend) Ports(ctx context.Context) ([]Port, error) {
	raw, err := b.client.Ports(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Port, 0, len(raw))
	for _, p := range raw {
		row := Port{Name: nsdp.PortName(p.Number), Linked: p.Speed}
		if p.Link {
			row.Status = "Up"
		} else {
			row.Status = "Down"
		}
		// NSDP reports the negotiated speed, not the configured one. The web
		// page's Speed column is the forced setting, so it stays empty here
		// rather than claiming the link is set to Auto.
		out = append(out, row)
	}
	return out, nil
}

func (b *nsdpBackend) PVIDs(ctx context.Context) ([]PVID, error) {
	raw, err := b.client.PVIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PVID, 0, len(raw))
	for _, p := range raw {
		out = append(out, PVID{Port: nsdp.PortName(p.Port), PVID: p.PVID})
	}
	return out, nil
}

func (b *nsdpBackend) VLANs(ctx context.Context) ([]VLAN, error) {
	raw, err := b.client.VLANs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]VLAN, 0, len(raw))
	for _, v := range raw {
		out = append(out, VLAN{ID: v.ID})
	}
	return out, nil
}

// VLANModeName reports how VLANs are configured. A switch in port-based mode
// has no 802.1Q VLANs to list, which is otherwise indistinguishable from a
// switch whose VLAN table failed to parse.
func (b *nsdpBackend) VLANModeName(ctx context.Context) (string, error) {
	mode, err := b.client.VLANMode(ctx)
	if err != nil {
		return "", err
	}
	return nsdp.VLANModeName(mode), nil
}

func (b *nsdpBackend) Stats(ctx context.Context) ([]PortStats, error) {
	raw, err := b.client.Stats(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PortStats, 0, len(raw))
	for _, s := range raw {
		out = append(out, PortStats{
			Port:       nsdp.PortName(s.Port),
			RxBytes:    s.RxBytes,
			TxBytes:    s.TxBytes,
			CRCPackets: s.CRCErrors,
		})
	}
	return out, nil
}

func (b *nsdpBackend) MirrorConfig(ctx context.Context) (*Mirror, error) {
	raw, err := b.client.Mirror(ctx)
	if err != nil {
		return nil, err
	}
	m := &Mirror{Enabled: raw.Enabled}
	if raw.Destination != 0 {
		m.Destination = nsdp.PortName(raw.Destination)
	}
	for _, p := range raw.Sources {
		m.Sources = append(m.Sources, nsdp.PortName(p))
	}
	return m, nil
}

func (b *nsdpBackend) SetPVID(ctx context.Context, ports []string, vid int) error {
	nums, err := ParsePorts(ports)
	if err != nil {
		return err
	}
	for _, n := range nums {
		if err := b.client.SetPVID(ctx, n, vid); err != nil {
			return err
		}
	}
	return nil
}

// SetPorts is not available over NSDP. The protocol's port-status TLV reports
// the negotiated speed and duplex; nothing in the utility or the published
// dissectors shows a write that forces them, so the driver does not guess.
func (b *nsdpBackend) SetPorts(context.Context, []string, PortChange) error {
	return &ErrUnsupported{
		Transport: "NSDP",
		Operation: "set port speed or flow control",
		Reason:    "the protocol has no confirmed write for it; use --transport web",
	}
}

func (b *nsdpBackend) SetMirror(ctx context.Context, m Mirror) error {
	mirror := nsdp.Mirror{Enabled: m.Enabled}
	if m.Enabled {
		nums, err := ParsePorts([]string{m.Destination})
		if err != nil {
			return err
		}
		if len(nums) != 1 {
			return fmt.Errorf("plus: %q is not a single port", m.Destination)
		}
		mirror.Destination = nums[0]
		sources, err := ParsePorts(m.Sources)
		if err != nil {
			return err
		}
		mirror.Sources = sources
	}
	return b.client.SetMirror(ctx, mirror)
}

// VLANMode reports whether the switch groups ports with 802.1Q tags. The
// extended mode is 802.1Q with the extra TLV set, so it counts as on.
func (b *nsdpBackend) VLANMode(ctx context.Context) (bool, error) {
	mode, err := b.client.VLANMode(ctx)
	if err != nil {
		return false, err
	}
	return mode == nsdp.VLAN8021Q || mode == nsdp.VLAN8021QExt, nil
}

// SetVLANMode is not available over NSDP. The mode TLV is readable and the
// utility lists a ChangeVLANType operation, but no capture shows what a write
// carries or whether it erases the table the way the web UI does.
func (b *nsdpBackend) SetVLANMode(context.Context, bool) error {
	return &ErrUnsupported{
		Transport: "NSDP",
		Operation: "change the VLAN mode",
		Reason:    "the mode TLV has no verified write; use --transport web",
	}
}

func (b *nsdpBackend) Members(ctx context.Context, vlan int) ([]Member, error) {
	vlans, err := b.client.VLANs(ctx)
	if err != nil {
		return nil, err
	}
	ports, err := b.client.PortCount(ctx)
	if err != nil {
		return nil, err
	}
	tagged := map[int]bool{}
	untagged := map[int]bool{}
	for _, v := range vlans {
		if v.ID != vlan {
			continue
		}
		for _, p := range v.Tagged {
			tagged[p] = true
		}
		for _, p := range v.Untagged {
			untagged[p] = true
		}
	}
	out := make([]Member, 0, ports)
	for p := 1; p <= ports; p++ {
		state := MemberNone
		switch {
		case tagged[p]:
			state = MemberTagged
		case untagged[p]:
			state = MemberUntagged
		}
		out = append(out, Member{Port: PortName(p), State: state})
	}
	return out, nil
}

func (b *nsdpBackend) SetMembers(ctx context.Context, vlan int, changes []MemberChange) error {
	cur, err := b.Members(ctx, vlan)
	if err != nil {
		return err
	}
	want := map[string]MemberState{}
	for _, m := range cur {
		want[m.Port] = m.State
	}
	for _, c := range changes {
		want[c.Port] = c.State
	}
	var tagged, untagged []int
	for port, state := range want {
		n := portIndex(port)
		switch state {
		case MemberTagged:
			tagged = append(tagged, n)
		case MemberUntagged:
			untagged = append(untagged, n)
		}
	}
	sort.Ints(tagged)
	sort.Ints(untagged)
	return b.client.AddVLAN(ctx, vlan, tagged, untagged)
}

func (b *nsdpBackend) CreateVLAN(ctx context.Context, id int, tagged, untagged []int) error {
	return b.client.AddVLAN(ctx, id, tagged, untagged)
}

func (b *nsdpBackend) DeleteVLAN(ctx context.Context, id int) error {
	return b.client.DeleteVLAN(ctx, id)
}

// PortBasedGroups lists the port-based groups over NSDP. TypePortVLAN carries
// them as a group id plus a member mask, and the client's VLANs read already
// returns that shape in port-based mode.
func (b *nsdpBackend) PortBasedGroups(ctx context.Context) ([][]string, error) {
	raw, err := b.client.VLANs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([][]string, 0, len(raw))
	for _, v := range raw {
		var ports []string
		for _, p := range v.Untagged {
			ports = append(ports, nsdp.PortName(p))
		}
		if len(ports) > 0 {
			out = append(out, ports)
		}
	}
	return out, nil
}

func (b *nsdpBackend) ChangePassword(ctx context.Context, old, new string) error {
	b.client.Password = old
	return b.client.ChangePassword(ctx, new)
}

func (b *nsdpBackend) Reboot(ctx context.Context) error {
	if err := b.client.Reboot(ctx); err != nil {
		return err
	}
	// Give the switch time to stop answering before waiting for it to return,
	// otherwise the first probe lands while the CPU is still restarting.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
	}
	deadline := time.Now().Add(b.loginTimeout)
	for time.Now().Before(deadline) {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := b.client.Ping(probe)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("plus: switch did not answer within %s of the reboot", b.loginTimeout)
}

func (b *nsdpBackend) Logout(context.Context) error { return nil }
