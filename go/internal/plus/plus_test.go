package plus

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/webui"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseInfo(t *testing.T) {
	info, err := ParseInfo(fixture(t, "switch_info.html"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Model != "GS108PEv3" {
		t.Errorf("model = %q", info.Model)
	}
	if info.Firmware != "V2.06.03EN" || info.Boot != "V2.06.01" {
		t.Errorf("firmware = %q boot = %q", info.Firmware, info.Boot)
	}
	if info.Serial != "0000000000000" {
		t.Errorf("serial = %q", info.Serial)
	}
	if info.MAC != "00:11:22:33:44:55" {
		t.Errorf("mac = %q", info.MAC)
	}
	if info.DHCP != "Enable" {
		t.Errorf("dhcp = %q", info.DHCP)
	}
	if info.IP != "192.0.2.10" || info.Gateway != "192.0.2.1" {
		t.Errorf("ip = %q gw = %q", info.IP, info.Gateway)
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts(fixture(t, "status.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 8 {
		t.Fatalf("got %d ports", len(ports))
	}
	p := ports[0]
	if p.Name != "g1" || p.Status != "Up" || p.Speed != "Auto" || p.SpeedID != 1 {
		t.Errorf("g1 = %+v", p)
	}
	if p.Linked != "1000M" || p.Flow != "Disable" || p.FlowID != 2 {
		t.Errorf("g1 link/flow = %+v", p)
	}
	if ports[7].Name != "g8" || ports[7].Status != "Down" || ports[7].Linked != "No Speed" {
		t.Errorf("g8 = %+v", ports[7])
	}
}

func TestParsePVIDs(t *testing.T) {
	pvids, err := parsePVIDs(fixture(t, "pvid.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pvids) != 8 {
		t.Fatalf("got %d rows", len(pvids))
	}
	if pvids[0] != (PVID{Port: "g1", PVID: 1}) {
		t.Errorf("g1 = %+v", pvids[0])
	}
}

func TestParseVLANModeAndList(t *testing.T) {
	if ParseVLANMode(fixture(t, "vlan_mode.html")) {
		t.Error("advanced 802.1Q reported enabled on the captured page")
	}
	vlans := ParseVLANs(fixture(t, "membership.html"))
	if len(vlans) != 2 || vlans[0].ID != 1 || vlans[1].ID != 10 {
		t.Errorf("vlans = %+v", vlans)
	}
}

func TestParseMembership(t *testing.T) {
	members, err := parseMembership(fixture(t, "membership.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 8 {
		t.Fatalf("got %d members", len(members))
	}
	want := []MemberState{
		MemberUntagged, MemberUntagged, MemberUntagged,
		MemberNone, MemberNone, MemberNone, MemberNone,
	}
	for i, w := range want {
		if members[i].State != w {
			t.Errorf("%s = %s, want %s", members[i].Port, members[i].State, w)
		}
	}
}

func TestParseStats(t *testing.T) {
	stats, err := ParseStats(fixture(t, "stats.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 8 {
		t.Fatalf("got %d rows", len(stats))
	}
	if stats[0].RxBytes != 1000 || stats[0].TxBytes != 500 {
		t.Errorf("g1 counters = %+v", stats[0])
	}
	if stats[2].RxBytes != 0 || stats[2].CRCPackets != 0 {
		t.Errorf("g3 counters = %+v", stats[2])
	}
}

func TestParseCable(t *testing.T) {
	res, err := ParseCable(fixture(t, "cable_result.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 8 {
		t.Fatalf("got %d rows", len(res))
	}
	if res[0].Status != "Normal" {
		t.Errorf("g1 = %+v", res[0])
	}
	if res[1].Status != "Open" || res[1].Distance != "12" {
		t.Errorf("g2 = %+v", res[1])
	}
}

func TestParseMirror(t *testing.T) {
	m, err := ParseMirror(fixture(t, "mirror.html"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Enabled || m.Destination != "" || len(m.Sources) != 0 {
		t.Errorf("mirror = %+v", m)
	}
}

func TestParsePortSelection(t *testing.T) {
	got, err := ParsePorts([]string{"g1", "3-4", "g6"})
	if err != nil {
		t.Fatal(err)
	}
	want := []int{1, 3, 4, 6}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v want %v", got, want)
	}
	if _, err := ParsePorts(nil); err == nil {
		t.Error("empty selection accepted")
	}
	if _, err := ParsePorts([]string{"0"}); err == nil {
		t.Error("port 0 accepted")
	}
}

// fakeSwitch is a Plus UI with just enough behaviour to exercise the driver:
// one session cookie with characters a cookie jar drops, a per-page hash, and
// 200-with-err_msg for a rejected form.
type fakeSwitch struct {
	mu       sync.Mutex
	ports    []Port
	pvids    map[int]int
	vlans    []int
	members  map[int]string
	vlanOn   bool
	posts    []url.Values
	cookie   string
	hash     int
	failPVID bool

	info     Info
	mirror   Mirror
	passwd   string
	reboots  int
	selected int
	cable    []CableResult
}

func newFakeSwitch(t *testing.T) (*fakeSwitch, *httptest.Server) {
	t.Helper()
	s := &fakeSwitch{
		pvids:   map[int]int{1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1, 8: 1},
		members: map[int]string{1: "11111111", 10: "22222222"},
		vlans:   []int{1, 10},
		cookie:  "abc[1]\\def`ghi",
		info: Info{
			Name: "plus-lab", Model: "GS108PEv3", Firmware: "V2.06.03EN",
			IP: "192.0.2.10", DHCP: "Disable",
		},
		passwd:   "password",
		selected: 1,
	}
	for i := 1; i <= 8; i++ {
		s.ports = append(s.ports, Port{Name: fmt.Sprintf("g%d", i), Status: "Up",
			Speed: "Auto", SpeedID: 1, Linked: "1000M", Flow: "Disable", FlowID: 2})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, "<html><title>NETGEAR ProSAFE Plus Switch</title></html>")
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if r.Form.Get("password") != s.passwd {
			fmt.Fprint(w, `<html><input type=hidden name='err_msg' value='The password is invalid.'></html>`)
			return
		}
		w.Header().Add("Set-Cookie", "GS108SID="+s.cookie+"; Path=/")
		fmt.Fprint(w, `<html><body onload="RedirectToIndexPage();"></body></html>`)
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// Read the raw header: net/http's cookie parser drops a value
			// containing a backslash, which is exactly the case under test.
			if !strings.Contains(r.Header.Get("Cookie"), "GS108SID="+s.cookie) {
				http.Error(w, "no session", http.StatusForbidden)
				return
			}
			h(w, r)
		}
	}
	record := func(r *http.Request) url.Values {
		_ = r.ParseForm()
		s.mu.Lock()
		s.posts = append(s.posts, r.PostForm)
		s.mu.Unlock()
		return r.PostForm
	}
	mux.HandleFunc("/logout.cgi", auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "bye")
	}))
	mux.HandleFunc("/getstatus.cgi", auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "disable")
	}))
	mux.HandleFunc(PageInfo, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.infoPage())
	}))
	mux.HandleFunc(PagePorts, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.portPage())
	}))
	mux.HandleFunc(cgiPorts, auth(func(w http.ResponseWriter, r *http.Request) {
		form := record(r)
		if form.Get("hash") == fmt.Sprint(s.hash) {
			s.mu.Lock()
			id, _ := parseID(form.Get("SPEED"))
			flow, _ := parseID(form.Get("FLOW_CONTROL"))
			for i := range s.ports {
				if form.Get(fmt.Sprintf("port%d", i+1)) == "" {
					continue
				}
				s.ports[i].Speed, s.ports[i].SpeedID = speedNames[id], id
				s.ports[i].Flow, s.ports[i].FlowID = flowNames[flow], flow
			}
			s.mu.Unlock()
		}
		fmt.Fprint(w, s.portPage())
	}))
	mux.HandleFunc(PagePVID, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.pvidPage())
	}))
	mux.HandleFunc(cgiPVID, auth(func(w http.ResponseWriter, r *http.Request) {
		form := record(r)
		s.mu.Lock()
		if s.failPVID {
			s.mu.Unlock()
			fmt.Fprint(w, errPage("The VLAN type is invalid. Select a valid VLAN type, and then try again."))
			return
		}
		if form.Get("hash") == fmt.Sprint(s.hash) {
			vid, _ := parseID(form.Get("pvid"))
			for i := range s.ports {
				if form.Get(fmt.Sprintf("port%d", i+1)) != "" {
					s.pvids[i+1] = vid
				}
			}
		}
		s.mu.Unlock()
		fmt.Fprint(w, s.pvidPage())
	}))
	mux.HandleFunc(PageVLANMode, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.vlanPage())
	}))
	mux.HandleFunc(cgiVLANMode, auth(func(w http.ResponseWriter, r *http.Request) {
		form := record(r)
		s.mu.Lock()
		switch form.Get("ACTION") {
		case "Add":
			if id, err := parseID(form.Get("ADD_VLANID")); err == nil {
				s.vlans = append(s.vlans, id)
				s.members[id] = strings.Repeat("3", len(s.ports))
			}
		case "Delete":
			for name, vals := range form {
				if strings.HasPrefix(name, "vlanck") && len(vals) > 0 {
					id, _ := parseID(vals[0])
					s.removeVLAN(id)
				}
			}
		default:
			s.vlanOn = form.Get("status") == "Enable"
		}
		s.mu.Unlock()
		fmt.Fprint(w, s.vlanPage())
	}))
	mux.HandleFunc(PageMembership, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.memberPage(0))
	}))
	mux.HandleFunc(cgiMembership, auth(func(w http.ResponseWriter, r *http.Request) {
		form := record(r)
		s.mu.Lock()
		vid, _ := parseID(form.Get("VLAN_ID"))
		mem := form.Get("hiddenMem")
		if vid != s.selected {
			// Selecting a VLAN returns that VLAN's current membership and
			// ignores the string the caller sent.
			s.selected = vid
		} else if mem != "" && form.Get("hash") == fmt.Sprint(s.hash) {
			s.members[vid] = mem
		}
		s.mu.Unlock()
		fmt.Fprint(w, s.memberPage(vid))
	}))
	mux.HandleFunc(PageStats, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, fixture(t, "stats.html"))
	}))
	mux.HandleFunc(cgiStats, auth(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, fixture(t, "stats.html"))
	}))
	mux.HandleFunc(PageCable, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, fixture(t, "cable.html"))
	}))
	mux.HandleFunc(cgiCable, auth(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, fixture(t, "cable_result.html"))
	}))
	mux.HandleFunc(PageMirror, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.mirrorPage())
	}))
	mux.HandleFunc(cgiMirror, auth(func(w http.ResponseWriter, r *http.Request) {
		form := record(r)
		s.mu.Lock()
		mem := form.Get("hiddenMem")
		m := Mirror{Enabled: form.Get("mirroring") == "0"}
		if d := form.Get("select"); d != "0" {
			m.Destination = "g" + d
		}
		for i, c := range mem {
			if c == '1' {
				m.Sources = append(m.Sources, fmt.Sprintf("g%d", i+1))
			}
		}
		s.mirror = m
		s.mu.Unlock()
		fmt.Fprint(w, s.mirrorPage())
	}))
	mux.HandleFunc(PagePassword, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="user.cgi">
<input type="password" name="oldPassword"><input type="password" name="newPassword">
<input type="password" name="reNewPassword">
<input type="hidden" name="hash" value="`+fmt.Sprint(s.hash)+`"></form></html>`)
	}))
	mux.HandleFunc(cgiPassword, auth(func(w http.ResponseWriter, r *http.Request) {
		form := record(r)
		s.mu.Lock()
		if form.Get("oldPassword") != s.passwd {
			s.mu.Unlock()
			fmt.Fprint(w, errPage("The current password is invalid."))
			return
		}
		s.passwd = form.Get("newPassword")
		s.mu.Unlock()
		fmt.Fprint(w, s.infoPage())
	}))
	mux.HandleFunc(PageReboot, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="device_reboot.cgi">
<input type="checkbox" name="CBox"><input type="hidden" name="hash" value="`+fmt.Sprint(s.hash)+`"></form></html>`)
	}))
	mux.HandleFunc(cgiReboot, auth(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		s.mu.Lock()
		s.reboots++
		s.mu.Unlock()
		// The real switch drops the connection; closing without a body after
		// the handler returns is close enough for the driver's tolerance.
		hj, _ := w.(http.Hijacker)
		if conn, _, err := hj.Hijack(); err == nil {
			conn.Close()
		}
	}))
	srv := httptest.NewServer(mux)
	return s, srv
}

func (s *fakeSwitch) nextHash() {
	s.hash++
	if s.hash == 0 {
		s.hash = 1
	}
}

func (s *fakeSwitch) portPage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHash()
	var b strings.Builder
	fmt.Fprintf(&b, `<html><form method="post" action="status.cgi"><table>`)
	b.WriteString(`<tr><td></td><td></td><td></td><td><select name="SPEED" disabled><option value="0"></option><option value="1">Auto</option><option value="2">Disable</option></select></td><td></td><td><select name="FLOW_CONTROL" disabled><option value="0"></option><option value="1">Enable</option><option value="2">Disable</option></select></td></tr>`)
	for _, p := range s.ports {
		fmt.Fprintf(&b, `<tr class="portID"><td><input class="checkbox" type="checkbox" name="port%s" value="checked"></td><td>%s<input type="hidden" value="%s"></td><td>%s<input type="hidden" value="%s"></td><td>%s<input type="hidden" value="%d"></td><td>%s<input type="hidden" value="%s"></td><td>%s<input type="hidden" value="%d"></td></tr>`,
			strings.TrimPrefix(p.Name, "g"), strings.TrimPrefix(p.Name, "g"), strings.TrimPrefix(p.Name, "g"),
			p.Status, p.Status, p.Speed, p.SpeedID, p.Linked, p.Linked, p.Flow, p.FlowID)
	}
	b.WriteString(`</table>`)
	fmt.Fprintf(&b, `<input type="hidden" name='hash' id='hash' value='%d'></form></html>`, s.hash)
	return b.String()
}

func (s *fakeSwitch) pvidPage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHash()
	var b strings.Builder
	b.WriteString(`<html><form method="post" action="portPVID.cgi"><table>`)
	b.WriteString(`<tr id="g_1_1"><td></td><td></td><td><input type="text" name="pvid" value="" disabled></td></tr>`)
	for i := range s.ports {
		fmt.Fprintf(&b, `<tr class="portID"><td><input type="checkbox" class='checkbox' name="port%d" value="checked"></td><td>%d<input type="hidden" value="%d"></td><td>%d</td></tr>`,
			i+1, i+1, i+1, s.pvids[i+1])
	}
	b.WriteString(`</table>`)
	fmt.Fprintf(&b, `<input type="hidden" name='hash' id='hash' value='%d'></form></html>`, s.hash)
	return b.String()
}

func (s *fakeSwitch) vlanPage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHash()
	checked := "Disable"
	if s.vlanOn {
		checked = "Enable"
	}
	var b strings.Builder
	b.WriteString(`<html><form method="post" action="8021qCf.cgi"><table><tr><td>`)
	fmt.Fprintf(&b, `<input type="radio" name="status" value="Disable"`)
	if checked == "Disable" {
		b.WriteString(` checked`)
	}
	fmt.Fprintf(&b, `><input type="radio" name="status" value="Enable"`)
	if checked == "Enable" {
		b.WriteString(` checked`)
	}
	b.WriteString(`></td></tr>`)
	if s.vlanOn {
		for i, id := range s.vlans {
			fmt.Fprintf(&b, `<tr><td><input type="checkbox" name="vlanck%d" value="%d"></td><td>%d</td></tr>`,
				i+1, id, id)
		}
		fmt.Fprintf(&b, `<input type="hidden" name="vlanNum" value="%d">`, len(s.vlans))
		b.WriteString(`<input type="hidden" name="MANAGEMENT_VLAN_ID" value="1">`)
	}
	b.WriteString(`</table>`)
	fmt.Fprintf(&b, `<input type="hidden" name="ACTION" value=""><input type="hidden" name='hash' id='hash' value='%d'></form></html>`, s.hash)
	return b.String()
}

func (s *fakeSwitch) memberPage(selected int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHash()
	if selected == 0 {
		selected = s.vlans[0]
	}
	s.selected = selected
	var b strings.Builder
	b.WriteString(`<html><form method="post" action="8021qMembe.cgi"><select name="VLAN_ID">`)
	for _, id := range s.vlans {
		fmt.Fprintf(&b, `<option value="%d">%d</option>`, id, id)
	}
	b.WriteString(`</select><input type="hidden" name="VLAN_ID_HD" value="1">`)
	fmt.Fprintf(&b, `<input name="hiddenMem" id="hiddenMem" value="%s" type="hidden">`, s.members[selected])
	b.WriteString(`<input type="hidden" name='hash' id='hash' value='` + fmt.Sprint(s.hash) + `'></form></html>`)
	return b.String()
}

func (s *fakeSwitch) mirrorPage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHash()
	status := "1"
	if s.mirror.Enabled {
		status = "0"
	}
	mem := make([]byte, len(s.ports))
	for i := range mem {
		mem[i] = '0'
	}
	for _, name := range s.mirror.Sources {
		n := portIndex(name)
		if n >= 1 && n <= len(mem) {
			mem[n-1] = '1'
		}
	}
	dest := "0"
	if s.mirror.Destination != "" {
		dest = strings.TrimPrefix(s.mirror.Destination, "g")
	}
	var b strings.Builder
	b.WriteString(`<html><form method="post" action="mirror.cgi"><select name="mirroring">`)
	for _, opt := range []string{"0", "1"} {
		fmt.Fprintf(&b, `<option value="%s"`, opt)
		if opt == status {
			b.WriteString(` selected`)
		}
		b.WriteString(`>`)
		if opt == "0" {
			b.WriteString("Enable")
		} else {
			b.WriteString("Disable")
		}
		b.WriteString(`</option>`)
	}
	b.WriteString(`</select><select name="select">`)
	for i := 0; i <= len(s.ports); i++ {
		fmt.Fprintf(&b, `<option value="%d"`, i)
		if fmt.Sprint(i) == dest {
			b.WriteString(` selected`)
		}
		fmt.Fprintf(&b, `>%d</option>`, i)
	}
	b.WriteString(`</select>`)
	fmt.Fprintf(&b, `<input name="hiddenMem" id="hiddenMem" value="%s" type="hidden">`, string(mem))
	fmt.Fprintf(&b, `<input type="hidden" name='hash' id='hash' value='%d'></form></html>`, s.hash)
	return b.String()
}

func (s *fakeSwitch) infoPage() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHash()
	return fmt.Sprintf(`<html><form method="post" action="switch_info.cgi"><table>
<tr><td>Product Name</td><td>%s</td></tr>
<tr><td>Switch Name</td><td><input type="text" name="switch_name" value="%s"></td></tr>
<tr><td>Firmware Version</td><td>%s</td></tr>
<tr><td>DHCP Mode</td><td><select name="dhcpmode"><option value="0">Disable</option><option value="1">Enable</option></select></td></tr>
<tr><td>IP Address</td><td><input type="text" name="ip_address" value="%s"></td></tr>
</table><input type="hidden" name='hash' id='hash' value='%d'></form></html>`,
		s.info.Model, s.info.Name, s.info.Firmware, s.info.IP, s.hash)
}

func (s *fakeSwitch) removeVLAN(id int) {
	var keep []int
	for _, v := range s.vlans {
		if v != id {
			keep = append(keep, v)
		}
	}
	s.vlans = keep
	delete(s.members, id)
}

func errPage(msg string) string {
	return `<html><input type=hidden name='err_msg' value='` + msg + `'></html>`
}

func parseID(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errors.New("empty")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

func login(t *testing.T, srv *httptest.Server) (*Driver, *webui.Session) {
	t.Helper()
	sess, err := webui.New(webui.Options{
		Host:          srv.URL,
		Password:      "password",
		LoginPath:     PageLogin,
		PasswordField: "password",
		ManualCookies: true,
		MinimalLogin:  true,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := New(sess)
	d.Verify = true
	// The fake switch applies a write immediately, so there is nothing to
	// settle; the real firmware needs about 1.5s.
	d.VerifySettle = time.Millisecond
	return d, sess
}

func TestDriverReads(t *testing.T) {
	_, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx := context.Background()

	info, err := d.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Model != "GS108PEv3" || info.Name != "plus-lab" {
		t.Errorf("info = %+v", info)
	}
	ports, err := d.Ports(ctx)
	if err != nil || len(ports) != 8 {
		t.Fatalf("ports = %v, %v", ports, err)
	}
	if on, err := d.VLANMode(ctx); err != nil || on {
		t.Errorf("vlan mode = %v, %v", on, err)
	}
	if stats, err := d.Stats(ctx); err != nil || len(stats) != 8 {
		t.Errorf("stats = %v, %v", stats, err)
	}
	if m, err := d.MirrorConfig(ctx); err != nil || m.Enabled {
		t.Errorf("mirror = %v, %v", m, err)
	}
	if err := d.KeepAlive(ctx); err != nil {
		t.Errorf("keepalive: %v", err)
	}
	if err := d.Logout(ctx); err != nil {
		t.Errorf("logout: %v", err)
	}
}

func TestSetPorts(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	if err := d.SetPorts(context.Background(), []string{"g8"}, PortChange{Speed: "disable"}); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	last := sw.posts[len(sw.posts)-1]
	speed := sw.ports[7].Speed
	sw.mu.Unlock()
	if last.Get("port8") != "checked" {
		t.Errorf("port8 not selected: %v", last)
	}
	if last.Get("SPEED") != "2" {
		t.Errorf("SPEED = %q, want 2", last.Get("SPEED"))
	}
	if last.Get("FLOW_CONTROL") != "2" {
		t.Errorf("FLOW_CONTROL = %q, want the row's current 2", last.Get("FLOW_CONTROL"))
	}
	if last.Get("hash") == "" {
		t.Error("no hash in post")
	}
	if speed != "Disable" {
		t.Errorf("speed after write = %q", speed)
	}
}

func TestSetPVIDRequiresVLANMode(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	err := d.SetPVID(context.Background(), []string{"g8"}, 7)
	if !errors.Is(err, ErrVLANModeDisabled) {
		t.Fatalf("err = %v", err)
	}
	sw.mu.Lock()
	posts := len(sw.posts)
	pvid := sw.pvids[8]
	sw.mu.Unlock()
	if posts != 0 || pvid != 1 {
		t.Errorf("driver posted %d times, pvid = %d", posts, pvid)
	}
}

func TestSetPVIDWhenEnabled(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx := context.Background()
	if err := d.SetVLANMode(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPVID(ctx, []string{"g8"}, 7); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	last := sw.posts[len(sw.posts)-1]
	pvid := sw.pvids[8]
	sw.mu.Unlock()
	if last.Get("pvid") != "7" || last.Get("port8") != "checked" {
		t.Errorf("pvid post = %v", last)
	}
	if pvid != 7 {
		t.Errorf("pvid after write = %d", pvid)
	}
}

func TestPVIDError(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx := context.Background()
	if err := d.SetVLANMode(ctx, true); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	sw.failPVID = true
	sw.mu.Unlock()
	err := d.SetPVID(ctx, []string{"g8"}, 7)
	var f *webui.Failure
	if !errors.As(err, &f) || !strings.Contains(f.Message, "VLAN type is invalid") {
		t.Fatalf("err = %v", err)
	}
}

func TestMembership(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx := context.Background()
	members, err := d.Members(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 8 || members[0].State != MemberTagged {
		t.Fatalf("members = %+v", members)
	}
	if err := d.SetMembers(ctx, 10, []MemberChange{
		{Port: "g1", State: MemberUntagged},
		{Port: "g2", State: MemberTagged},
		{Port: "g6", State: MemberNone},
	}); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	mem := sw.members[10]
	sw.mu.Unlock()
	if mem != "12222322" {
		t.Errorf("membership = %q, want 12222322", mem)
	}
}

func TestVLANAddDelete(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx := context.Background()
	if err := d.SetVLANMode(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := d.AddVLAN(ctx, 30); err != nil {
		t.Fatal(err)
	}
	vlans, err := d.VLANs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range vlans {
		found = found || v.ID == 30
	}
	if !found {
		t.Errorf("VLAN 30 missing from %+v", vlans)
	}
	if err := d.DeleteVLAN(ctx, 30); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	left := fmt.Sprint(sw.vlans)
	sw.mu.Unlock()
	if left != "[1 10]" {
		t.Errorf("vlans after delete = %s", left)
	}
}

func TestCableTest(t *testing.T) {
	_, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	res, err := d.CableTest(context.Background(), []string{"g1", "g2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 8 || res[1].Status != "Open" {
		t.Errorf("cable = %+v", res)
	}
}

func TestSetMirror(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx := context.Background()
	want := Mirror{Enabled: true, Destination: "g8", Sources: []string{"g1", "g2"}}
	if err := d.SetMirror(ctx, want); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	got := sw.mirror
	sw.mu.Unlock()
	if !got.Enabled || got.Destination != "g8" || fmt.Sprint(got.Sources) != "[g1 g2]" {
		t.Errorf("mirror = %+v", got)
	}
}

func TestChangePassword(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	if err := d.ChangePassword(context.Background(), "password", "s3cret-new"); err != nil {
		t.Fatal(err)
	}
	sw.mu.Lock()
	pw := sw.passwd
	sw.mu.Unlock()
	if pw != "s3cret-new" {
		t.Errorf("password = %q", pw)
	}
}

func TestRebootToleratesDrop(t *testing.T) {
	sw, srv := newFakeSwitch(t)
	defer srv.Close()
	d, _ := login(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := d.Reboot(ctx); err != nil {
		t.Fatalf("reboot: %v", err)
	}
	sw.mu.Lock()
	n := sw.reboots
	sw.mu.Unlock()
	if n != 1 {
		t.Errorf("reboots = %d", n)
	}
}

// The port-based page carries one digit per port in hiddenMem. Group numbers
// come from the digit, so a group split in the middle of the panel keeps the
// ports in panel order within each group.
func TestParsePortBasedGroups(t *testing.T) {
	page := `<html><body><form method="post" action="portBasedAdvanced.cgi">
<input type="hidden" name="hiddenMem" id="hiddenMem" value="11221122">
<input type="hidden" name='hash' id='hash' value='9'>
</form></body></html>`
	groups := ParsePortBasedGroups(page)
	if len(groups) != 2 {
		t.Fatalf("groups = %v", groups)
	}
	if got := strings.Join(groups[0], ","); got != "g1,g2,g5,g6" {
		t.Errorf("group 1 = %s", got)
	}
	if got := strings.Join(groups[1], ","); got != "g3,g4,g7,g8" {
		t.Errorf("group 2 = %s", got)
	}
}

func TestParsePortBasedGroupsIgnoresUngrouped(t *testing.T) {
	page := `<input type="hidden" name="hiddenMem" value="00110000">`
	groups := ParsePortBasedGroups(page)
	if len(groups) != 1 || strings.Join(groups[0], ",") != "g3,g4" {
		t.Fatalf("groups = %v", groups)
	}
	if got := ParsePortBasedGroups(`<input type="hidden" name="hiddenMem" value="">`); got != nil {
		t.Fatalf("empty page = %v, want nil", got)
	}
}

// hiddenFields exists because the firmware ignores an Add post without the
// page's empty hiddVlan input, and the browser submits the whole form. Only
// hidden inputs are copied; visible fields belong to the caller.
func TestHiddenFields(t *testing.T) {
	body := `<form action="8021qCf.cgi">
<input class="radioStyle" type='radio' value='Enable' name='status' checked/>
<input type="text" name="ADD_VLANID" value="">
<input type="hidden" name="hiddVlan" value="">
<input type="hidden" name="vlanNum" value="1">
<input type='hidden' name='hash' id='hash' value='3505'>
</form>`
	got := hiddenFields(body)
	if got.Get("hiddVlan") != "" {
		t.Errorf("hiddVlan missing or not empty: %v", got)
	}
	if got.Get("vlanNum") != "1" || got.Get("hash") != "3505" {
		t.Errorf("hidden fields = %v", got)
	}
	if got.Has("ADD_VLANID") || got.Has("status") {
		t.Errorf("visible fields were copied: %v", got)
	}
}
