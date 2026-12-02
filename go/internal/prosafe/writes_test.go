package prosafe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/webui"
)

// writesServer is a stand-in for the port, identity, VLAN and reboot pages,
// with the same "only apply when submt is 0x10" rule as the firmware.
type writesServer struct {
	mu      sync.Mutex
	ports   []Port
	vlans   []VLAN
	info    Info
	posts   []url.Values
	reboots int
	down    time.Time // while now is before this, the login page fails
}

func newWritesServer(t *testing.T) (*writesServer, *httptest.Server) {
	t.Helper()
	s := &writesServer{
		info:  Info{Name: "gs110tp", Location: "lab", Contact: "ops", Model: "GS110TP", Firmware: "5.4.2.18"},
		vlans: []VLAN{{ID: 1, Name: "Default", Type: "Default"}},
	}
	for i := 1; i <= 4; i++ {
		s.ports = append(s.ports, Port{
			Name: fmt.Sprintf("g%d", i), Admin: "Enable", Speed: "Auto",
			Physical: "1000 Mbps Full Duplex", Link: "Link Up", Trap: "Enable",
			FrameSize: "1518", MAC: fmt.Sprintf("00:00:00:00:00:%02d", i),
		})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/base/main_login.html", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		down := time.Now().Before(s.down)
		s.mu.Unlock()
		if down {
			http.Error(w, "rebooting", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "0a1b2c", Path: "/"})
			fmt.Fprint(w, "<html>ok</html>")
			return
		}
		fmt.Fprint(w, "<html>login</html>")
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("SID"); err != nil || c.Value != "0a1b2c" {
				http.Error(w, "no session", http.StatusForbidden)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc(PagePorts, auth(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.portPage(PagePorts))
	}))
	mux.HandleFunc(PagePortsWrite, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.mu.Lock()
			s.posts = append(s.posts, r.Form)
			if r.Form.Get("submt") == ApplyValue {
				s.applyPorts(r.Form)
			}
			s.mu.Unlock()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.portPage(PagePortsWrite))
	}))
	mux.HandleFunc(PageInfo, auth(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.infoPage())
	}))
	mux.HandleFunc(PageInfoWrite, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.mu.Lock()
			s.posts = append(s.posts, r.Form)
			if r.Form.Get("submt") == ApplyValue {
				s.info.Name = r.Form.Get("sysName")
				s.info.Location = r.Form.Get("sysLocation")
				s.info.Contact = r.Form.Get("sysContact")
			}
			s.mu.Unlock()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.infoPage())
	}))
	mux.HandleFunc(PageVLANs, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.mu.Lock()
			s.posts = append(s.posts, r.Form)
			s.applyVLANs(r.Form)
			s.mu.Unlock()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.vlanPage())
	}))
	mux.HandleFunc(PageReboot, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.mu.Lock()
			s.posts = append(s.posts, r.Form)
			if r.Form.Get("submt") == ApplyValue && r.Form.Get("CBox_2") != "" {
				s.reboots++
				s.down = time.Now().Add(300 * time.Millisecond)
			}
			s.mu.Unlock()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.rebootPage())
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return s, srv
}

func (s *writesServer) portPage(action string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<form method="post" action="%s"><table><tr>
<td>&nbsp;</td><td>Port</td><td>Description</td><td>Port Type</td><td>Admin Mode</td>
<td>Port Speed</td><td>Physical Status</td><td>Link Status</td><td>Link Trap</td>
<td>Maximum Frame Size</td><td>MAC Address</td><td>LACP</td><td>LAG</td></tr>`, action)
	b.WriteString(`<tr id="editRow"><td><input name="CBox_1" type="checkbox"></td><td></td>
<td><input name="portDesc" value=""></td><td></td>
<td><select name="adminMode"><option value="None"></option><option value="Enable" selected="selected">Enable</option>
<option value="Disable">Disable</option></select></td>
<td><select name="physicalMode"><option value="None"></option><option value="Auto" selected="selected">Auto</option>
<option value="MbpsFullDuplex100">100 Mbps Full Duplex</option></select></td>
<td></td><td></td>
<td><select name="linkTrap"><option value="None"></option><option value="Enable" selected="selected">Enable</option>
<option value="Disable">Disable</option></select></td>
<td><input name="frameSize" value=""></td><td></td><td></td><td></td></tr>
`)
	for _, p := range s.ports {
		fmt.Fprintf(&b, `<tr><td><input type="checkbox" name="CBox_1" value="checkbox"></td><td>%s</td>
<td>%s</td><td></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>
<td>%s</td><td>%s</td><td>1</td><td>1</td></tr>
`, p.Name, p.Description, p.Admin, p.Speed, p.Physical, p.Link, p.Trap, p.FrameSize, p.MAC)
	}
	b.WriteString(`</table><input type="hidden" name="unit_no" value="1">
<input type="hidden" name="multiple_ports" value="0">
<input type="hidden" name="selectedPorts" value="">
<input type="hidden" name="submt" value=""></form>`)
	return b.String()
}

func (s *writesServer) applyPorts(form url.Values) {
	for _, name := range strings.Split(form.Get("selectedPorts"), ";") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		for i := range s.ports {
			if !strings.EqualFold(s.ports[i].Name, name) {
				continue
			}
			switch form.Get("adminMode") {
			case "Enable", "Disable":
				s.ports[i].Admin = form.Get("adminMode")
			}
			if v, ok := form["portDesc"]; ok {
				s.ports[i].Description = v[0]
			}
			switch form.Get("physicalMode") {
			case "Auto":
				s.ports[i].Speed = "Auto"
			case "MbpsFullDuplex100":
				s.ports[i].Speed = "100 Mbps Full Duplex"
			}
			switch form.Get("linkTrap") {
			case "Enable", "Disable":
				s.ports[i].Trap = form.Get("linkTrap")
			}
			if v := form.Get("frameSize"); v != "" {
				s.ports[i].FrameSize = v
			}
		}
	}
}

func (s *writesServer) infoPage() string {
	return fmt.Sprintf(`<form method="post" action="%s"><table>
<tr><td>System Name</td><td><input name="sysName" value="%s"></td></tr>
<tr><td>System Location</td><td><input name="sysLocation" value="%s"></td></tr>
<tr><td>System Contact</td><td><input name="sysContact" value="%s"></td></tr>
<tr><td>Model Name</td><td>%s</td></tr>
<tr><td>Software Version</td><td>%s</td></tr>
</table><input type="hidden" name="submt" value=""></form>`,
		PageInfoWrite, s.info.Name, s.info.Location, s.info.Contact, s.info.Model, s.info.Firmware)
}

func (s *writesServer) vlanPage() string {
	var b strings.Builder
	fmt.Fprintf(&b, `<form method="post" action="%s"><table><tr><td>&nbsp;</td>
<td>VLAN ID</td><td>VLAN Name</td><td>VLAN Type</td></tr>
<tr id="editRow"><td><input name="CBox" type="checkbox"></td>
<td><input name="vlan_id" value=""></td><td><input name="vlan_name" value=""></td><td></td></tr>`, PageVLANs)
	for i, v := range s.vlans {
		fmt.Fprintf(&b, `<tr><td><input type="checkbox" name="1.%d.3.CBox_1" value="checkbox"></td>
<td><input name="1.%d.3.vlanId" value="%d"></td>
<td><input name="1.%d.3.vlanName" value="%s"></td>
<td><input name="1.%d.3.vlanType" value="%s"></td></tr>`,
			i, i, v.ID, i, v.Name, i, v.Type)
	}
	b.WriteString(`</table>
<input type="hidden" name="add" value="">
<input type="hidden" name="delete" value="">
<input type="hidden" name="submt" value="">
</form>`)
	return b.String()
}

func (s *writesServer) applyVLANs(form url.Values) {
	switch {
	case form.Get("add") == ApplyValue:
		id := atoi(form.Get("vlan_id"))
		if id == 0 {
			return
		}
		for _, v := range s.vlans {
			if v.ID == id {
				return
			}
		}
		s.vlans = append(s.vlans, VLAN{ID: id, Name: form.Get("vlan_name"), Type: "Static"})
		sort.Slice(s.vlans, func(i, j int) bool { return s.vlans[i].ID < s.vlans[j].ID })
	case form.Get("delete") == ApplyValue:
		drop := map[int]bool{}
		for k := range form {
			if !strings.HasSuffix(k, ".CBox_1") {
				continue
			}
			prefix := strings.TrimSuffix(k, "CBox_1")
			if id := atoi(form.Get(prefix + "vlanId")); id != 0 {
				drop[id] = true
			}
		}
		var keep []VLAN
		for _, v := range s.vlans {
			if !drop[v.ID] {
				keep = append(keep, v)
			}
		}
		s.vlans = keep
	}
}

func (s *writesServer) rebootPage() string {
	return fmt.Sprintf(`<form method="post" action="%s">
<input type="checkbox" name="CBox_2" value="0">
<input type="hidden" name="submt" value=""></form>`, PageReboot)
}

func (s *writesServer) driver(t *testing.T, srv *httptest.Server) *Driver {
	t.Helper()
	sess, err := webui.New(webui.Options{Host: srv.URL, Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	return New(sess)
}

func TestSetPortsChangesOnlyRequestedFields(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)

	want := "uplink"
	if err := d.SetPorts(context.Background(), []string{"g1", "g2"},
		PortChange{Admin: "disable", Description: &want, Speed: "100-full"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		p := s.ports[i]
		if p.Admin != "Disable" || p.Description != "uplink" || p.Speed != "100 Mbps Full Duplex" {
			t.Fatalf("%s = %+v", p.Name, p)
		}
		if p.Trap != "Enable" || p.FrameSize != "1518" || p.Physical != "1000 Mbps Full Duplex" {
			t.Fatalf("%s changed an unrequested field: %+v", p.Name, p)
		}
	}
	if s.ports[2].Admin != "Enable" || s.ports[2].Description != "" {
		t.Fatalf("g3 changed: %+v", s.ports[2])
	}
	post := s.posts[0]
	if got := post.Get("selectedPorts"); got != "g1;g2;" {
		t.Fatalf("selectedPorts = %q", got)
	}
	if got := len(post["CBox_1"]); got != 2 {
		t.Fatalf("CBox_1 entries = %d", got)
	}
	if post.Get("adminMode") != "Disable" || post.Get("portDesc") != "uplink" || post.Get("physicalMode") != "MbpsFullDuplex100" {
		t.Fatalf("payload = %v", post)
	}
	if post.Get("linkTrap") != "" || post.Get("frameSize") != "" {
		t.Fatalf("payload set an unrequested field: %v", post)
	}
}

func TestSetPortsClearsDescription(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)
	s.ports[0].Description = "old"
	empty := ""
	if err := d.SetPorts(context.Background(), []string{"g1"}, PortChange{Description: &empty}); err != nil {
		t.Fatal(err)
	}
	if s.ports[0].Description != "" {
		t.Fatalf("description = %q", s.ports[0].Description)
	}
}

func TestSetPortsRejectsBadInput(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)
	long := strings.Repeat("x", 65)
	for _, c := range []PortChange{
		{},
		{Admin: "maybe"},
		{Speed: "100g"},
		{Trap: "sometimes"},
		{FrameSize: -1},
		{Description: &long},
	} {
		if err := d.SetPorts(context.Background(), []string{"g1"}, c); err == nil {
			t.Fatalf("change %+v was accepted", c)
		}
	}
	if len(s.posts) != 0 {
		t.Fatalf("%d posts on bad input", len(s.posts))
	}
}

func TestSetInfoOnlyRequestedField(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)
	name := "core-switch"
	if err := d.SetInfo(context.Background(), InfoChange{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if s.info.Name != name || s.info.Location != "lab" || s.info.Contact != "ops" {
		t.Fatalf("info = %+v", s.info)
	}
	if err := d.SetInfo(context.Background(), InfoChange{}); err == nil {
		t.Fatal("empty change accepted")
	}
}

func TestAddAndDeleteVLAN(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)

	if err := d.AddVLAN(context.Background(), 10, "office"); err != nil {
		t.Fatal(err)
	}
	if len(s.vlans) != 2 || s.vlans[1].ID != 10 || s.vlans[1].Name != "office" {
		t.Fatalf("vlans = %+v", s.vlans)
	}
	if got := s.posts[0].Get("add"); got != ApplyValue {
		t.Fatalf("add = %q", got)
	}
	if got := s.posts[0].Get("submt"); got != "" {
		t.Fatalf("submt = %q, want empty", got)
	}

	if err := d.DeleteVLAN(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	if len(s.vlans) != 1 || s.vlans[0].ID != 1 {
		t.Fatalf("vlans = %+v", s.vlans)
	}
	if got := s.posts[1].Get("delete"); got != ApplyValue {
		t.Fatalf("delete = %q", got)
	}
	if got := s.posts[1].Get("1.1.3.CBox_1"); got != "checkbox" {
		t.Fatalf("row checkbox = %q", got)
	}
}

func TestVLANWriteRefusals(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)
	if err := d.DeleteVLAN(context.Background(), 1); err == nil {
		t.Fatal("VLAN 1 delete accepted")
	}
	if err := d.DeleteVLAN(context.Background(), 99); err == nil {
		t.Fatal("missing VLAN delete accepted")
	}
	if err := d.AddVLAN(context.Background(), 1, "x"); err == nil {
		t.Fatal("VLAN 1 add accepted")
	}
	if err := d.AddVLAN(context.Background(), 10, strings.Repeat("x", 33)); err == nil {
		t.Fatal("long VLAN name accepted")
	}
	if len(s.posts) != 0 {
		t.Fatalf("%d posts on refusal", len(s.posts))
	}
}

func TestRebootWaitsForDevice(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)

	if err := d.Reboot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.reboots != 1 {
		t.Fatalf("reboots = %d", s.reboots)
	}
	start := time.Now()
	if err := d.WaitReady(context.Background(), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
		t.Fatalf("returned after %s, before the device went down", elapsed)
	}
	if got := s.posts[0].Get("CBox_2"); got == "" {
		t.Fatalf("reboot post has no checkbox")
	}
	if got := s.posts[0].Get("submt"); got != ApplyValue {
		t.Fatalf("submt = %q", got)
	}
}

func TestWaitReadyTimesOut(t *testing.T) {
	s, srv := newWritesServer(t)
	d := s.driver(t, srv)
	s.mu.Lock()
	s.down = time.Now().Add(time.Hour)
	s.mu.Unlock()
	if err := d.WaitReady(context.Background(), 300*time.Millisecond); err == nil {
		t.Fatal("WaitReady returned nil while the device was down")
	}
}
