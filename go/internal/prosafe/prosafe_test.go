package prosafe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Netquor/netgear/go/internal/webui"
)

// sysInfoPage is a redacted capture of the 5.4.x system page. The layout
// matters, the values do not.
const sysInfoPage = `<html><body>
<form method="post" action="/base/system/management/sysInfo_rw.html">
<input type="text" name="sysName" value="lab-switch">
<input type="text" name="sysLocation" value="rack 4">
<input type="text" name="sysContact" value="ops@example.invalid">
<input type="hidden" name="submt" value="">
</form>
<table>
<tr><td>System Name</td><td>lab-switch</td></tr>
<tr><td>System Location</td><td>rack 4</td></tr>
<tr><td>System Contact</td><td>ops@example.invalid</td></tr>
<tr><td>Serial Number</td><td>SN000001</td></tr>
<tr><td>System Object ID</td><td>1.3.6.1.4.1.4526.100.4.18</td></tr>
<tr><td>Date &amp; Time</td><td>Jan 01 1970 00:00:53</td></tr>
<tr><td>System Up Time</td><td>0 days 0 hours 0 mins 53 secs</td></tr>
<tr><td>Base MAC Address</td><td>8C:3B:AD:00:00:01</td></tr>
<tr><td>&nbsp;</td></tr>
<tr><td>Model Name</td><td>Boot Version</td><td>Software Version</td></tr>
<tr><td>GS108Tv2</td><td>B5.1.0.2</td><td>5.4.2.30</td></tr>
</table>
</body></html>`

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return webui.Latin1(b)
}

// switchServer is a stand-in for the appliance. It enforces the same two
// quirks the real firmware has: a session cookie from the login form, and
// silent no-ops when submt is missing.
type switchServer struct {
	t        *testing.T
	mux      *http.ServeMux
	posts    []url.Values
	state    map[string]*PVID // per-port state, seeded from the fixture
	logins   int
	rejected bool
	ignore   bool                  // accept writes and change nothing
	noRead   bool                  // serve only the read/write page, like 5.4.2.30
	members  map[int][]MemberState // VLAN -> one state per membership column
}

func newSwitchServer(t *testing.T) *switchServer {
	s := &switchServer{t: t, mux: http.NewServeMux(), state: map[string]*PVID{}}
	s.members = map[int][]MemberState{
		1: allMembers(MemberUntagged),
		2: allMembers(MemberBlocked),
		3: allMembers(MemberBlocked),
	}
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html><body>login</body></html>")
	})
	s.mux.HandleFunc("/base/main_login.html", func(w http.ResponseWriter, r *http.Request) {
		s.logins++
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if r.Form.Get("pwd") != "secret" {
			s.rejected = true
			w.WriteHeader(200)
			fmt.Fprint(w, `<form><input type="hidden" name="err_msg" value="Invalid password"></form>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "0a1b2c", Path: "/"})
		fmt.Fprint(w, "<html><body>ok</body></html>")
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
	s.mux.HandleFunc("/base/system/management/sysInfo.html", auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sysInfoPage)
	}))
	s.mux.HandleFunc(PagePorts, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, fixture(t, "port_cfg.html"))
	}))
	s.mux.HandleFunc(PageVLANs, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, fixture(t, "vlan_cfg.html"))
	}))
	s.mux.HandleFunc(PagePVID, auth(func(w http.ResponseWriter, r *http.Request) {
		if s.noRead {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, s.pvidPage())
	}))
	s.mux.HandleFunc(PagePVIDWrite, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.posts = append(s.posts, r.Form)
			if r.Form.Get("priority") == "" {
				// What 5.4.2.30 does with an empty template value.
				fmt.Fprint(w, `<form><input type="hidden" name="err_msg" value="Error: Port Priority format is invalid."></form>`)
				return
			}
			if !s.ignore && r.Form.Get("submt") == ApplyValue {
				s.applyPVID(r.Form)
			}
		}
		fmt.Fprint(w, s.pvidPage())
	}))
	s.mux.HandleFunc(PageMembership, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, s.membershipPage(1))
	}))
	s.mux.HandleFunc(PageMembershipWrite, auth(func(w http.ResponseWriter, r *http.Request) {
		vlan := 1
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.posts = append(s.posts, r.Form)
			vlan = atoi(r.Form.Get("vlanid"))
			if !s.ignore && r.Form.Get("submt") == ApplyValue {
				s.applyMembers(vlan, r.Form.Get("hiddenMem"))
			}
		}
		if _, ok := s.members[vlan]; !ok {
			fmt.Fprintf(w, `<form><input type="hidden" name="err_msg" value="Error: VLAN %d does not exist"></form>`, vlan)
			return
		}
		fmt.Fprint(w, s.membershipPage(vlan))
	}))
	s.mux.HandleFunc(PageSave, auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form method="post" action="/base/system/save_changes.html">
<input type="checkbox" name="SaveChanges" value="checkbox">
<input type="hidden" name="submt" value=""></form>`)
	}))
	return s
}

// applyPVID is the fake device's server-side behaviour: only a post with the
// Apply flag changes anything, and it changes exactly the ports listed in
// selectedPorts.
func (s *switchServer) applyPVID(form url.Values) {
	var ports []string
	for _, p := range strings.Split(form.Get("selectedPorts"), ";") {
		if p = strings.TrimSpace(p); p != "" {
			ports = append(ports, p)
		}
	}
	for _, name := range ports {
		st := s.port(name)
		if v := form.Get("pvid"); v != "" && v != "0" {
			st.Configured = atoi(v)
			st.Current = atoi(v)
		}
		switch form.Get("ftype") {
		case "vlan":
			st.Admit = "VLAN Only"
		case "all":
			st.Admit = "Admit All"
		}
		if v := form.Get("filter"); v == "Enable" || v == "Disable" {
			st.Filtering = v
		}
		if v := form.Get("priority"); v != "" {
			st.Priority = atoi(v)
		}
	}
}

// memberOrder is the membership grid's column order on an 8-port switch: the
// copper ports of unit 1, then the LAGs of unit 25.
var memberOrder = []string{"g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8", "lag1", "lag2", "lag3", "lag4"}

func allMembers(state MemberState) []MemberState {
	out := make([]MemberState, len(memberOrder))
	for i := range out {
		out[i] = state
	}
	return out
}

func memberLabel(i int) string {
	if i < 8 {
		return fmt.Sprintf("0/%d", i+1)
	}
	return fmt.Sprintf("3/%d", i-7)
}

func (s *switchServer) applyMembers(vlan int, mem string) {
	states := make([]MemberState, 0, len(memberOrder))
	for _, d := range strings.Split(mem, ",") {
		states = append(states, memberStates[strings.TrimSpace(d)])
	}
	if len(states) == len(memberOrder) {
		s.members[vlan] = states
	}
}

// membershipPage renders a VLAN membership page: the dropdown, the two derived
// port lists, hiddenMem, and the grid that names the columns.
func (s *switchServer) membershipPage(vlan int) string {
	states := s.members[vlan]
	var tagged, untagged []string
	var mem []string
	for i, st := range states {
		mem = append(mem, memberDigits[st])
		switch st {
		case MemberTagged:
			tagged = append(tagged, memberLabel(i))
		case MemberUntagged:
			untagged = append(untagged, memberLabel(i))
		}
	}
	var b strings.Builder
	b.WriteString(`<html><body><form method="post" action="` + PageMembershipWrite + `">
<select name="vlanid" onChange="screen_refresh()">`)
	for _, v := range []int{1, 2, 3} {
		sel := ""
		if v == vlan {
			sel = " SELECTED"
		}
		fmt.Fprintf(&b, `<OPTION value="%d"%s>%d`, v, sel, v)
	}
	b.WriteString(`</select>
<input name="vlan_name" type="text" READONLY value="vlan">
<input name="vlan_type" type="text" READONLY value="Default">
<input type="hidden" NAME="err_flag" VALUE="0">
<input type="hidden" NAME="err_msg" VALUE="">
`)
	fmt.Fprintf(&b, `<INPUT TYPE="hidden" NAME="hiddenTagged" VALUE="%s">
<INPUT TYPE="hidden" NAME="hiddenUnTagged" VALUE="%s">
<INPUT TYPE="hidden" NAME="hiddenMem" VALUE="%s">
<INPUT TYPE="hidden" NAME="submt" VALUE="0">
</form><table>`, strings.Join(tagged, ","), strings.Join(untagged, ","), strings.Join(mem, ","))
	row := func(label string, n int) {
		fmt.Fprintf(&b, `<tr class="font10Bold messageTableWhite"><td>%s</td>`, label)
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, "<td>%d</td>", i)
		}
		b.WriteString("</tr><tr><td>&nbsp;</td>")
		for i := 0; i < n; i++ {
			b.WriteString(`<td><img src="/base/images/grey_u.gif" name="imx"></td>`)
		}
		b.WriteString("</tr>")
	}
	row("Port", 8)
	row("LAG", 4)
	b.WriteString("</table></body></html>")
	return b.String()
}

func (s *switchServer) port(name string) *PVID {
	if p, ok := s.state[name]; ok {
		return p
	}
	p := &PVID{Port: name, Configured: 1, Current: 1, Admit: "Admit All", Filtering: "Disable"}
	s.state[name] = p
	return p
}

// pvidPage renders the read/write page. The layout matches the firmware; the
// values come from the fake's state.
func (s *switchServer) pvidPage() string {
	var b strings.Builder
	b.WriteString(`<html><body><form method="post" action="/switching/dot1q/qnp_port_cfg_rw.html">`)
	b.WriteString(`<input type="hidden" name="unit_no" value="1">
<input type="hidden" name="multiple_ports" value="0">
<input type="hidden" name="java_port" value="">
<input type="text" name="inputBox_interface1" value="">
<input name="CBox_1" type="checkbox">
<input name="phys_port" type="text" disabled value="">
<input type="text" name="pvid" value="">
<select name="ftype"><option value="Blank" selected><option value="all">Admit All<option value="vlan">VLAN Only</select>
<select name="filter"><option value="Blank" selected><option value="Disable">Disable<option value="Enable">Enable</select>
<input type="text" name="priority" value="">
<input type="hidden" name="selectedPorts" value="">
<input type="hidden" name="submt" value="">
</form><table>
<tr><td></td><td>Interface</td><td>PVID Configured  (1 to 4093)</td><td>Current PVID</td><td>Acceptable Frame Types</td><td>Ingress Filtering</td><td>Port Priority  (0 to 7)</td></tr>`)
	for i := 1; i <= 8; i++ {
		p := s.port(fmt.Sprintf("g%d", i))
		class := "cosMessageTableWhite"
		if i%2 == 1 {
			class = "cosMessageTableGrey"
		}
		fmt.Fprintf(&b, `<tr class="font10"><td class="%s"><input type="checkbox" name="CBox_1" value="checkbox"></td>`+
			`<td class="%s">%s</td><td class="%s">%d</td><td class="%s">%d</td>`+
			`<td class="%s">%s</td><td class="%s">%s</td><td class="%s">%d</td></tr>`,
			class, class, p.Port, class, p.Configured, class, p.Current,
			class, p.Admit, class, p.Filtering, class, p.Priority)
	}
	b.WriteString("</table></body></html>")
	return b.String()
}

func (s *switchServer) client(t *testing.T) (*Driver, func()) {
	t.Helper()
	srv := httptest.NewServer(s.mux)
	sess, err := webui.New(webui.Options{Host: srv.URL, Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Login(context.Background()); err != nil {
		srv.Close()
		t.Fatal(err)
	}
	return New(sess), srv.Close
}

func TestInfo(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	info, err := d.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Model != "GS108Tv2" || info.Firmware != "5.4.2.30" || info.Boot != "B5.1.0.2" {
		t.Errorf("versions = %+v", info)
	}
	if info.Serial != "SN000001" || info.MAC != "8C:3B:AD:00:00:01" {
		t.Errorf("identity = %+v", info)
	}
	if info.Name != "lab-switch" || info.Location != "rack 4" || info.Contact != "ops@example.invalid" {
		t.Errorf("names = %+v", info)
	}
	if info.SysObjectID != "1.3.6.1.4.1.4526.100.4.18" {
		t.Errorf("sysObjectID = %q", info.SysObjectID)
	}
	if info.Uptime != "0 days 0 hours 0 mins 53 secs" {
		t.Errorf("uptime = %q", info.Uptime)
	}
}

func TestPorts(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	ports, err := d.Ports(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 8 {
		t.Fatalf("got %d ports", len(ports))
	}
	g1 := ports[0]
	if g1.Name != "g1" || g1.Admin != "Enable" || g1.Speed != "Auto" {
		t.Errorf("g1 = %+v", g1)
	}
	if g1.Link != "Link Up" || g1.Physical != "1000 Mbps Full Duplex" {
		t.Errorf("g1 link = %+v", g1)
	}
	if g1.FrameSize != "1518" {
		t.Errorf("g1 frame size = %q", g1.FrameSize)
	}
	if g1.MAC != "8C:3B:AD:00:00:01" {
		t.Errorf("g1 mac = %q", g1.MAC)
	}
	if ports[3].Name != "g4" || ports[3].Link != "Link Down" {
		t.Errorf("g4 = %+v", ports[3])
	}
}

func TestVLANs(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	vlans, err := d.VLANs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vlans) != 3 {
		t.Fatalf("got %d VLANs: %+v", len(vlans), vlans)
	}
	for i, want := range []int{1, 2, 3} {
		if vlans[i].ID != want {
			t.Errorf("vlan %d = %+v", i, vlans[i])
		}
	}
	if vlans[0].Name != "Default" {
		t.Errorf("vlan 1 name = %q", vlans[0].Name)
	}
}

func TestPVIDsFallsBackToReadWritePage(t *testing.T) {
	s := newSwitchServer(t)
	s.noRead = true
	s.port("g4").Current = 7
	d, done := s.client(t)
	defer done()

	rows, err := d.PVIDs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 || rows[3].Port != "g4" || rows[3].Current != 7 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestSetPVIDSendsBrowserPayload(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	prio := 0
	err := d.SetPVID(context.Background(), []string{"g4"}, PVIDChange{
		Native: 10, Admit: "vlan", Filtering: "Disable", Priority: &prio,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.posts) != 1 {
		t.Fatalf("posted %d times", len(s.posts))
	}
	got := s.posts[0]
	for k, want := range map[string]string{
		"submt":               "16",
		"selectedPorts":       "g4;",
		"multiple_ports":      "1",
		"inputBox_interface1": "g4",
		"pvid":                "10",
		"ftype":               "vlan",
		"filter":              "Disable",
		"priority":            "0",
		"unit_no":             "1",
	} {
		if v := got.Get(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	if boxes := got["CBox_1"]; len(boxes) != 1 || boxes[0] != "checkbox" {
		t.Errorf("CBox_1 = %v", boxes)
	}
}

func TestSetPVIDBatch(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	if err := d.SetPVID(context.Background(), []string{"g1", "g2", "g3"}, PVIDChange{Native: 20}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPVID(context.Background(), []string{"g4"}, PVIDChange{Native: 10, Admit: "vlan"}); err != nil {
		t.Fatal(err)
	}
	if len(s.posts) != 2 {
		t.Fatalf("posted %d times", len(s.posts))
	}
	first := s.posts[0]
	if got := first.Get("selectedPorts"); got != "g1;g2;g3;" {
		t.Errorf("selectedPorts = %q", got)
	}
	if got := first.Get("multiple_ports"); got != "3" {
		t.Errorf("multiple_ports = %q", got)
	}
	if boxes := first["CBox_1"]; len(boxes) != 3 {
		t.Errorf("CBox_1 count = %d", len(boxes))
	}
	// A blank template value is the UI's "leave this column alone".
	if got := first.Get("ftype"); got != "Blank" {
		t.Errorf("batch that did not name admit sent ftype=%q, want the form default", got)
	}
}

func TestSetPVIDKeepsCurrentPriority(t *testing.T) {
	s := newSwitchServer(t)
	s.port("g6").Priority = 5
	d, done := s.client(t)
	defer done()

	if err := d.SetPVID(context.Background(), []string{"g6"}, PVIDChange{Native: 30}); err != nil {
		t.Fatal(err)
	}
	if got := s.posts[0].Get("priority"); got != "5" {
		t.Fatalf("priority = %q, want the port's current value", got)
	}
}

func TestSetPVIDDetectsSilentNoOp(t *testing.T) {
	s := newSwitchServer(t)
	s.ignore = true // HTTP 200, nothing changes, like a post without submt
	d, done := s.client(t)
	defer done()

	err := d.SetPVID(context.Background(), []string{"g4"}, PVIDChange{Native: 10, Admit: "vlan"})
	if err == nil {
		t.Fatal("silent no-op reported as success")
	}
	if !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoginRejects(t *testing.T) {
	s := newSwitchServer(t)
	srv := httptest.NewServer(s.mux)
	defer srv.Close()
	sess, err := webui.New(webui.Options{Host: srv.URL, Password: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	err = sess.Login(context.Background())
	if err == nil {
		t.Fatal("wrong password accepted")
	}
	if !strings.Contains(err.Error(), "Invalid password") {
		t.Fatalf("error = %v", err)
	}
}

func TestParsePortList(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"g4"}, "g4"},
		{[]string{"g1,g2"}, "g1,g2"},
		{[]string{"g1-g4"}, "g1,g2,g3,g4"},
		{[]string{"g4-g2"}, "g2,g3,g4"},
		{[]string{"G1", " g1 "}, "g1"},
		{[]string{"g1-g2,g5"}, "g1,g2,g5"},
	} {
		got, err := ParsePortList(tc.args)
		if err != nil {
			t.Errorf("ParsePortList(%v): %v", tc.args, err)
			continue
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("ParsePortList(%v) = %v, want %s", tc.args, got, tc.want)
		}
	}
	for _, bad := range [][]string{{""}, {"1"}, {"g1-"}, {"port1"}} {
		if _, err := ParsePortList(bad); err == nil {
			t.Errorf("ParsePortList(%v) accepted", bad)
		}
	}
}

func TestNormalizePorts(t *testing.T) {
	got, err := normalizePorts([]string{"g1", "G1", "", "g2"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "g1,g2" {
		t.Fatalf("got %v", got)
	}
	if _, err := normalizePorts(nil); err != ErrNoPorts {
		t.Fatalf("err = %v", err)
	}
	if _, err := normalizePorts([]string{"vlan10"}); err == nil {
		t.Fatal("accepted a VLAN name as a port")
	}
}

func TestSetPVIDValidation(t *testing.T) {
	d := New(nil)
	bad := 9
	neg := -1
	for _, c := range []PVIDChange{
		{Native: 5000},
		{Native: -1},
		{Native: 10, Admit: "tagged"},
		{Native: 10, Priority: &bad},
		{Native: 10, Priority: &neg},
	} {
		if err := d.SetPVID(context.Background(), []string{"g1"}, c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}
