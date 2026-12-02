package prosafe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/webui"
)

// poeServer is a small stand-in for the PoE pages. It keeps one row per port
// and, like the firmware, only applies a post that carries submt=0x10.
type poeServer struct {
	mu    sync.Mutex
	ports []PoEPort
	traps string
	posts []url.Values
}

func newPoEServer(t *testing.T) (*poeServer, *httptest.Server) {
	t.Helper()
	s := &poeServer{traps: "Disable"}
	for i := 1; i <= 4; i++ {
		s.ports = append(s.ports, PoEPort{
			Port: fmt.Sprintf("g%d", i), Admin: "Enable", MaxPowerW: 16.2,
			Priority: "Low", Detection: "802.3af 4point Only", Class: "0",
			Timer: "None", LimitType: "Class", LimitmW: 15400, Status: "Searching",
		})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/base/main_login.html", func(w http.ResponseWriter, r *http.Request) {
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
	mux.HandleFunc(PagePoEStatus, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.mu.Lock()
			s.posts = append(s.posts, r.Form)
			if r.Form.Get("submt") == ApplyValue {
				if v := r.Form.Get("poeTraps"); v == "Enable" || v == "Disable" {
					s.traps = v
				}
			}
			s.mu.Unlock()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprintf(w, `<form method="post" action="%s">
<table>
<tr><td>Power Status</td><td>On</td></tr>
<tr><td>Nominal Power</td><td>46 Watt</td></tr>
<tr><td>Threshold Power</td><td>39 Watt</td></tr>
<tr><td>Consumed Power</td><td>0.0 Watt</td></tr>
<tr><td>Traps</td><td><table><tr>
<td><input name="poeTraps" type="radio" value="Disable" %s></td><td>Disable</td>
<td><input name="poeTraps" type="radio" value="Enable" %s></td><td>Enable</td>
</tr></table></td></tr>
</table>
<input type="hidden" name="unit_no" value="1">
<input type="hidden" name="submt" value="">
</form>`, PagePoEStatus, checked(s.traps == "Disable"), checked(s.traps == "Enable"))
	}))
	mux.HandleFunc(PagePoEPorts, auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			s.mu.Lock()
			s.posts = append(s.posts, r.Form)
			if r.Form.Get("submt") == ApplyValue {
				s.apply(r.Form)
			}
			s.mu.Unlock()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		fmt.Fprint(w, s.page())
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return s, srv
}

func checked(ok bool) string {
	if ok {
		return `checked="checked"`
	}
	return ""
}

func (s *poeServer) apply(form url.Values) {
	for _, name := range strings.Split(form.Get("selectedPorts"), ";") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		for i := range s.ports {
			if !strings.EqualFold(s.ports[i].Port, name) {
				continue
			}
			if v := form.Get("poeAdminMode"); v == "Enable" || v == "Disable" {
				s.ports[i].Admin = v
				if v == "Disable" {
					s.ports[i].Status = "Disabled"
					s.ports[i].PowerW = 0
				} else {
					s.ports[i].Status = "Searching"
				}
			}
			switch form.Get("poePriority") {
			case "High":
				s.ports[i].Priority = "High"
			case "Med":
				s.ports[i].Priority = "Medium"
			case "Low":
				s.ports[i].Priority = "Low"
			}
			switch form.Get("poeDetectionMode") {
			case "LegacyOnly":
				s.ports[i].Detection = "Legacy Only"
			case "IEEEOnly_2Point":
				s.ports[i].Detection = "802.3af 2point Only"
			case "IEEEOnly_4Point":
				s.ports[i].Detection = "802.3af 4point Only"
			case "Both_2Point":
				s.ports[i].Detection = "802.3af 2point and Legacy"
			case "Both_4Point":
				s.ports[i].Detection = "802.3af 4point and Legacy"
			}
			if v := form.Get("poePowerLimitType"); v != "" && v != "Blank" {
				s.ports[i].LimitType = v
			}
			if v := form.Get("poePowerLimit"); v != "" {
				s.ports[i].LimitmW = atoi(v)
			}
		}
	}
}

func (s *poeServer) page() string {
	var b strings.Builder
	b.WriteString(`<form method="post" action="` + PagePoEPorts + `"><table id="tbl1">
<tr><td>&nbsp;</td><td>Port</td><td>Admin Mode</td><td>Max Power</td><td>Priority Level</td>
<td>Detection Mode</td><td>Class</td><td>Timer Schedule</td><td>Output Voltage (Volt)</td>
<td>Output Current (mA)</td><td>Output Power (Watt)</td><td>Power Limit Type</td>
<td>Power Limit (mWatt)</td><td>Status</td></tr>
<tr id="editRow"><td><input name="CBox_1" type="checkbox"></td><td></td>
<td><select name="poeAdminMode"><option value="Blank" selected="selected"></option>
<option value="Enable">Enable</option><option value="Disable">Disable</option></select></td>
<td></td><td><select name="poePriority"><option value="Blank" selected="selected"></option>
<option value="High">High</option><option value="Med">Medium</option><option value="Low">Low</option></select></td>
<td><select name="poeDetectionMode"><option value="Blank" selected="selected"></option>
<option value="LegacyOnly">Legacy Only</option><option value="IEEEOnly_4Point">802.3af 4point Only</option></select></td>
<td></td><td><select name="poe_timer_ctrl_list"><option value="0" selected="selected"></option>
<option value="1">None</option></select></td><td></td><td></td><td></td>
<td><select name="poePowerLimitType"><option value="Blank" selected="selected"></option>
<option value="Class">Class</option><option value="User">User</option><option value="None">None</option></select></td>
<td><input name="poePowerLimit" value=""></td><td></td></tr>
`)
	for _, p := range s.ports {
		fmt.Fprintf(&b, `<tr class="font10"><td><input type="checkbox" name="CBox_1" value="checkbox"></td>
<td>%s</td><td>%s</td><td>%.1f</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>
<td>%.1f</td><td>%.0f</td><td>%.3f</td><td>%s</td><td>%d</td><td>%s</td></tr>
`, p.Port, p.Admin, p.MaxPowerW, p.Priority, p.Detection, p.Class, p.Timer,
			p.VoltageV, p.CurrentmA, p.PowerW, p.LimitType, p.LimitmW, p.Status)
	}
	b.WriteString(`</table>
<input type="hidden" name="multiple_ports" value="0">
<input type="hidden" name="selectedPorts" value="">
<input type="hidden" name="submt" value="">
</form>`)
	return b.String()
}

func (s *poeServer) driver(t *testing.T, srv *httptest.Server) *Driver {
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

func TestSetPoEChangesOnlyRequestedField(t *testing.T) {
	s, srv := newPoEServer(t)
	d := s.driver(t, srv)

	before := s.ports[0]
	if err := d.SetPoE(context.Background(), []string{"g1", "g2"}, PoEChange{Admin: "disable"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		p := s.ports[i]
		if p.Admin != "Disable" || p.Status != "Disabled" {
			t.Fatalf("%s admin/status = %q/%q", p.Port, p.Admin, p.Status)
		}
		if p.Priority != before.Priority || p.Detection != before.Detection || p.LimitmW != before.LimitmW {
			t.Fatalf("%s changed an unrequested field: %+v", p.Port, p)
		}
	}
	if s.ports[2].Admin != "Enable" {
		t.Fatalf("g3 changed: %+v", s.ports[2])
	}
	if got := s.posts[0].Get("selectedPorts"); got != "g1;g2;" {
		t.Fatalf("selectedPorts = %q", got)
	}
	if got := s.posts[0].Get("multiple_ports"); got != "1" {
		t.Fatalf("multiple_ports = %q", got)
	}
	if got := len(s.posts[0]["CBox_1"]); got != 2 {
		t.Fatalf("CBox_1 entries = %d", got)
	}
}

func TestSetPoERejectsBadInput(t *testing.T) {
	s, srv := newPoEServer(t)
	d := s.driver(t, srv)
	for _, c := range []PoEChange{
		{},
		{Admin: "sideways"},
		{Priority: "urgent"},
		{Detection: "wifi"},
		{LimitmW: 8000},
	} {
		if err := d.SetPoE(context.Background(), []string{"g1"}, c); err == nil {
			t.Fatalf("change %+v was accepted", c)
		}
	}
	s.mu.Lock()
	posts := len(s.posts)
	s.mu.Unlock()
	if posts != 0 {
		t.Fatalf("bad input posted %d times", posts)
	}
}

func TestCyclePoERestoresAdmin(t *testing.T) {
	s, srv := newPoEServer(t)
	d := s.driver(t, srv)

	res, err := d.CyclePoE(context.Background(), []string{"g1"}, PoECycleOptions{Wait: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Port != "g1" || res[0].FinalAdmin != "Enable" {
		t.Fatalf("result = %+v", res)
	}
	if s.ports[0].Admin != "Enable" {
		t.Fatalf("g1 left %q", s.ports[0].Admin)
	}
	var admins []string
	for _, p := range s.posts {
		admins = append(admins, p.Get("poeAdminMode"))
	}
	if got := strings.Join(admins, ","); got != "Disable,Enable" {
		t.Fatalf("posted admin modes = %q", got)
	}
}

func TestCyclePoERefusesDeliveringWithoutForce(t *testing.T) {
	s, srv := newPoEServer(t)
	s.ports[0].PowerW = 4.2
	s.ports[0].Status = "Delivering Power"
	d := s.driver(t, srv)

	if _, err := d.CyclePoE(context.Background(), []string{"g1"}, PoECycleOptions{Wait: time.Millisecond}); err == nil ||
		!strings.Contains(err.Error(), "--force") {
		t.Fatalf("error = %v", err)
	}
	if len(s.posts) != 0 {
		t.Fatalf("%d posts on refusal", len(s.posts))
	}

	if _, err := d.CyclePoE(context.Background(), []string{"g1"}, PoECycleOptions{Wait: time.Millisecond, Force: true}); err != nil {
		t.Fatal(err)
	}
}

func TestCyclePoERefusesDisabledPort(t *testing.T) {
	s, srv := newPoEServer(t)
	s.ports[0].Admin = "Disable"
	s.ports[0].Status = "Disabled"
	d := s.driver(t, srv)

	if _, err := d.CyclePoE(context.Background(), []string{"g1"}, PoECycleOptions{Wait: time.Millisecond}); err == nil ||
		!strings.Contains(err.Error(), "administratively disabled") {
		t.Fatalf("error = %v", err)
	}
	if len(s.posts) != 0 {
		t.Fatalf("%d posts on refusal", len(s.posts))
	}
}

func TestSetPoETraps(t *testing.T) {
	s, srv := newPoEServer(t)
	d := s.driver(t, srv)

	if err := d.SetPoETraps(context.Background(), "enable"); err != nil {
		t.Fatal(err)
	}
	if s.traps != "Enable" {
		t.Fatalf("traps = %q", s.traps)
	}
	if err := d.SetPoETraps(context.Background(), "disable"); err != nil {
		t.Fatal(err)
	}
	if s.traps != "Disable" {
		t.Fatalf("traps = %q", s.traps)
	}
	if err := d.SetPoETraps(context.Background(), "maybe"); err == nil {
		t.Fatal("bad state accepted")
	}
}
