package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/prosafe"
	"github.com/Netquor/netgear/go/internal/webui"
)

// fakeDriver records what the API asked it to do.
type fakeDriver struct {
	mu       sync.Mutex
	ports    []prosafe.Port
	pvids    []prosafe.PVID
	vlans    []prosafe.VLAN
	members  map[int][]prosafe.Member
	calls    []string
	set      *prosafe.PVIDChange
	setPIDs  []string
	setMem   []prosafe.MemberChange
	setVLAN  int
	fail     error // returned once, then cleared
	saves    int
	poeSet   *prosafe.PoEChange
	poePIDs  []string
	poeCyc   []prosafe.PoECyclePort
	poeWait  time.Duration
	poeForce bool
	traps    string
	portCh   *prosafe.PortChange
	portIDs  []string
	infoCh   prosafe.InfoChange
	addVLAN  []string
	delVLAN  []int
	rebooted bool
	readyFor time.Duration
}

func (f *fakeDriver) step(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	if f.fail != nil {
		err := f.fail
		f.fail = nil
		return err
	}
	return nil
}

func (f *fakeDriver) Info(context.Context) (*prosafe.Info, error) {
	if err := f.step("info"); err != nil {
		return nil, err
	}
	return &prosafe.Info{Model: "GS108Tv2", Firmware: "5.4.2.30"}, nil
}

func (f *fakeDriver) Ports(context.Context) ([]prosafe.Port, error) {
	if err := f.step("ports"); err != nil {
		return nil, err
	}
	return f.ports, nil
}

func (f *fakeDriver) PoE(context.Context) (*prosafe.PoE, error) {
	if err := f.step("poe"); err != nil {
		return nil, err
	}
	return &prosafe.PoE{
		Power: "On", NominalW: 46, ThresholdW: 39, ConsumedW: 1.5, Traps: "Disable",
		Ports: []prosafe.PoEPort{{Port: "g1", Admin: "Enable", Status: "Delivering Power"}},
	}, nil
}

func (f *fakeDriver) SetPoE(_ context.Context, ports []string, change prosafe.PoEChange) error {
	if err := f.step("set-poe"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.poeSet, f.poePIDs = &change, ports
	return nil
}

func (f *fakeDriver) SetPoETraps(_ context.Context, state string) error {
	if err := f.step("set-poe-traps"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.traps = state
	return nil
}

func (f *fakeDriver) CyclePoE(_ context.Context, ports []string, opt prosafe.PoECycleOptions) ([]prosafe.PoECyclePort, error) {
	if err := f.step("cycle-poe"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.poePIDs, f.poeWait, f.poeForce = ports, opt.Wait, opt.Force
	if f.poeCyc != nil {
		return f.poeCyc, nil
	}
	out := make([]prosafe.PoECyclePort, 0, len(ports))
	for _, p := range ports {
		out = append(out, prosafe.PoECyclePort{Port: p, PriorAdmin: "Enable", FinalAdmin: "Enable", Status: "Searching"})
	}
	return out, nil
}

func (f *fakeDriver) Neighbors(context.Context) ([]prosafe.Neighbor, error) {
	if err := f.step("neighbors"); err != nil {
		return nil, err
	}
	return []prosafe.Neighbor{
		{LocalPort: "g1", ChassisID: "02:00:00:00:00:01", PortID: "eth0", SystemName: "peer-a"},
	}, nil
}

func (f *fakeDriver) MACs(context.Context) ([]prosafe.MACEntry, error) {
	if err := f.step("macs"); err != nil {
		return nil, err
	}
	return []prosafe.MACEntry{{VLAN: 1, MAC: "02:00:00:00:00:02", Port: "g2", Status: "Learned"}}, nil
}

func (f *fakeDriver) ARP(context.Context) ([]prosafe.ARPEntry, error) {
	if err := f.step("arp"); err != nil {
		return nil, err
	}
	return []prosafe.ARPEntry{{IP: "192.0.2.1", MAC: "02:00:00:00:00:03", Port: "g1"}}, nil
}

func (f *fakeDriver) CableTest(context.Context) ([]prosafe.CableResult, error) {
	if err := f.step("cabletest"); err != nil {
		return nil, err
	}
	return []prosafe.CableResult{{Port: "g1", Status: "Normal", Length: "5m-6m"}}, nil
}

func (f *fakeDriver) Stats(_ context.Context, port string) (*prosafe.PortStats, error) {
	if err := f.step("stats"); err != nil {
		return nil, err
	}
	if port == "" {
		port = "g1"
	}
	return &prosafe.PortStats{Port: port, Counters: []prosafe.Counter{{Name: "Octets Received", Value: "10"}}}, nil
}

func (f *fakeDriver) VLANs(context.Context) ([]prosafe.VLAN, error) {
	if err := f.step("vlans"); err != nil {
		return nil, err
	}
	return f.vlans, nil
}

func (f *fakeDriver) Members(_ context.Context, vlan int) ([]prosafe.Member, error) {
	if err := f.step("members"); err != nil {
		return nil, err
	}
	return f.members[vlan], nil
}

func (f *fakeDriver) SetMembers(_ context.Context, vlan int, changes []prosafe.MemberChange) error {
	if err := f.step("set-members"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setVLAN, f.setMem = vlan, changes
	return nil
}

func (f *fakeDriver) PVIDs(context.Context) ([]prosafe.PVID, error) {
	if err := f.step("pvids"); err != nil {
		return nil, err
	}
	return f.pvids, nil
}

func (f *fakeDriver) SetPVID(_ context.Context, ports []string, change prosafe.PVIDChange) error {
	if err := f.step("set-pvid"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set, f.setPIDs = &change, ports
	return nil
}

func (f *fakeDriver) AddVLAN(_ context.Context, id int, name string) error {
	if err := f.step("add-vlan"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addVLAN = append(f.addVLAN, fmt.Sprintf("%d:%s", id, name))
	return nil
}

func (f *fakeDriver) DeleteVLAN(_ context.Context, id int) error {
	if err := f.step("delete-vlan"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delVLAN = append(f.delVLAN, id)
	return nil
}

func (f *fakeDriver) SetPorts(_ context.Context, ports []string, change prosafe.PortChange) error {
	if err := f.step("set-ports"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.portCh, f.portIDs = &change, ports
	return nil
}

func (f *fakeDriver) SetInfo(_ context.Context, change prosafe.InfoChange) error {
	if err := f.step("set-info"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.infoCh = change
	return nil
}

func (f *fakeDriver) Reboot(context.Context) error {
	if err := f.step("reboot"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rebooted = true
	return nil
}

func (f *fakeDriver) WaitReady(_ context.Context, timeout time.Duration) error {
	if err := f.step("wait-ready"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readyFor = timeout
	return nil
}

func (f *fakeDriver) Save(context.Context) error {
	if err := f.step("save"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saves++
	return nil
}

func newServer(t *testing.T, d Driver, token string) *httptest.Server {
	t.Helper()
	var conns int
	srv, err := New([]Target{{
		ID:   "core",
		Host: "192.0.2.10",
		Connect: func(context.Context) (Driver, error) {
			conns++
			return d, nil
		},
	}}, Options{Token: token})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func call(t *testing.T, ts *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	var rd *strings.Reader
	if body == "" {
		rd = strings.NewReader("")
	} else {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: body is not JSON: %v", method, path, err)
	}
	return resp.StatusCode, out
}

func TestSwitchList(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	code, out := call(t, ts, "GET", "/v1/switches", "")
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if out["count"].(float64) != 1 {
		t.Fatalf("out = %v", out)
	}
	sw := out["switches"].([]any)[0].(map[string]any)
	if sw["id"] != "core" || sw["host"] != "192.0.2.10" {
		t.Fatalf("switches = %v", out)
	}
}

func TestPortsAndFilteredPVID(t *testing.T) {
	d := &fakeDriver{
		ports: []prosafe.Port{{Name: "g1", Admin: "Enable"}, {Name: "g2", Admin: "Enable"}},
		pvids: []prosafe.PVID{{Port: "g1", Current: 1}, {Port: "g2", Current: 20}},
	}
	ts := newServer(t, d, "")

	code, out := call(t, ts, "GET", "/v1/switches/core/ports", "")
	if code != 200 || out["count"].(float64) != 2 {
		t.Fatalf("%d %v", code, out)
	}

	code, out = call(t, ts, "GET", "/v1/switches/core/pvid?port=g2", "")
	if code != 200 || out["count"].(float64) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	row := out["ports"].([]any)[0].(map[string]any)
	if row["port"] != "g2" {
		t.Fatalf("row = %v", row)
	}
}

func TestPoE(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	code, out := call(t, ts, "GET", "/v1/switches/core/poe", "")
	if code != 200 || out["count"].(float64) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	poe := out["poe"].(map[string]any)
	if poe["power"] != "On" || poe["nominal_watts"].(float64) != 46 {
		t.Fatalf("poe = %v", poe)
	}
	port := poe["ports"].([]any)[0].(map[string]any)
	if port["port"] != "g1" || port["status"] != "Delivering Power" {
		t.Fatalf("port = %v", port)
	}
}

func TestPoEWrites(t *testing.T) {
	d := &fakeDriver{}
	ts := newServer(t, d, "")

	code, out := call(t, ts, "PUT", "/v1/switches/core/poe",
		`{"ports":["g1-g2"],"admin":"disable","priority":"low"}`)
	if code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if got := strings.Join(d.poePIDs, ","); got != "g1,g2" {
		t.Fatalf("ports = %q", got)
	}
	if d.poeSet.Admin != "disable" || d.poeSet.Priority != "low" {
		t.Fatalf("change = %+v", d.poeSet)
	}

	code, out = call(t, ts, "POST", "/v1/switches/core/poe/cycle",
		`{"ports":["g3"],"wait_seconds":2,"force":true}`)
	if code != 200 || out["cycled"] != true || out["count"].(float64) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	if d.poeWait.Seconds() != 2 || !d.poeForce {
		t.Fatalf("wait=%v force=%v", d.poeWait, d.poeForce)
	}

	code, out = call(t, ts, "PUT", "/v1/switches/core/poe/traps", `{"state":"enable"}`)
	if code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if d.traps != "enable" {
		t.Fatalf("traps = %q", d.traps)
	}
}

func TestPoERejectsUnknownField(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	code, out := call(t, ts, "PUT", "/v1/switches/core/poe",
		`{"ports":["g1"],"admin":"disable","admni":"enable"}`)
	if code != 400 || !strings.Contains(out["error"].(string), "unknown field") {
		t.Fatalf("%d %v", code, out)
	}
}

func TestDiagnosticReads(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")

	cases := []struct {
		path string
		want string
	}{
		{"/v1/switches/core/neighbors", "peer-a"},
		{"/v1/switches/core/macs", "02:00:00:00:00:02"},
		{"/v1/switches/core/arp", "192.0.2.1"},
		{"/v1/switches/core/cabletest", "5m-6m"},
	}
	for _, c := range cases {
		code, out := call(t, ts, "GET", c.path, "")
		if code != 200 {
			t.Fatalf("%s = %d %v", c.path, code, out)
		}
		b, _ := json.Marshal(out)
		if !strings.Contains(string(b), c.want) {
			t.Fatalf("%s = %s, want %q", c.path, b, c.want)
		}
	}

	code, out := call(t, ts, "GET", "/v1/switches/core/stats?port=g3", "")
	if code != 200 {
		t.Fatalf("stats = %d %v", code, out)
	}
	stats, _ := out["stats"].(map[string]any)
	if stats["port"] != "g3" {
		t.Fatalf("stats = %v", out)
	}
}

func TestPortsInfoVLANAndRebootWrites(t *testing.T) {
	d := &fakeDriver{}
	ts := newServer(t, d, "")

	code, out := call(t, ts, "PUT", "/v1/switches/core/ports",
		`{"ports":["g1-g2"],"admin":"disable","description":"","speed":"100-full"}`)
	if code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if got := strings.Join(d.portIDs, ","); got != "g1,g2" {
		t.Fatalf("ports = %q", got)
	}
	if d.portCh.Admin != "disable" || d.portCh.Speed != "100-full" || d.portCh.Description == nil || *d.portCh.Description != "" {
		t.Fatalf("change = %+v", d.portCh)
	}

	code, out = call(t, ts, "PUT", "/v1/switches/core/info", `{"location":"rack 4"}`)
	if code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if d.infoCh.Location == nil || *d.infoCh.Location != "rack 4" || d.infoCh.Name != nil {
		t.Fatalf("info = %+v", d.infoCh)
	}

	code, out = call(t, ts, "POST", "/v1/switches/core/vlans", `{"vlan":10,"name":"office"}`)
	if code != 200 || out["vlan"].(float64) != 10 {
		t.Fatalf("%d %v", code, out)
	}
	if len(d.addVLAN) != 1 || d.addVLAN[0] != "10:office" {
		t.Fatalf("addVLAN = %v", d.addVLAN)
	}

	code, out = call(t, ts, "DELETE", "/v1/switches/core/vlans/10", "")
	if code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if len(d.delVLAN) != 1 || d.delVLAN[0] != 10 {
		t.Fatalf("delVLAN = %v", d.delVLAN)
	}

	code, out = call(t, ts, "POST", "/v1/switches/core/reboot", `{"wait":true,"wait_seconds":30}`)
	if code != 200 || out["sent"] != true || out["ready"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if !d.rebooted || d.readyFor.Seconds() != 30 {
		t.Fatalf("rebooted=%v readyFor=%v", d.rebooted, d.readyFor)
	}
}

func TestWriteValidation(t *testing.T) {
	d := &fakeDriver{}
	ts := newServer(t, d, "")
	cases := []struct {
		method, path, body string
	}{
		{"PUT", "/v1/switches/core/ports", `{"ports":["g1"]}`},
		{"PUT", "/v1/switches/core/ports", `{"ports":["g1"],"fork":"yes"}`},
		{"PUT", "/v1/switches/core/info", `{}`},
		{"POST", "/v1/switches/core/vlans", `{"vlan":1,"name":"x"}`},
		{"DELETE", "/v1/switches/core/vlans/1", ""},
		{"DELETE", "/v1/switches/core/vlans/x", ""},
	}
	for _, c := range cases {
		if code, out := call(t, ts, c.method, c.path, c.body); code != 400 {
			t.Fatalf("%s %s %s = %d %v", c.method, c.path, c.body, code, out)
		}
	}
	if d.portIDs != nil || d.delVLAN != nil || d.addVLAN != nil {
		t.Fatalf("validation let a write through: %+v", d)
	}
}

func TestPutPVIDExpandsRanges(t *testing.T) {
	d := &fakeDriver{}
	ts := newServer(t, d, "")

	code, out := call(t, ts, "PUT", "/v1/switches/core/pvid",
		`{"ports":["g1-g3","lag1"],"native":10,"admit":"vlan"}`)
	if code != 200 || out["applied"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if got := strings.Join(d.setPIDs, ","); got != "g1,g2,g3,lag1" {
		t.Fatalf("ports = %q", got)
	}
	if d.set.Native != 10 || d.set.Admit != "vlan" || d.set.Priority != nil {
		t.Fatalf("change = %+v", d.set)
	}
}

func TestPutPVIDRejectsEmptyChange(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	code, out := call(t, ts, "PUT", "/v1/switches/core/pvid", `{"ports":["g1"]}`)
	if code != 400 || !strings.Contains(out["error"].(string), "nothing to change") {
		t.Fatalf("%d %v", code, out)
	}
}

func TestUnknownFieldIsRejected(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	// A typo must fail here rather than reach the switch as a no-op.
	code, out := call(t, ts, "PUT", "/v1/switches/core/pvid", `{"ports":["g1"],"nativ":10}`)
	if code != 400 || !strings.Contains(out["error"].(string), "nativ") {
		t.Fatalf("%d %v", code, out)
	}
}

func TestMembersRoundTrip(t *testing.T) {
	d := &fakeDriver{members: map[int][]prosafe.Member{
		10: {{Port: "g1", State: prosafe.MemberUntagged}, {Port: "g2", State: prosafe.MemberBlocked}},
	}}
	ts := newServer(t, d, "")

	code, out := call(t, ts, "GET", "/v1/switches/core/vlans/10/members", "")
	if code != 200 || out["count"].(float64) != 2 {
		t.Fatalf("%d %v", code, out)
	}

	code, out = call(t, ts, "PUT", "/v1/switches/core/vlans/10/members",
		`{"ports":["g1","g2"],"state":"tagged"}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if d.setVLAN != 10 || len(d.setMem) != 2 || d.setMem[1].State != prosafe.MemberTagged {
		t.Fatalf("vlan %d changes %+v", d.setVLAN, d.setMem)
	}
}

func TestBadVLANIsBadRequest(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	code, out := call(t, ts, "GET", "/v1/switches/core/vlans/nope/members", "")
	if code != 400 {
		t.Fatalf("%d %v", code, out)
	}
}

func TestUnknownSwitchIs404(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "")
	code, _ := call(t, ts, "GET", "/v1/switches/nope/ports", "")
	if code != 404 {
		t.Fatalf("status %d", code)
	}
}

func TestSaveNeedsConfirmation(t *testing.T) {
	d := &fakeDriver{}
	ts := newServer(t, d, "")
	if code, out := call(t, ts, "POST", "/v1/switches/core/save", `{}`); code != 400 {
		t.Fatalf("%d %v", code, out)
	}
	if d.saves != 0 {
		t.Fatal("save ran without confirmation")
	}
	if code, _ := call(t, ts, "POST", "/v1/switches/core/save", `{"confirm":true}`); code != 200 {
		t.Fatalf("status %d", code)
	}
	if d.saves != 1 {
		t.Fatalf("saves = %d", d.saves)
	}
}

func TestTokenIsRequired(t *testing.T) {
	ts := newServer(t, &fakeDriver{}, "sekrit")
	req, _ := http.NewRequest("GET", ts.URL+"/v1/switches", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("status %d", resp.StatusCode)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/v1/switches", nil)
	req.Header.Set("Authorization", "Bearer sekrit")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestDroppedSessionIsReconnected(t *testing.T) {
	d := &fakeDriver{fail: &webui.StatusError{Path: "/base/web_main.html", Status: 403}}
	var conns int
	srv, err := New([]Target{{
		ID: "core", Host: "192.0.2.10",
		Connect: func(context.Context) (Driver, error) {
			conns++
			return d, nil
		},
	}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	code, out := call(t, ts, "GET", "/v1/switches/core/ports", "")
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if conns != 2 {
		t.Fatalf("connected %d times, want a reconnect after the 403", conns)
	}
}

func TestDriverErrorIsBadGateway(t *testing.T) {
	d := &fakeDriver{fail: fmt.Errorf("prosafe: write not confirmed: g1 current PVID is 1, want 10")}
	ts := newServer(t, d, "")
	code, out := call(t, ts, "GET", "/v1/switches/core/ports", "")
	if code != 502 {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(out["error"].(string), "not confirmed") {
		t.Fatalf("error = %v", out["error"])
	}
}
