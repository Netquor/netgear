package conf

import (
	"context"
	"strings"
	"testing"

	"github.com/Netquor/netgear/go/internal/plus"
)

// fakeSwitch is the smallest Backend that can answer the reads Read makes and
// record the writes Apply makes.
type fakeSwitch struct {
	mode    string // "8021q" or "port-based"
	ports   []plus.Port
	pvids   []plus.PVID
	vlans   []plus.VLAN
	members map[int][]plus.Member
	mirror  plus.Mirror
	groups  [][]string
	writes  []string
}

func newFake() *fakeSwitch {
	f := &fakeSwitch{
		mode: "8021q",
		ports: []plus.Port{
			{Name: "g1", Speed: "Auto", Flow: "Disable"},
			{Name: "g2", Speed: "Auto", Flow: "Disable"},
			{Name: "g3", Speed: "Auto", Flow: "Disable"},
			{Name: "g4", Speed: "Auto", Flow: "Disable"},
		},
		pvids: []plus.PVID{{Port: "g1", PVID: 1}, {Port: "g2", PVID: 1}, {Port: "g3", PVID: 1}, {Port: "g4", PVID: 1}},
		vlans: []plus.VLAN{{ID: 1}},
		members: map[int][]plus.Member{1: {
			{Port: "g1", State: plus.MemberUntagged},
			{Port: "g2", State: plus.MemberUntagged},
			{Port: "g3", State: plus.MemberNone},
			{Port: "g4", State: plus.MemberNone},
		}},
	}
	return f
}

func (f *fakeSwitch) Kind() string { return "fake" }

func (f *fakeSwitch) Info(context.Context) (*plus.Info, error) {
	return &plus.Info{Model: "GS108Ev3"}, nil
}

func (f *fakeSwitch) Ports(context.Context) ([]plus.Port, error) { return f.ports, nil }

func (f *fakeSwitch) Stats(context.Context) ([]plus.PortStats, error) { return nil, nil }

func (f *fakeSwitch) PVIDs(context.Context) ([]plus.PVID, error) { return f.pvids, nil }

func (f *fakeSwitch) VLANs(context.Context) ([]plus.VLAN, error) { return f.vlans, nil }

func (f *fakeSwitch) VLANMode(context.Context) (bool, error) { return f.mode == "8021q", nil }

func (f *fakeSwitch) VLANModeName(context.Context) (string, error) {
	if f.mode == "8021q" {
		return "802.1Q", nil
	}
	return "Port-based", nil
}

// PortBasedGroups makes the fake a plus.PortBasedReporter, which is the
// capability Read uses to describe what a mode change would erase.
func (f *fakeSwitch) PortBasedGroups(context.Context) ([][]string, error) {
	return f.groups, nil
}

func (f *fakeSwitch) Members(_ context.Context, id int) ([]plus.Member, error) {
	if m, ok := f.members[id]; ok {
		return m, nil
	}
	out := make([]plus.Member, 0, len(f.ports))
	for _, p := range f.ports {
		out = append(out, plus.Member{Port: p.Name, State: plus.MemberNone})
	}
	return out, nil
}

func (f *fakeSwitch) MirrorConfig(context.Context) (*plus.Mirror, error) {
	m := f.mirror
	return &m, nil
}

func (f *fakeSwitch) SetVLANMode(_ context.Context, enable bool) error {
	f.writes = append(f.writes, "mode")
	if enable {
		f.mode = "8021q"
	} else {
		f.mode = "port-based"
	}
	return nil
}

func (f *fakeSwitch) CreateVLAN(_ context.Context, id int, tagged, untagged []int) error {
	f.writes = append(f.writes, "create "+itoa(id))
	return nil
}

func (f *fakeSwitch) DeleteVLAN(_ context.Context, id int) error {
	f.writes = append(f.writes, "delete "+itoa(id))
	return nil
}

func (f *fakeSwitch) SetMembers(_ context.Context, id int, changes []plus.MemberChange) error {
	var bits []string
	for _, c := range changes {
		bits = append(bits, c.Port+"="+string(c.State))
	}
	f.writes = append(f.writes, "members "+itoa(id)+" "+strings.Join(bits, ","))
	return nil
}

func (f *fakeSwitch) SetPVID(_ context.Context, ports []string, vid int) error {
	f.writes = append(f.writes, "pvid "+strings.Join(ports, ",")+"="+itoa(vid))
	return nil
}

func (f *fakeSwitch) SetPorts(_ context.Context, ports []string, change plus.PortChange) error {
	f.writes = append(f.writes, "ports "+strings.Join(ports, ",")+" "+change.Speed+"/"+change.Flow)
	return nil
}

func (f *fakeSwitch) SetMirror(_ context.Context, m plus.Mirror) error {
	f.writes = append(f.writes, "mirror")
	return nil
}

func (f *fakeSwitch) ChangePassword(context.Context, string, string) error { return nil }

func (f *fakeSwitch) Reboot(context.Context) error { return nil }

func (f *fakeSwitch) Logout(context.Context) error { return nil }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func readFake(t *testing.T, f *fakeSwitch) *Config {
	t.Helper()
	c, err := Read(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadSummary(t *testing.T) {
	c := readFake(t, newFake())
	if c.Mode != Mode8021Q {
		t.Fatalf("Mode = %q, want 8021q", c.Mode)
	}
	if got := len(c.Names()); got != 4 {
		t.Fatalf("Names = %d, want 4", got)
	}
	if got := c.VLANs[1]["g1"]; got != plus.MemberUntagged {
		t.Fatalf("g1 in VLAN 1 = %q, want untagged", got)
	}
	if _, ok := c.VLANs[1]["g3"]; ok {
		t.Fatal("g3 is not in VLAN 1 but Read kept it")
	}
}

func TestSetLinesRoundTrip(t *testing.T) {
	c := readFake(t, newFake())
	if err := c.SetMembership(10, plus.MemberTagged, []string{"g3", "g4"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetMembership(10, plus.MemberUntagged, []string{"g1", "g2"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPVID("g3", 10); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.SetLines(), "\n")
	want := []string{
		"set vlan mode 8021q",
		"set vlan 1 untagged g1-g2",
		"set vlan 10 tagged g3-g4",
		"set vlan 10 untagged g1-g2",
		"set pvid g3 10",
	}
	for _, line := range want {
		if !strings.Contains(got, line) {
			t.Errorf("SetLines missing %q:\n%s", line, got)
		}
	}
}

func TestDiffUnchanged(t *testing.T) {
	c := readFake(t, newFake())
	if p := Diff(c, c.Clone()); !p.Empty() {
		t.Fatalf("unchanged candidate produced %d changes: %+v", len(p.Changes), p.Changes)
	}
}

func TestDiffCreateVLAN(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	if err := cand.SetMembership(10, plus.MemberTagged, []string{"g3"}); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if len(p.Changes) != 1 || p.Changes[0].Kind != KindVLANAdd {
		t.Fatalf("Diff = %+v, want one vlan-add", p.Changes)
	}
	if got := p.Changes[0].Text; !strings.Contains(got, "+ vlan 10") {
		t.Fatalf("Text = %q", got)
	}
	if len(p.Changes[0].Tagged) != 1 || p.Changes[0].Tagged[0] != "g3" {
		t.Fatalf("Tagged = %v", p.Changes[0].Tagged)
	}
}

func TestDiffMembershipChange(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	if err := cand.SetMembership(1, plus.MemberTagged, []string{"g1"}); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if len(p.Changes) != 1 || p.Changes[0].Kind != KindVLANMembers {
		t.Fatalf("Diff = %+v", p.Changes)
	}
	if len(p.Changes[0].Members) != 1 || p.Changes[0].Members[0].State != plus.MemberTagged {
		t.Fatalf("Members = %+v", p.Changes[0].Members)
	}
	if len(p.Warnings) == 0 {
		t.Fatal("a VLAN 1 change should warn about the management address")
	}
}

func TestDiffModeChangeRecreatesVLANs(t *testing.T) {
	f := newFake()
	f.mode = "port-based"
	f.vlans = nil
	f.members = nil
	c := readFake(t, f)
	cand := c.Clone()
	if err := cand.SetVLANMode(Mode8021Q); err != nil {
		t.Fatal(err)
	}
	if err := cand.SetMembership(10, plus.MemberTagged, []string{"g3"}); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if len(p.Changes) != 2 {
		t.Fatalf("Diff = %+v, want mode then vlan-add", p.Changes)
	}
	if p.Changes[0].Kind != KindMode || p.Changes[1].Kind != KindVLANAdd {
		t.Fatalf("order = %v, %v", p.Changes[0].Kind, p.Changes[1].Kind)
	}
	if len(p.Warnings) == 0 {
		t.Fatal("mode change should warn that the VLAN table is erased")
	}
}

func TestDiffModeChangeFrom8021Q(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	if err := cand.SetVLANMode(Mode8021Q); err != nil {
		t.Fatal(err)
	}
	if p := Diff(c, cand); !p.Empty() {
		t.Fatalf("setting the mode that is already on produced changes: %+v", p.Changes)
	}
}

func TestDiffDeleteVLAN(t *testing.T) {
	c := readFake(t, newFake())
	c.VLANs[20] = map[string]plus.MemberState{"g4": plus.MemberTagged}
	cand := c.Clone()
	if err := cand.DeleteVLAN(20); err != nil {
		t.Fatal(err)
	}
	cand.SetPVID("g4", 1)
	p := Diff(c, cand)
	var kinds []Kind
	for _, ch := range p.Changes {
		kinds = append(kinds, ch.Kind)
	}
	if len(kinds) != 1 || kinds[0] != KindVLANDelete {
		t.Fatalf("Diff kinds = %v, want one vlan-delete", kinds)
	}
}

func TestDiffPVIDGrouping(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	for _, p := range []string{"g1", "g2"} {
		if err := cand.SetPVID(p, 10); err != nil {
			t.Fatal(err)
		}
	}
	p := Diff(c, cand)
	// Naming a PVID is also the act of joining that VLAN, so the plan creates
	// the VLAN as an untagged member and then sets the port VLAN.
	if len(p.Changes) != 2 || p.Changes[0].Kind != KindVLANAdd || p.Changes[1].Kind != KindPVID {
		t.Fatalf("Diff = %+v, want a vlan-add then one grouped pvid change", p.Changes)
	}
	if got := p.Changes[1].Ports; len(got) != 2 || got[0] != "g1" || got[1] != "g2" {
		t.Fatalf("Ports = %v", got)
	}
}

func TestDiffPortGrouping(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	for _, port := range []string{"g1", "g2"} {
		if err := cand.SetSpeed(port, "100m-full"); err != nil {
			t.Fatal(err)
		}
	}
	p := Diff(c, cand)
	if len(p.Changes) != 1 || p.Changes[0].Kind != KindPort {
		t.Fatalf("Diff = %+v", p.Changes)
	}
	if got := p.Changes[0].PortChange.Speed; got != "100M Full" {
		t.Fatalf("Speed = %q", got)
	}
}

func TestDiffMirror(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	if err := cand.SetMirrorDestination("g4"); err != nil {
		t.Fatal(err)
	}
	if err := cand.SetMirrorSources([]string{"g1", "g2"}); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if len(p.Changes) != 1 || p.Changes[0].Kind != KindMirror {
		t.Fatalf("Diff = %+v", p.Changes)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

func TestValidateMirrorWithoutSource(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	if err := cand.SetMirrorDestination("g4"); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if err := p.Validate(); err == nil {
		t.Fatal("mirroring with no source should not validate")
	}
}

func TestApplyOrder(t *testing.T) {
	f := newFake()
	f.mode = "port-based"
	f.vlans = nil
	f.members = nil
	c := readFake(t, f)
	cand := c.Clone()
	if err := cand.SetVLANMode(Mode8021Q); err != nil {
		t.Fatal(err)
	}
	if err := cand.SetMembership(10, plus.MemberTagged, []string{"g3"}); err != nil {
		t.Fatal(err)
	}
	if err := cand.SetPVID("g3", 10); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if err := p.Apply(context.Background(), f, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"mode", "create 10", "pvid g3=10"}
	if strings.Join(f.writes, "|") != strings.Join(want, "|") {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}
}

func TestSetMembershipRejectsUnknownPort(t *testing.T) {
	c := readFake(t, newFake())
	if err := c.SetMembership(10, plus.MemberTagged, []string{"g9"}); err == nil {
		t.Fatal("g9 is not on this switch and should be rejected")
	}
}

func TestDeleteVLANOne(t *testing.T) {
	c := readFake(t, newFake())
	if err := c.DeleteVLAN(1); err == nil {
		t.Fatal("VLAN 1 should be refused")
	}
}

func TestCompressPorts(t *testing.T) {
	tests := []struct {
		in   []string
		want string
	}{
		{[]string{"g1", "g2", "g3", "g4"}, "g1-g4"},
		{[]string{"g1", "g3", "g4"}, "g1,g3-g4"},
		{[]string{"g8"}, "g8"},
		{[]string{"g2", "g1"}, "g1-g2"},
	}
	for _, tt := range tests {
		if got := CompressPorts(tt.in); got != tt.want {
			t.Errorf("CompressPorts(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// newPortBased is a switch in the state the mode rule is about: port-based
// groups, no 802.1Q table.
func newPortBased() *fakeSwitch {
	f := newFake()
	f.mode = "port-based"
	f.vlans = nil
	f.members = nil
	f.groups = [][]string{{"g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8"}}
	return f
}

func TestReadPortBasedGroups(t *testing.T) {
	c := readFake(t, newPortBased())
	if c.Mode != ModePortBased {
		t.Fatalf("Mode = %q", c.Mode)
	}
	if !c.GroupsKnown || len(c.Groups) != 1 || len(c.Groups[0]) != 8 {
		t.Fatalf("Groups = %v (known %v)", c.Groups, c.GroupsKnown)
	}
	if got := strings.Join(c.SetLines(), "\n"); !strings.Contains(got, "# port-based groups: g1-g8") {
		t.Fatalf("SetLines missing the group comment:\n%s", got)
	}
	if got := c.Summary(); !strings.Contains(got, "1 port-based group") {
		t.Fatalf("Summary = %q", got)
	}
}

// A VLAN on a switch with no VLAN table is the enabling act: naming a member
// stages the mode change, and compare says what that erases.
func TestSetMembershipFlipsPortBasedMode(t *testing.T) {
	c := readFake(t, newPortBased())
	cand := c.Clone()
	if err := cand.SetMembership(10, plus.MemberTagged, []string{"g4"}); err != nil {
		t.Fatal(err)
	}
	if cand.Mode != Mode8021Q {
		t.Fatalf("Mode = %q, want the staged move to 8021q", cand.Mode)
	}
	p := Diff(c, cand)
	if len(p.Changes) != 2 || p.Changes[0].Kind != KindMode || p.Changes[1].Kind != KindVLANAdd {
		t.Fatalf("plan = %+v, want mode then vlan-add", p.Changes)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "erases the 1 port-based group: g1-g8") {
		t.Fatalf("Warnings = %v", p.Warnings)
	}
}

// Setting a PVID back to 1 is not a reason to erase the configuration.
func TestSetPVIDOneDoesNotFlipMode(t *testing.T) {
	c := readFake(t, newPortBased())
	cand := c.Clone()
	if err := cand.SetPVID("g1", 1); err != nil {
		t.Fatal(err)
	}
	if cand.Mode != ModePortBased {
		t.Fatalf("Mode = %q, want port-based untouched", cand.Mode)
	}
	if p := Diff(c, cand); !p.Empty() {
		t.Fatalf("setting PVID 1 on a port already at 1 produced %+v", p.Changes)
	}
}

// Setting a real PVID needs 802.1Q, so it stages the mode change too.
func TestSetPVIDFlipsPortBasedMode(t *testing.T) {
	c := readFake(t, newPortBased())
	cand := c.Clone()
	if err := cand.SetPVID("g3", 10); err != nil {
		t.Fatal(err)
	}
	if cand.Mode != Mode8021Q {
		t.Fatalf("Mode = %q, want 8021q", cand.Mode)
	}
}

// Removing a member cannot need 802.1Q; staging a mode change for it would
// erase a configuration to do nothing.
func TestRemoveMembershipDoesNotFlipMode(t *testing.T) {
	c := readFake(t, newPortBased())
	cand := c.Clone()
	if err := cand.SetMembership(10, plus.MemberNone, []string{"g1"}); err != nil {
		t.Fatal(err)
	}
	if cand.Mode != ModePortBased {
		t.Fatalf("Mode = %q, want port-based untouched", cand.Mode)
	}
}

func TestValidatePortBasedWithVLANs(t *testing.T) {
	c := readFake(t, newFake()) // 802.1Q, VLAN 1
	cand := c.Clone()
	if err := cand.SetVLANMode(ModePortBased); err != nil {
		t.Fatal(err)
	}
	if err := cand.Validate(); err == nil {
		t.Fatal("a port-based candidate with VLANs should be rejected before the write")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the untouched 802.1Q config should validate: %v", err)
	}
}

func TestModeWarningTurningOff(t *testing.T) {
	c := readFake(t, newFake())
	c.VLANs[10] = map[string]plus.MemberState{"g8": plus.MemberTagged}
	w := modeWarning(c)
	if !strings.Contains(w, "erases the 2 802.1Q VLANs") {
		t.Fatalf("warning = %q", w)
	}
}

// Deleting a VLAN and moving its port away in the same commit must post the
// PVID first: the firmware refuses to delete a VLAN that still carries one.
func TestApplyOrderDeletesLast(t *testing.T) {
	f := newFake()
	f.vlans = append(f.vlans, plus.VLAN{ID: 10})
	f.members[10] = []plus.Member{{Port: "g1", State: plus.MemberUntagged}}
	f.pvids[0].PVID = 10
	c := readFake(t, f)
	cand := c.Clone()
	if err := cand.SetPVID("g1", 1); err != nil {
		t.Fatal(err)
	}
	if err := cand.DeleteVLAN(10); err != nil {
		t.Fatal(err)
	}
	p := Diff(c, cand)
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	if err := p.Apply(context.Background(), f, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"pvid g1=1", "delete 10"}
	if strings.Join(f.writes, "|") != strings.Join(want, "|") {
		t.Fatalf("writes = %v, want %v", f.writes, want)
	}
}

// A PVID left pointing at a VLAN that is no longer configured is the state the
// firmware rejects halfway through a commit, so it is caught before the write.
func TestValidatePVIDWithoutVLAN(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	cand.PVIDs["g1"] = 77
	if err := cand.Validate(); err == nil || !strings.Contains(err.Error(), "VLAN 77 is not configured") {
		t.Fatalf("Validate = %v, want the missing-VLAN error", err)
	}
}

func TestValidatePVIDNeedsMembership(t *testing.T) {
	c := readFake(t, newFake())
	cand := c.Clone()
	cand.VLANs[77] = map[string]plus.MemberState{"g4": plus.MemberUntagged}
	cand.PVIDs["g1"] = 77
	if err := cand.Validate(); err == nil || !strings.Contains(err.Error(), "needs g1 in VLAN 77") {
		t.Fatalf("Validate = %v, want the membership error", err)
	}
}
