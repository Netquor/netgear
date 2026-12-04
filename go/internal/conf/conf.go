// Package conf holds a switch's configuration as one tree, keeps a candidate
// copy of it, and turns the difference into the smallest set of writes.
//
// The Plus firmware has no candidate configuration of its own: every form post
// is applied immediately and there is no rollback. So the staging has to live
// here. A session reads the device once, edits the copy in memory, shows what
// changed, and posts only that difference on commit. Nothing else in this
// package talks to the switch directly.
package conf

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Netquor/netgear/go/internal/plus"
)

// The two VLAN modes the web UI offers. The command line uses the same words.
const (
	ModePortBased = "port-based"
	Mode8021Q     = "8021q"
)

// Port is the per-interface settings the driver can read and write.
type Port struct {
	// Speed is "auto", "disable", "10m-half", "10m-full", "100m-half" or
	// "100m-full". Empty means the page reported no value.
	Speed string
	// Flow is "enable" or "disable", empty when unset.
	Flow string
}

// Mirror is the port mirroring configuration.
type Mirror struct {
	Enabled     bool
	Destination string
	Sources     []string
}

// Config is a whole switch configuration, in the shape the commands edit.
type Config struct {
	Mode   string
	VLANs  map[int]map[string]plus.MemberState
	PVIDs  map[string]int
	Ports  map[string]Port
	Mirror Mirror

	names []string
}

// New returns an empty configuration for a switch with the given ports. It is
// the starting point for a candidate that was not read off a device, and it is
// also what makes the edit rules testable without a switch.
func New(mode string, names []string) *Config {
	if mode != Mode8021Q {
		mode = ModePortBased
	}
	c := &Config{
		Mode:  mode,
		VLANs: map[int]map[string]plus.MemberState{},
		PVIDs: map[string]int{},
		Ports: map[string]Port{},
		names: append([]string(nil), names...),
	}
	for _, n := range names {
		c.PVIDs[n] = 1
		c.Ports[n] = Port{Speed: "Auto", Flow: "Disable"}
	}
	return c
}

// Read pulls the running configuration off the device. It is one read per
// page plus one per VLAN, which is why the shell does it once at login.
func Read(ctx context.Context, b plus.Backend) (*Config, error) {
	c := &Config{
		VLANs: map[int]map[string]plus.MemberState{},
		PVIDs: map[string]int{},
		Ports: map[string]Port{},
	}
	on, err := b.VLANMode(ctx)
	if err != nil {
		return nil, err
	}
	if on {
		c.Mode = Mode8021Q
	} else {
		c.Mode = ModePortBased
	}

	ports, err := b.Ports(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range ports {
		c.names = append(c.names, p.Name)
		c.Ports[p.Name] = Port{Speed: speedWord(p.Speed), Flow: flowWord(p.Flow)}
	}

	pvids, err := b.PVIDs(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range pvids {
		c.PVIDs[p.Port] = p.PVID
	}

	vlans, err := b.VLANs(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range vlans {
		members, err := b.Members(ctx, v.ID)
		if err != nil {
			return nil, err
		}
		set := map[string]plus.MemberState{}
		for _, m := range members {
			if m.State != plus.MemberNone {
				set[m.Port] = m.State
			}
		}
		c.VLANs[v.ID] = set
	}

	m, err := b.MirrorConfig(ctx)
	if err != nil {
		return nil, err
	}
	c.Mirror = Mirror{Enabled: m.Enabled, Destination: m.Destination, Sources: append([]string(nil), m.Sources...)}
	return c, nil
}

// speedWord normalises the label a page renders into the word the commands
// take, so a device read and a hand-typed value compare equal.
func speedWord(label string) string {
	id, ok := plus.SpeedID(label)
	if !ok {
		return ""
	}
	return plus.SpeedName(id)
}

func flowWord(label string) string {
	id, ok := plus.FlowID(label)
	if !ok {
		return ""
	}
	return plus.FlowName(id)
}

// Names returns the port names in panel order.
func (c *Config) Names() []string { return append([]string(nil), c.names...) }

// HasPort reports whether the switch has front-panel port name.
func (c *Config) HasPort(name string) bool {
	for _, n := range c.names {
		if n == name {
			return true
		}
	}
	return false
}

// Clone returns a deep copy, which is what login hands to the shell: the
// running config stays untouched for compare and show running.
func (c *Config) Clone() *Config {
	out := &Config{
		Mode:   c.Mode,
		VLANs:  make(map[int]map[string]plus.MemberState, len(c.VLANs)),
		PVIDs:  make(map[string]int, len(c.PVIDs)),
		Ports:  make(map[string]Port, len(c.Ports)),
		Mirror: Mirror{Enabled: c.Mirror.Enabled, Destination: c.Mirror.Destination, Sources: append([]string(nil), c.Mirror.Sources...)},
		names:  append([]string(nil), c.names...),
	}
	for id, members := range c.VLANs {
		m := make(map[string]plus.MemberState, len(members))
		for port, state := range members {
			m[port] = state
		}
		out.VLANs[id] = m
	}
	for port, vid := range c.PVIDs {
		out.PVIDs[port] = vid
	}
	for name, p := range c.Ports {
		out.Ports[name] = p
	}
	return out
}

// --- edits ---------------------------------------------------------------

// SetVLANMode stages a VLAN mode change. The caller is responsible for
// warning that the firmware erases the VLAN table in both directions; Commit
// refuses to do it without confirmation.
func (c *Config) SetVLANMode(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModePortBased, "portbased", "port":
		c.Mode = ModePortBased
	case Mode8021Q, "802.1q", "tagged", "tag":
		c.Mode = Mode8021Q
	default:
		return fmt.Errorf("%q is not a VLAN mode (want %s or %s)", mode, ModePortBased, Mode8021Q)
	}
	return nil
}

// SetMembership stages one port state inside a VLAN. State "none" removes the
// port from the VLAN, which is the UI's own third value.
func (c *Config) SetMembership(id int, state plus.MemberState, ports []string) error {
	if id < 1 || id > 4094 {
		return fmt.Errorf("VLAN id %d outside 1..4094", id)
	}
	switch state {
	case plus.MemberTagged, plus.MemberUntagged, plus.MemberNone:
	default:
		return fmt.Errorf("%q is not a membership state", state)
	}
	for _, p := range ports {
		if !c.HasPort(p) {
			return fmt.Errorf("no port %q on this switch", p)
		}
	}
	if id == 1 && state == plus.MemberNone && len(ports) == len(c.names) {
		return fmt.Errorf("refusing to empty VLAN 1: it carries the switch's management address")
	}
	members := c.VLANs[id]
	if members == nil {
		members = map[string]plus.MemberState{}
		c.VLANs[id] = members
	}
	for _, p := range ports {
		if state == plus.MemberNone {
			delete(members, p)
			continue
		}
		// A port is tagged or untagged, never both.
		members[p] = state
	}
	if len(members) == 0 {
		delete(c.VLANs, id)
	}
	return nil
}

// DeleteVLAN stages removal of a VLAN. VLAN 1 is refused by the firmware and
// here, before anything is posted.
func (c *Config) DeleteVLAN(id int) error {
	if id == 1 {
		return fmt.Errorf("VLAN 1 cannot be deleted: it carries the switch's management address")
	}
	if _, ok := c.VLANs[id]; !ok {
		return fmt.Errorf("VLAN %d is not configured", id)
	}
	delete(c.VLANs, id)
	return nil
}

// SetPVID stages a port's untagged VLAN.
func (c *Config) SetPVID(port string, vid int) error {
	if !c.HasPort(port) {
		return fmt.Errorf("no port %q on this switch", port)
	}
	if vid < 1 || vid > 4094 {
		return fmt.Errorf("VLAN id %d outside 1..4094", vid)
	}
	c.PVIDs[port] = vid
	return nil
}

// SetSpeed stages a port's forced speed.
func (c *Config) SetSpeed(port, speed string) error {
	if !c.HasPort(port) {
		return fmt.Errorf("no port %q on this switch", port)
	}
	id, ok := plus.SpeedID(speed)
	if !ok {
		return fmt.Errorf("%q is not a speed (auto, disable, 10m-half, 10m-full, 100m-half, 100m-full)", speed)
	}
	p := c.Ports[port]
	p.Speed = plus.SpeedName(id)
	c.Ports[port] = p
	return nil
}

// SetFlow stages a port's flow control setting.
func (c *Config) SetFlow(port, flow string) error {
	if !c.HasPort(port) {
		return fmt.Errorf("no port %q on this switch", port)
	}
	id, ok := plus.FlowID(flow)
	if !ok {
		return fmt.Errorf("%q is not a flow setting (enable or disable)", flow)
	}
	p := c.Ports[port]
	p.Flow = plus.FlowName(id)
	c.Ports[port] = p
	return nil
}

// SetMirrorDestination stages the mirroring destination. Mirroring needs a
// destination and at least one source to be enabled; the missing half is
// reported at commit rather than here, so the two can be set in either order.
func (c *Config) SetMirrorDestination(port string) error {
	if !c.HasPort(port) {
		return fmt.Errorf("no port %q on this switch", port)
	}
	c.Mirror.Destination = port
	c.Mirror.Enabled = true
	return nil
}

// SetMirrorSources replaces the mirrored ports.
func (c *Config) SetMirrorSources(ports []string) error {
	for _, p := range ports {
		if !c.HasPort(p) {
			return fmt.Errorf("no port %q on this switch", p)
		}
	}
	c.Mirror.Sources = append([]string(nil), ports...)
	c.Mirror.Enabled = true
	return nil
}

// UnsetMirror stages disabling mirroring and forgetting its ports.
func (c *Config) UnsetMirror() {
	c.Mirror = Mirror{}
}

// --- text form -----------------------------------------------------------

// SetLines renders the configuration as the commands that would build it.
// Defaults are left out, so the file is a usable starting point on another
// switch of the same model rather than a dump of every port.
func (c *Config) SetLines() []string {
	out := []string{"set vlan mode " + c.Mode}
	for _, id := range sortedKeys(c.VLANs) {
		members := c.VLANs[id]
		var tagged, untagged []string
		for _, port := range c.names {
			switch members[port] {
			case plus.MemberTagged:
				tagged = append(tagged, port)
			case plus.MemberUntagged:
				untagged = append(untagged, port)
			}
		}
		if len(tagged) > 0 {
			out = append(out, fmt.Sprintf("set vlan %d tagged %s", id, CompressPorts(tagged)))
		}
		if len(untagged) > 0 {
			out = append(out, fmt.Sprintf("set vlan %d untagged %s", id, CompressPorts(untagged)))
		}
	}
	for _, name := range c.names {
		if vid := c.PVIDs[name]; vid > 1 {
			out = append(out, fmt.Sprintf("set pvid %s %d", name, vid))
		}
	}
	for _, name := range c.names {
		p := c.Ports[name]
		if p.Speed != "" && !strings.EqualFold(p.Speed, "Auto") {
			out = append(out, fmt.Sprintf("set interface %s speed %s", name, SpeedWord(p.Speed)))
		}
		if strings.EqualFold(p.Flow, "Enable") {
			out = append(out, fmt.Sprintf("set interface %s flow enable", name))
		}
	}
	if c.Mirror.Enabled {
		if c.Mirror.Destination != "" {
			out = append(out, "set mirror destination "+c.Mirror.Destination)
		}
		if len(c.Mirror.Sources) > 0 {
			out = append(out, "set mirror source "+CompressPorts(c.Mirror.Sources))
		}
	}
	return out
}

// SpeedWord turns the label a page renders ("100M Full") into the word a
// command takes ("100m-full"), so a value read from a switch can be typed back
// into one.
func SpeedWord(label string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(label)), " ", "-")
}

// Summary is the one-line description shown when a session opens.
func (c *Config) Summary() string {
	var vlanWord string
	switch c.Mode {
	case Mode8021Q:
		vlanWord = fmt.Sprintf("%d VLANs", len(c.VLANs))
	default:
		vlanWord = "port-based VLANs"
	}
	return fmt.Sprintf("%d ports · %s", len(c.names), vlanWord)
}

// --- port helpers --------------------------------------------------------

// CompressPorts turns a list of names into the shortest spelling the parser
// accepts, so g1,g2,g3,g4 becomes g1-g4.
func CompressPorts(ports []string) string {
	nums := make([]int, 0, len(ports))
	for _, p := range ports {
		n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(p), "g"))
		if err != nil {
			nums = append(nums, 0)
			continue
		}
		nums = append(nums, n)
	}
	sort.Ints(nums)
	var parts []string
	for i := 0; i < len(nums); i++ {
		j := i
		for j+1 < len(nums) && nums[j+1] == nums[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("g%d-g%d", nums[i], nums[j]))
			i = j
			continue
		}
		parts = append(parts, fmt.Sprintf("g%d", nums[i]))
	}
	return strings.Join(parts, ",")
}

func sortedKeys(m map[int]map[string]plus.MemberState) []int {
	out := make([]int, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Ints(out)
	return out
}

// portsWith returns the ports of a VLAN in a given state, in panel order.
func portsWith(order []string, members map[string]plus.MemberState, state plus.MemberState) []string {
	var out []string
	for _, port := range order {
		if members[port] == state {
			out = append(out, port)
		}
	}
	return out
}
