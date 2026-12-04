package conf

import (
	"context"
	"fmt"
	"strings"

	"github.com/Netquor/netgear/go/internal/plus"
)

// Kind names what a change does, which decides the order it is applied in.
type Kind string

const (
	// KindMode switches between port-based and 802.1Q VLANs. It goes first
	// because the firmware erases the VLAN table when it runs.
	KindMode Kind = "mode"
	// KindVLANAdd creates a VLAN with its membership.
	KindVLANAdd Kind = "vlan-add"
	// KindVLANMembers changes port membership in an existing VLAN.
	KindVLANMembers Kind = "vlan-members"
	// KindVLANDelete removes a VLAN. It goes after the PVID writes so a port
	// can leave a VLAN in the same commit that removes it.
	KindVLANDelete Kind = "vlan-delete"
	KindPVID       Kind = "pvid"
	KindPort       Kind = "port"
	KindMirror     Kind = "mirror"
)

// MemberChange is one port's new state inside one VLAN.
type MemberChange struct {
	Port  string
	State plus.MemberState
	From  plus.MemberState
}

// Change is one write, with the line that explains it.
type Change struct {
	Kind Kind
	// Text is the compare line, already prefixed with its marker.
	Text string
	// Label is what a progress line calls this change.
	Label string

	// KindMode
	Enable8021Q bool
	// KindVLANAdd, KindVLANMembers, KindVLANDelete
	VLAN int
	// KindVLANAdd
	Tagged, Untagged []string
	// KindVLANMembers
	Members []MemberChange
	// KindPVID, KindPort
	Ports []string
	PVID  int
	// KindPort
	PortChange plus.PortChange
	// KindMirror
	Mirror Mirror
}

// Plan is an ordered list of writes plus the cautions that go with them.
type Plan struct {
	Changes  []Change
	Warnings []string
}

// Empty reports whether commit would post nothing.
func (p *Plan) Empty() bool { return len(p.Changes) == 0 }

// Validate checks the plan can be applied at all, before the first write.
func (p *Plan) Validate() error {
	for _, c := range p.Changes {
		if c.Kind != KindMirror || !c.Mirror.Enabled {
			continue
		}
		if c.Mirror.Destination == "" {
			return fmt.Errorf("mirroring needs a destination: set mirror destination <port>")
		}
		if len(c.Mirror.Sources) == 0 {
			return fmt.Errorf("mirroring needs at least one source: set mirror source <ports>")
		}
	}
	return nil
}

// line formats one compare row. The fixed label column is what makes a
// multi-line diff readable at a glance.
func line(marker, label, body string) string {
	return fmt.Sprintf("%s %-16s %s", marker, label, body)
}

// Diff compares the candidate with what the device reports and returns the
// writes that would make the device match. Only differences become writes, so
// an unchanged session commits nothing.
func Diff(running, candidate *Config) *Plan {
	p := &Plan{}
	order := candidate.Names()

	base := running
	if running.Mode != candidate.Mode {
		p.Changes = append(p.Changes, Change{
			Kind:        KindMode,
			Enable8021Q: candidate.Mode == Mode8021Q,
			Label:       "vlan mode",
			Text:        line(" ", "vlan mode", fmt.Sprintf("%s -> %s", running.Mode, candidate.Mode)),
		})
		// The firmware erases the VLAN table and drops every PVID back to 1
		// when the mode changes, so the candidate is compared against an
		// empty switch rather than against VLANs that are about to vanish.
		base = &Config{
			Mode:  candidate.Mode,
			VLANs: map[int]map[string]plus.MemberState{},
			PVIDs: map[string]int{},
			Ports: running.Ports,
			names: running.names,
		}
		p.Warnings = append(p.Warnings, modeWarning(running))
	}

	// VLANs that exist on the device but not in the candidate are removals.
	// They are applied after the PVIDs so a port can leave a VLAN in the same
	// commit that removes it; the firmware refuses to delete a VLAN that still
	// carries a PVID.
	var deletes []Change
	for _, id := range sortedKeys(base.VLANs) {
		if _, ok := candidate.VLANs[id]; ok {
			continue
		}
		deletes = append(deletes, Change{
			Kind:  KindVLANDelete,
			VLAN:  id,
			Label: fmt.Sprintf("delete vlan %d", id),
			Text:  line("-", fmt.Sprintf("vlan %d", id), "removed"),
		})
	}

	for _, id := range sortedKeys(candidate.VLANs) {
		members := candidate.VLANs[id]
		old, exists := base.VLANs[id]
		if !exists {
			tagged := portsWith(order, members, plus.MemberTagged)
			untagged := portsWith(order, members, plus.MemberUntagged)
			var bits []string
			if len(tagged) > 0 {
				bits = append(bits, "tagged "+CompressPorts(tagged))
			}
			if len(untagged) > 0 {
				bits = append(bits, "untagged "+CompressPorts(untagged))
			}
			p.Changes = append(p.Changes, Change{
				Kind:     KindVLANAdd,
				VLAN:     id,
				Tagged:   tagged,
				Untagged: untagged,
				Label:    fmt.Sprintf("create vlan %d", id),
				Text:     line("+", fmt.Sprintf("vlan %d", id), strings.Join(bits, ", ")),
			})
			continue
		}
		var changes []MemberChange
		var notes []string
		for _, port := range order {
			from := old[port]
			to := members[port]
			if from == to {
				continue
			}
			changes = append(changes, MemberChange{Port: port, State: to, From: from})
			notes = append(notes, memberNote(port, from, to))
		}
		if len(changes) == 0 {
			continue
		}
		p.Changes = append(p.Changes, Change{
			Kind:    KindVLANMembers,
			VLAN:    id,
			Members: changes,
			Label:   fmt.Sprintf("vlan %d membership", id),
			Text:    line("~", fmt.Sprintf("vlan %d", id), strings.Join(notes, ", ")),
		})
	}

	// PVIDs. Grouped by target so a batch of ports costs one form post.
	byPVID := map[int][]string{}
	var pvidOrder []int
	for _, port := range order {
		want := candidate.PVIDs[port]
		if want == 0 {
			want = 1
		}
		have := base.PVIDs[port]
		if have == 0 {
			have = 1
		}
		if want == have {
			continue
		}
		if _, ok := byPVID[want]; !ok {
			pvidOrder = append(pvidOrder, want)
		}
		byPVID[want] = append(byPVID[want], port)
	}
	for _, vid := range pvidOrder {
		ports := byPVID[vid]
		var notes []string
		for _, port := range ports {
			have := base.PVIDs[port]
			if have == 0 {
				have = 1
			}
			notes = append(notes, fmt.Sprintf("%s %d -> %d", port, have, vid))
		}
		p.Changes = append(p.Changes, Change{
			Kind:  KindPVID,
			Ports: ports,
			PVID:  vid,
			Label: fmt.Sprintf("pvid %s", CompressPorts(ports)),
			Text:  line(" ", "pvid "+CompressPorts(ports), strings.Join(notes, ", ")),
		})
	}

	p.Changes = append(p.Changes, deletes...)

	// Port settings, grouped by the pair of values so g1,g2 cost one post.
	type portKey struct{ speed, flow string }
	groups := map[portKey][]string{}
	var groupOrder []portKey
	from := map[portKey]Port{}
	for _, port := range order {
		cur := base.Ports[port]
		want := candidate.Ports[port]
		if cur == want {
			continue
		}
		key := portKey{speed: want.Speed, flow: want.Flow}
		if _, ok := groups[key]; !ok {
			groupOrder = append(groupOrder, key)
			from[key] = cur
		}
		groups[key] = append(groups[key], port)
	}
	for _, key := range groupOrder {
		ports := groups[key]
		var notes []string
		if from[key].Speed != key.speed {
			notes = append(notes, fmt.Sprintf("speed %s -> %s", orDefault(from[key].Speed, "unset"), orDefault(key.speed, "unset")))
		}
		if from[key].Flow != key.flow {
			notes = append(notes, fmt.Sprintf("flow %s -> %s", orDefault(from[key].Flow, "unset"), orDefault(key.flow, "unset")))
		}
		p.Changes = append(p.Changes, Change{
			Kind:       KindPort,
			Ports:      ports,
			PortChange: plus.PortChange{Speed: key.speed, Flow: key.flow},
			Label:      fmt.Sprintf("interface %s", CompressPorts(ports)),
			Text:       line(" ", "interface "+CompressPorts(ports), strings.Join(notes, ", ")),
		})
	}

	if !sameMirror(running.Mirror, candidate.Mirror) {
		p.Changes = append(p.Changes, Change{
			Kind:   KindMirror,
			Mirror: candidate.Mirror,
			Label:  "mirroring",
			Text:   line(" ", "mirror", mirrorText(running.Mirror)+" -> "+mirrorText(candidate.Mirror)),
		})
	}

	// A change to VLAN 1 can cut the connection the session is running over,
	// and this firmware has no rollback.
	for _, c := range p.Changes {
		if c.Kind == KindMode {
			continue
		}
		if c.VLAN == 1 || (c.Kind == KindVLANAdd && c.VLAN == 1) {
			p.Warnings = append(p.Warnings,
				"VLAN 1 carries the switch's management address; make sure the port you are connected through stays a member of VLAN 1")
			break
		}
	}
	return p
}

// modeWarning says what a mode change destroys, in the terms the switch
// reports. Both directions erase: enabling 802.1Q drops the port-based groups,
// and turning it off drops the VLAN table.
func modeWarning(c *Config) string {
	if c.Mode == ModePortBased {
		switch {
		case !c.GroupsKnown:
			return "changing the VLAN mode erases the port-based configuration, which this transport cannot read; the groups may be lost"
		case len(c.Groups) == 0:
			return "changing the VLAN mode erases the port-based configuration (no groups are configured)"
		default:
			parts := make([]string, 0, len(c.Groups))
			for _, g := range c.Groups {
				parts = append(parts, CompressPorts(g))
			}
			return fmt.Sprintf("changing the VLAN mode erases the %d port-based group%s: %s",
				len(c.Groups), plural(len(c.Groups)), strings.Join(parts, " | "))
		}
	}
	return fmt.Sprintf("changing the VLAN mode erases the %d 802.1Q VLAN%s", len(c.VLANs), plural(len(c.VLANs)))
}

func memberNote(port string, from, to plus.MemberState) string {
	switch {
	case from == plus.MemberNone && to != plus.MemberNone:
		return port + " added " + string(to)
	case to == plus.MemberNone:
		return port + " removed"
	default:
		return fmt.Sprintf("%s %s -> %s", port, from, to)
	}
}

func mirrorText(m Mirror) string {
	if !m.Enabled {
		return "disabled"
	}
	return fmt.Sprintf("%s <- %s", m.Destination, CompressPorts(m.Sources))
}

func sameMirror(a, b Mirror) bool {
	if a.Enabled != b.Enabled || a.Destination != b.Destination {
		return false
	}
	if len(a.Sources) != len(b.Sources) {
		return false
	}
	in := map[string]bool{}
	for _, s := range a.Sources {
		in[s] = true
	}
	for _, s := range b.Sources {
		if !in[s] {
			return false
		}
	}
	return true
}

func orDefault(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// Apply posts the plan in dependency order. It stops at the first failure:
// the writes already made stay in place, which is why compare and a fresh read
// are the tools for recovering.
func (p *Plan) Apply(ctx context.Context, b plus.Backend, logf func(string)) error {
	for _, c := range p.Changes {
		if err := applyOne(ctx, b, c); err != nil {
			return fmt.Errorf("%s: %w", c.Label, err)
		}
		if logf != nil {
			logf(c.Label)
		}
	}
	return nil
}

func applyOne(ctx context.Context, b plus.Backend, c Change) error {
	switch c.Kind {
	case KindMode:
		return b.SetVLANMode(ctx, c.Enable8021Q)
	case KindVLANAdd:
		return b.CreateVLAN(ctx, c.VLAN, portNums(c.Tagged), portNums(c.Untagged))
	case KindVLANMembers:
		changes := make([]plus.MemberChange, 0, len(c.Members))
		for _, m := range c.Members {
			changes = append(changes, plus.MemberChange{Port: m.Port, State: m.State})
		}
		return b.SetMembers(ctx, c.VLAN, changes)
	case KindVLANDelete:
		return b.DeleteVLAN(ctx, c.VLAN)
	case KindPVID:
		return b.SetPVID(ctx, c.Ports, c.PVID)
	case KindPort:
		return b.SetPorts(ctx, c.Ports, c.PortChange)
	case KindMirror:
		return b.SetMirror(ctx, plus.Mirror{
			Enabled:     c.Mirror.Enabled,
			Destination: c.Mirror.Destination,
			Sources:     c.Mirror.Sources,
		})
	}
	return fmt.Errorf("unknown change kind %q", c.Kind)
}

func portNums(names []string) []int {
	out := make([]int, 0, len(names))
	for _, n := range names {
		if m, err := plus.ParsePorts([]string{n}); err == nil && len(m) == 1 {
			out = append(out, m[0])
		}
	}
	return out
}
