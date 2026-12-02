package prosafe

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Netquor/netgear/go/internal/htmlx"
	"github.com/Netquor/netgear/go/internal/webui"
)

// MemberState is one port's membership in a VLAN.
//
// The firmware stores the whole matrix in one hidden field, hiddenMem, as a
// comma-separated digit per column of the membership grid. The grid cycles
// blocked -> tagged -> untagged -> blocked when a cell is clicked, which is
// where the digit meanings come from.
type MemberState string

const (
	MemberTagged   MemberState = "tagged"   // digit 1, t.gif
	MemberUntagged MemberState = "untagged" // digit 2, u.gif
	MemberBlocked  MemberState = "blocked"  // digit 3, b.gif: not a member
	MemberNone     MemberState = "none"     // digit 0: the device did not set it
)

var memberDigits = map[MemberState]string{
	MemberTagged: "1", MemberUntagged: "2", MemberBlocked: "3", MemberNone: "0",
}

var memberStates = map[string]MemberState{
	"1": MemberTagged, "2": MemberUntagged, "3": MemberBlocked, "0": MemberNone,
}

// Member is one cell of the VLAN membership matrix.
type Member struct {
	Port  string      `json:"port"`
	State MemberState `json:"state"`
}

// MemberChange sets one port's membership in one VLAN.
type MemberChange struct {
	Port  string
	State MemberState
}

// Members returns the membership matrix of one VLAN.
//
// The page's dropdown does not act on a query string: GET ?vlanid=2 is ignored
// and the device keeps rendering VLAN 1. Selecting a VLAN is a form post to the
// read/write page with the two derived list fields cleared, which is exactly
// what the dropdown's handler does.
func (d *Driver) Members(ctx context.Context, vlan int) ([]Member, error) {
	body, err := d.membershipSelection(ctx, vlan)
	if err != nil {
		return nil, err
	}
	return parseMembers(body)
}

// SetMembers changes the membership of a batch of ports in one VLAN and reads
// the page back to confirm it.
func (d *Driver) SetMembers(ctx context.Context, vlan int, changes []MemberChange) error {
	if len(changes) == 0 {
		return errors.New("prosafe: no membership changes")
	}
	current, err := d.Members(ctx, vlan)
	if err != nil {
		return err
	}
	index := make(map[string]int, len(current))
	digits := make([]string, len(current))
	for i, m := range current {
		index[strings.ToLower(m.Port)] = i
		digit, ok := memberDigits[m.State]
		if !ok {
			return fmt.Errorf("prosafe: %s has unknown membership state %q", m.Port, m.State)
		}
		digits[i] = digit
	}
	for _, c := range changes {
		name := strings.ToLower(strings.TrimSpace(c.Port))
		digit, ok := memberDigits[c.State]
		if !ok {
			return fmt.Errorf("prosafe: %q is not a membership state (tagged, untagged, blocked)", c.State)
		}
		i, ok := index[name]
		if !ok {
			return fmt.Errorf("prosafe: %s is not a port on this switch", c.Port)
		}
		digits[i] = digit
	}

	page, err := d.Session.Get(ctx, PageMembership)
	if err != nil {
		return err
	}
	form := membershipForm(page)
	if form == nil {
		return fmt.Errorf("prosafe: %s does not look like a VLAN membership form (session expired?)", PageMembership)
	}
	body := form.Values()
	body.Set("vlanid", strconv.Itoa(vlan))
	body.Set("hiddenMem", strings.Join(digits, ","))
	// The Apply button runs resethidden() before submitform(), so the two
	// derived port lists are posted empty and the device rebuilds them.
	body.Set("hiddenTagged", "")
	body.Set("hiddenUnTagged", "")
	body.Set("submt", ApplyValue)

	resp, err := d.Session.Submit(ctx, PageMembershipWrite, body)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PageMembershipWrite, resp.Body)
	if !d.Verify {
		return quoted
	}
	verr := d.verifyMembers(ctx, vlan, changes)
	if verr != nil {
		if quoted != nil {
			return fmt.Errorf("%w; %v", quoted, verr)
		}
		return verr
	}
	return nil
}

func (d *Driver) verifyMembers(ctx context.Context, vlan int, changes []MemberChange) error {
	after, err := d.Members(ctx, vlan)
	if err != nil {
		return fmt.Errorf("prosafe: read back after writing VLAN %d: %w", vlan, err)
	}
	got := make(map[string]MemberState, len(after))
	for _, m := range after {
		got[strings.ToLower(m.Port)] = m.State
	}
	var problems []string
	for _, c := range changes {
		name := strings.ToLower(strings.TrimSpace(c.Port))
		if got[name] != c.State {
			problems = append(problems, fmt.Sprintf("%s is %s, want %s", name, got[name], c.State))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("prosafe: write not confirmed: %s", strings.Join(problems, "; "))
	}
	return nil
}

// membershipSelection renders the membership page with one VLAN selected.
func (d *Driver) membershipSelection(ctx context.Context, vlan int) (string, error) {
	if vlan < 1 || vlan > 4093 {
		return "", fmt.Errorf("prosafe: VLAN %d is outside 1..4093", vlan)
	}
	page, err := d.Session.Get(ctx, PageMembership)
	if err != nil {
		return "", err
	}
	form := membershipForm(page)
	if form == nil {
		return "", fmt.Errorf("prosafe: %s does not look like a VLAN membership form (session expired?)", PageMembership)
	}
	if f := form.Named1("vlanid"); f != nil && len(f.Options) > 0 {
		found := false
		for _, o := range f.Options {
			if o.Value == strconv.Itoa(vlan) {
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("prosafe: VLAN %d does not exist on this switch", vlan)
		}
	}
	body := form.Values()
	body.Set("vlanid", strconv.Itoa(vlan))
	body.Set("hiddenTagged", "")
	body.Set("hiddenUnTagged", "")
	resp, err := d.Session.Submit(ctx, PageMembershipWrite, body)
	if err != nil {
		return "", err
	}
	if err := webui.Quoted(PageMembershipWrite, resp.Body); err != nil {
		return "", err
	}
	return resp.Body, nil
}

func membershipForm(page *webui.Page) *htmlx.Form {
	for _, f := range page.Forms {
		if f.Has("vlanid") && f.Has("hiddenMem") {
			return f
		}
	}
	return nil
}

// parseMembers reads the membership matrix.
//
// The two hidden lists (hiddenTagged, hiddenUnTagged) only name the ports in
// those two states, so a blocked port would have no name at all. The grid above
// them is the authority on order and naming: one header row per unit, whose
// first cell says PORT or LAG and whose other cells hold the port numbers, and
// then one row of clickable cells in the same order as hiddenMem.
func parseMembers(body string) ([]Member, error) {
	rows := htmlx.Rows(body)
	var ports []string
	for _, row := range rows {
		if len(row.Cells) < 2 {
			continue
		}
		switch normLabel(row.Cells[0].Text) {
		case "port", "lag":
			prefix := "g"
			if normLabel(row.Cells[0].Text) == "lag" {
				prefix = "lag"
			}
			for _, cell := range row.Cells[1:] {
				n := strings.TrimSpace(cell.Text)
				if n == "" {
					continue
				}
				if _, err := strconv.Atoi(n); err != nil {
					// Not a port number; the row is not a grid header.
					prefix = ""
					break
				}
				ports = append(ports, prefix+n)
			}
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("prosafe: membership grid not found")
	}
	var mem string
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		if name, _ := t.Attr("name"); name == "hiddenMem" {
			mem, _ = t.Attr("value")
		}
	}
	if mem == "" {
		return nil, errors.New("prosafe: no hiddenMem field on the membership page")
	}
	digits := strings.Split(mem, ",")
	if len(digits) != len(ports) {
		return nil, fmt.Errorf("prosafe: membership grid has %d ports but hiddenMem has %d entries",
			len(ports), len(digits))
	}
	out := make([]Member, len(ports))
	for i, name := range ports {
		state, ok := memberStates[strings.TrimSpace(digits[i])]
		if !ok {
			return nil, fmt.Errorf("prosafe: unknown membership digit %q for %s", digits[i], name)
		}
		out[i] = Member{Port: name, State: state}
	}
	return out, nil
}
