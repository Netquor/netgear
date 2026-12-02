package prosafe

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Netquor/netgear/go/internal/htmlx"
	"github.com/Netquor/netgear/go/internal/webui"
)

// AddVLAN creates a VLAN through the page's Add button and reads the table
// back.
//
// The table itself has no editable cells: Add is a post of the template row's
// `vlan_id` and `vlan_name` with `add=0x10`.
func (d *Driver) AddVLAN(ctx context.Context, id int, name string) error {
	if id < 2 || id > 4093 {
		return fmt.Errorf("prosafe: VLAN %d is outside 2..4093", id)
	}
	if len(name) > 32 {
		return fmt.Errorf("prosafe: VLAN name is %d bytes, the page allows 32", len(name))
	}
	page, err := d.Session.Get(ctx, PageVLANs)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("vlan_id") || !form.Has("add") {
		return fmt.Errorf("prosafe: %s does not look like the VLAN form (session expired?)", PageVLANs)
	}
	values := form.Values()
	values.Set("vlan_id", fmt.Sprint(id))
	values.Set("vlan_name", name)
	values.Set("add", ApplyValue)
	values.Del("submt")
	values.Del("delete")

	resp, err := d.Session.Submit(ctx, PageVLANs, values)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PageVLANs, resp.Body)
	if !d.Verify {
		return quoted
	}
	vlans, err := d.VLANs(ctx)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	for _, v := range vlans {
		if v.ID == id {
			if name != "" && v.Name != name {
				return fmt.Errorf("prosafe: write not confirmed: VLAN %d is named %q, want %q", id, v.Name, name)
			}
			return nil
		}
	}
	if quoted != nil {
		return fmt.Errorf("%w; VLAN %d is missing after the write", quoted, id)
	}
	return fmt.Errorf("prosafe: write not confirmed: VLAN %d is missing after the write", id)
}

// DeleteVLAN removes a VLAN. VLAN 1 carries the management address and is
// refused. Deleting a VLAN also drops every port membership in it.
func (d *Driver) DeleteVLAN(ctx context.Context, id int) error {
	if id == 1 {
		return errors.New("prosafe: VLAN 1 carries the management address and cannot be deleted")
	}
	if id < 2 || id > 4093 {
		return fmt.Errorf("prosafe: VLAN %d is outside 2..4093", id)
	}
	page, err := d.Session.Get(ctx, PageVLANs)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("delete") || !form.Has("vlan_id") {
		return fmt.Errorf("prosafe: %s does not look like the VLAN form (session expired?)", PageVLANs)
	}
	box, err := vlanCheckbox(page.Body, id)
	if err != nil {
		return err
	}
	values := form.Values()
	values.Del("submt")
	values.Del("add")
	values.Set("delete", ApplyValue)
	values.Set(box, "checkbox")

	resp, err := d.Session.Submit(ctx, PageVLANs, values)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PageVLANs, resp.Body)
	if !d.Verify {
		return quoted
	}
	vlans, err := d.VLANs(ctx)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	for _, v := range vlans {
		if v.ID == id {
			if quoted != nil {
				return fmt.Errorf("%w; VLAN %d is still present", quoted, id)
			}
			return fmt.Errorf("prosafe: write not confirmed: VLAN %d is still present", id)
		}
	}
	return nil
}

// vlanCheckbox finds the row checkbox name for one VLAN id. Row inputs are
// named "<unit>.<slot>.<page>.vlanId" and their checkbox is the sibling
// "<unit>.<slot>.<page>.CBox_1".
func vlanCheckbox(body string, id int) (string, error) {
	prefix := ""
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		name, _ := t.Attr("name")
		value, _ := t.Attr("value")
		if strings.HasSuffix(name, ".vlanId") && atoi(htmlx.Clean(value)) == id {
			prefix = strings.TrimSuffix(name, "vlanId")
		}
	}
	if prefix == "" {
		return "", fmt.Errorf("prosafe: VLAN %d is not in the table", id)
	}
	want := strings.ToLower(prefix + "CBox_1")
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		if name, _ := t.Attr("name"); strings.ToLower(name) == want {
			return prefix + "CBox_1", nil
		}
	}
	return "", fmt.Errorf("prosafe: VLAN %d has no row checkbox", id)
}
