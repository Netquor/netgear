package prosafe

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Netquor/netgear/go/internal/webui"
)

// PagePortsWrite is the form target behind the port table. The page does not
// answer GET requests on every firmware, but the form action still accepts a
// post.
const PagePortsWrite = "/base/system/port/port_cfg_rw.html"

// PortChange is a batch change to the port table. Empty fields and a zero
// frame size leave that column alone.
type PortChange struct {
	// Admin is "enable" or "disable".
	Admin string
	// Description is the port description, up to 64 characters. A pointer
	// distinguishes "leave it" from "clear it".
	Description *string
	// Speed is "auto", "10-half", "10-full", "100-half", "100-full" or
	// "1000-full".
	Speed string
	// Trap is the link trap state, "enable" or "disable".
	Trap string
	// FrameSize is the maximum frame size in bytes, for example 1518 or
	// 9216. Zero leaves it alone.
	FrameSize int
}

// SetPorts applies one change to a batch of ports and, when Verify is set,
// reads the table back.
func (d *Driver) SetPorts(ctx context.Context, ports []string, change PortChange) error {
	ports, err := normalizePorts(ports)
	if err != nil {
		return err
	}
	admin, err := switchStateCode(change.Admin, "admin")
	if err != nil {
		return err
	}
	trap, err := switchStateCode(change.Trap, "link trap")
	if err != nil {
		return err
	}
	speed, err := portSpeedCode(change.Speed)
	if err != nil {
		return err
	}
	if change.FrameSize < 0 {
		return fmt.Errorf("prosafe: frame size %d is negative", change.FrameSize)
	}
	if change.Description != nil && len(*change.Description) > 64 {
		return fmt.Errorf("prosafe: description is %d bytes, the page allows 64", len(*change.Description))
	}
	if admin == "" && change.Description == nil && speed == "" && trap == "" && change.FrameSize == 0 {
		return errors.New("prosafe: no port change requested")
	}

	page, err := d.Session.Get(ctx, PagePortsWrite)
	if err != nil {
		// Some firmware serves the table only from the read page; its form
		// still posts to the write page.
		if !webui.IsNotFound(err) {
			return err
		}
		page, err = d.Session.Get(ctx, PagePorts)
		if err != nil {
			return err
		}
	}
	form := page.Form(0)
	if form == nil || !form.Has("selectedPorts") || !form.Has("adminMode") {
		return fmt.Errorf("prosafe: %s does not look like a port form (session expired?)", PagePortsWrite)
	}

	values := url.Values{}
	values.Set("unit_no", "1")
	if len(ports) > 1 {
		values.Set("multiple_ports", "1")
	} else {
		values.Set("multiple_ports", "0")
	}
	values.Set("selectedPorts", strings.Join(ports, ";")+";")
	for range ports {
		values.Add("CBox_1", "checkbox")
	}
	if admin != "" {
		values.Set("adminMode", admin)
	}
	if change.Description != nil {
		values.Set("portDesc", *change.Description)
	}
	if speed != "" {
		values.Set("physicalMode", speed)
	}
	if trap != "" {
		values.Set("linkTrap", trap)
	}
	if change.FrameSize > 0 {
		values.Set("frameSize", strconv.Itoa(change.FrameSize))
	}
	values.Set("submt", ApplyValue)

	body := form.Values()
	// The template row always holds a browser-default value (Enable, Auto,
	// Enable) because checking a row copies it into the edit row. Replaying
	// those would silently rewrite columns the caller did not ask about, so
	// only the requested columns are posted.
	for _, col := range []string{"adminMode", "portDesc", "physicalMode", "linkTrap", "frameSize"} {
		body.Del(col)
	}
	for k := range values {
		body.Del(k)
	}
	for k, vs := range values {
		for _, v := range vs {
			body.Add(k, v)
		}
	}
	resp, err := d.Session.Submit(ctx, PagePortsWrite, body)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PagePortsWrite, resp.Body)
	if !d.Verify {
		return quoted
	}
	verr := d.verifyPorts(ctx, ports, change)
	if verr != nil {
		if quoted != nil {
			return fmt.Errorf("%w; %v", quoted, verr)
		}
		return verr
	}
	return nil
}

func (d *Driver) verifyPorts(ctx context.Context, ports []string, change PortChange) error {
	got, err := d.Ports(ctx)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	byPort := map[string]Port{}
	for _, p := range got {
		byPort[strings.ToLower(p.Name)] = p
	}
	admin, _ := switchStateCode(change.Admin, "admin")
	trap, _ := switchStateCode(change.Trap, "link trap")
	speed, _ := portSpeedCode(change.Speed)
	var problems []string
	for _, name := range ports {
		p, ok := byPort[strings.ToLower(name)]
		if !ok {
			problems = append(problems, name+" missing after write")
			continue
		}
		if admin != "" && !strings.EqualFold(p.Admin, admin) {
			problems = append(problems, fmt.Sprintf("%s admin is %q, want %q", name, p.Admin, admin))
		}
		if change.Description != nil && p.Description != *change.Description {
			problems = append(problems, fmt.Sprintf("%s description is %q, want %q", name, p.Description, *change.Description))
		}
		if speed != "" && portSpeedName(p.Speed) != speed {
			problems = append(problems, fmt.Sprintf("%s speed is %q, want %q", name, p.Speed, change.Speed))
		}
		if trap != "" && !strings.EqualFold(p.Trap, trap) {
			problems = append(problems, fmt.Sprintf("%s link trap is %q, want %q", name, p.Trap, trap))
		}
		if change.FrameSize > 0 && atoi(p.FrameSize) != change.FrameSize {
			problems = append(problems, fmt.Sprintf("%s frame size is %q, want %d", name, p.FrameSize, change.FrameSize))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("prosafe: write not confirmed: %s", strings.Join(problems, "; "))
	}
	return nil
}

func switchStateCode(s, what string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case "enable", "enabled", "on":
		return "Enable", nil
	case "disable", "disabled", "off":
		return "Disable", nil
	}
	return "", fmt.Errorf("prosafe: %s %q is not enable or disable", what, s)
}

// portSpeedCode maps a short name to the option value the page posts.
func portSpeedCode(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case "auto":
		return "Auto", nil
	case "10-half", "10h":
		return "MbpsHalfDuplex10", nil
	case "10-full", "10f":
		return "MbpsFullDuplex10", nil
	case "100-half", "100h":
		return "MbpsHalfDuplex100", nil
	case "100-full", "100f":
		return "MbpsFullDuplex100", nil
	case "1000-full", "1000", "1000f":
		return "MbpsFullDuplex1000", nil
	}
	return "", fmt.Errorf("prosafe: speed %q is not auto, 10-half, 10-full, 100-half, 100-full or 1000-full", s)
}

// portSpeedName turns the rendered value back into the option code so a
// read-back comparison does not depend on spacing.
func portSpeedName(s string) string {
	n := normLabel(s)
	switch {
	case n == "auto":
		return "Auto"
	case strings.HasPrefix(n, "10mbpshalfduplex"):
		return "MbpsHalfDuplex10"
	case strings.HasPrefix(n, "10mbpsfullduplex"):
		return "MbpsFullDuplex10"
	case strings.HasPrefix(n, "100mbpshalfduplex"):
		return "MbpsHalfDuplex100"
	case strings.HasPrefix(n, "100mbpsfullduplex"):
		return "MbpsFullDuplex100"
	case strings.HasPrefix(n, "1000mbpsfullduplex"):
		return "MbpsFullDuplex1000"
	}
	return s
}
