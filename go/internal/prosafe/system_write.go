package prosafe

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Netquor/netgear/go/internal/webui"
)

// PageInfoWrite is the form target behind the system page. On some firmware
// it does not answer GET; the form action still accepts a post.
const PageInfoWrite = "/base/system/management/sysInfo_rw.html"

// InfoChange is a change to the three editable identity fields. A nil pointer
// leaves the field alone; a pointer to "" clears it.
type InfoChange struct {
	Name     *string
	Location *string
	Contact  *string
}

// SetInfo writes the system identity and reads the page back.
func (d *Driver) SetInfo(ctx context.Context, change InfoChange) error {
	if change.Name == nil && change.Location == nil && change.Contact == nil {
		return errors.New("prosafe: no system change requested")
	}
	for label, v := range map[string]*string{"name": change.Name, "location": change.Location, "contact": change.Contact} {
		if v != nil && len(*v) > 31 {
			return fmt.Errorf("prosafe: %s is %d bytes, the page allows 31", label, len(*v))
		}
	}

	page, err := d.Session.Get(ctx, PageInfo)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("sysName") {
		return fmt.Errorf("prosafe: %s does not look like the system form (session expired?)", PageInfo)
	}
	values := form.Values()
	if change.Name != nil {
		values.Set("sysName", *change.Name)
	}
	if change.Location != nil {
		values.Set("sysLocation", *change.Location)
	}
	if change.Contact != nil {
		values.Set("sysContact", *change.Contact)
	}
	values.Set("submt", ApplyValue)

	resp, err := d.Session.Submit(ctx, PageInfoWrite, values)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PageInfoWrite, resp.Body)
	if !d.Verify {
		return quoted
	}
	info, err := d.Info(ctx)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	var problems []string
	if change.Name != nil && info.Name != *change.Name {
		problems = append(problems, fmt.Sprintf("name is %q, want %q", info.Name, *change.Name))
	}
	if change.Location != nil && info.Location != *change.Location {
		problems = append(problems, fmt.Sprintf("location is %q, want %q", info.Location, *change.Location))
	}
	if change.Contact != nil && info.Contact != *change.Contact {
		problems = append(problems, fmt.Sprintf("contact is %q, want %q", info.Contact, *change.Contact))
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		verr := fmt.Errorf("prosafe: write not confirmed: %s", strings.Join(problems, "; "))
		if quoted != nil {
			return fmt.Errorf("%w; %v", quoted, verr)
		}
		return verr
	}
	return nil
}
