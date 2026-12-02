package prosafe

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Netquor/netgear/go/internal/webui"
)

// PoEChange is a batch change to the PoE port table. Empty fields and a zero
// limit leave that column alone, which is what the page's blank template row
// does before a row is checked.
type PoEChange struct {
	// Admin is "enable" or "disable".
	Admin string
	// Priority is "high", "medium" or "low".
	Priority string
	// Detection is "legacy", "2point", "4point", "2point-legacy" or
	// "4point-legacy".
	Detection string
	// LimitType is "class", "user" or "none".
	LimitType string
	// LimitmW is the user power limit in milliwatts, for LimitType "user".
	LimitmW int
}

// PoECycleOptions controls a power cycle.
type PoECycleOptions struct {
	// Wait is how long the port stays off. Default 5s.
	Wait time.Duration
	// Force allows cycling a port that is currently delivering power. Off by
	// default because that reboots whatever is plugged into it.
	Force bool
}

// PoECyclePort is one port's result from a cycle.
type PoECyclePort struct {
	Port       string  `json:"port"`
	PriorAdmin string  `json:"prior_admin"`
	FinalAdmin string  `json:"final_admin"`
	Status     string  `json:"status,omitempty"`
	PowerW     float64 `json:"power_watts"`
}

// SetPoE applies one change to a batch of PoE ports and, when Verify is set,
// reads the table back.
//
// The page submits the same envelope as the PVID table: the checked rows become
// `selectedPorts=g1;g2;`, `multiple_ports` says whether more than one row is
// checked, and Apply writes 0x10 into `submt`. Columns left at their blank
// template value are not changed.
func (d *Driver) SetPoE(ctx context.Context, ports []string, change PoEChange) error {
	ports, err := normalizePorts(ports)
	if err != nil {
		return err
	}
	admin, err := poeAdminCode(change.Admin)
	if err != nil {
		return err
	}
	priority, err := poePriorityCode(change.Priority)
	if err != nil {
		return err
	}
	detection, err := poeDetectionCode(change.Detection)
	if err != nil {
		return err
	}
	limitType, err := poeLimitTypeCode(change.LimitType)
	if err != nil {
		return err
	}
	if change.LimitmW < 0 {
		return fmt.Errorf("prosafe: PoE limit %d mW is negative", change.LimitmW)
	}
	if change.LimitmW > 0 && limitType == "" {
		return errors.New("prosafe: a power limit needs --limit-type user")
	}
	if admin == "" && priority == "" && detection == "" && limitType == "" && change.LimitmW == 0 {
		return errors.New("prosafe: no PoE change requested")
	}

	page, err := d.Session.Get(ctx, PagePoEPorts)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("selectedPorts") || !form.Has("poeAdminMode") {
		return fmt.Errorf("prosafe: %s does not look like a PoE form (session expired?)", PagePoEPorts)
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
		values.Set("poeAdminMode", admin)
	}
	if priority != "" {
		values.Set("poePriority", priority)
	}
	if detection != "" {
		values.Set("poeDetectionMode", detection)
	}
	if limitType != "" {
		values.Set("poePowerLimitType", limitType)
	}
	if change.LimitmW > 0 {
		values.Set("poePowerLimit", strconv.Itoa(change.LimitmW))
	}
	values.Set("submt", ApplyValue)

	body := form.Values()
	for k := range values {
		body.Del(k)
	}
	for k, vs := range values {
		for _, v := range vs {
			body.Add(k, v)
		}
	}
	resp, err := d.Session.Submit(ctx, PagePoEPorts, body)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PagePoEPorts, resp.Body)
	if !d.Verify {
		return quoted
	}
	verr := d.verifyPoE(ctx, ports, change)
	if verr != nil {
		if quoted != nil {
			return fmt.Errorf("%w; %v", quoted, verr)
		}
		return verr
	}
	return nil
}

// SetPoETraps turns the global PoE trap pair on or off.
func (d *Driver) SetPoETraps(ctx context.Context, state string) error {
	code := strings.Title(strings.ToLower(strings.TrimSpace(state)))
	if code != "Enable" && code != "Disable" {
		return fmt.Errorf("prosafe: PoE traps state %q is not enable or disable", state)
	}
	page, err := d.Session.Get(ctx, PagePoEStatus)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("poeTraps") {
		return fmt.Errorf("prosafe: %s does not look like a PoE form (session expired?)", PagePoEStatus)
	}
	values := url.Values{}
	values.Set("poeTraps", code)
	values.Set("submt", ApplyValue)
	body := form.Values()
	for k := range values {
		body.Del(k)
	}
	for k, vs := range values {
		for _, v := range vs {
			body.Add(k, v)
		}
	}
	resp, err := d.Session.Submit(ctx, PagePoEStatus, body)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PagePoEStatus, resp.Body)
	if !d.Verify {
		return quoted
	}
	status, err := d.Session.Get(ctx, PagePoEStatus)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	if got := ParsePoEStatus(status.Body).Traps; !strings.EqualFold(got, code) {
		if quoted != nil {
			return fmt.Errorf("%w; PoE traps are %q, want %q", quoted, got, code)
		}
		return fmt.Errorf("prosafe: write not confirmed: PoE traps are %q, want %q", got, code)
	}
	return nil
}

// CyclePoE powers a port off, waits, and powers it back on, restoring each
// port's previous admin state. Ports that are administratively disabled are
// refused; ports that are delivering power need Force, because the cycle
// reboots whatever is attached.
func (d *Driver) CyclePoE(ctx context.Context, ports []string, opt PoECycleOptions) ([]PoECyclePort, error) {
	ports, err := normalizePorts(ports)
	if err != nil {
		return nil, err
	}
	wait := opt.Wait
	if wait <= 0 {
		wait = 5 * time.Second
	}

	before, err := d.PoE(ctx)
	if err != nil {
		return nil, err
	}
	byPort := map[string]PoEPort{}
	for _, p := range before.Ports {
		byPort[strings.ToLower(p.Port)] = p
	}
	var (
		out        []PoECyclePort
		delivering []string
		disabled   []string
	)
	for _, name := range ports {
		p, ok := byPort[strings.ToLower(name)]
		if !ok {
			return nil, fmt.Errorf("prosafe: port %s has no PoE row", name)
		}
		if !strings.EqualFold(p.Admin, "Enable") {
			disabled = append(disabled, name)
			continue
		}
		if p.PowerW > 0 || strings.Contains(strings.ToLower(p.Status), "delivering") {
			delivering = append(delivering, fmt.Sprintf("%s (%.2f W, %s)", name, p.PowerW, p.Status))
		}
		out = append(out, PoECyclePort{Port: name, PriorAdmin: p.Admin})
	}
	if len(disabled) > 0 {
		return nil, fmt.Errorf("prosafe: PoE is administratively disabled on %s; enable it before cycling",
			strings.Join(disabled, ", "))
	}
	if len(delivering) > 0 && !opt.Force {
		return nil, fmt.Errorf("prosafe: %s is delivering power; cycling reboots the attached device, pass --force to do it",
			strings.Join(delivering, ", "))
	}
	if len(out) == 0 {
		return nil, ErrNoPorts
	}

	if err := d.SetPoE(ctx, ports, PoEChange{Admin: "disable"}); err != nil {
		return nil, fmt.Errorf("prosafe: power off: %w", err)
	}
	if err := sleepCtx(ctx, wait); err != nil {
		// Best effort: never leave the batch off because the caller gave up.
		_ = d.SetPoE(context.WithoutCancel(ctx), ports, PoEChange{Admin: "enable"})
		return nil, err
	}
	if err := d.SetPoE(ctx, ports, PoEChange{Admin: "enable"}); err != nil {
		return nil, fmt.Errorf("prosafe: power on: %w", err)
	}

	after, err := d.PoE(ctx)
	if err != nil {
		return nil, fmt.Errorf("prosafe: cycle unconfirmed: %w", err)
	}
	afterByPort := map[string]PoEPort{}
	for _, p := range after.Ports {
		afterByPort[strings.ToLower(p.Port)] = p
	}
	for i := range out {
		if p, ok := afterByPort[strings.ToLower(out[i].Port)]; ok {
			out[i].FinalAdmin = p.Admin
			out[i].Status = p.Status
			out[i].PowerW = p.PowerW
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (d *Driver) verifyPoE(ctx context.Context, ports []string, change PoEChange) error {
	got, err := d.PoE(ctx)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	byPort := map[string]PoEPort{}
	for _, p := range got.Ports {
		byPort[strings.ToLower(p.Port)] = p
	}
	admin, _ := poeAdminCode(change.Admin)
	priority, _ := poePriorityCode(change.Priority)
	detection, _ := poeDetectionCode(change.Detection)
	limitType, _ := poeLimitTypeCode(change.LimitType)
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
		if priority != "" && poePriorityName(p.Priority) != priority {
			problems = append(problems, fmt.Sprintf("%s priority is %q, want %q", name, p.Priority, change.Priority))
		}
		if detection != "" && poeDetectionName(p.Detection) != detection {
			problems = append(problems, fmt.Sprintf("%s detection is %q, want %q", name, p.Detection, change.Detection))
		}
		if limitType != "" && !strings.EqualFold(p.LimitType, limitType) {
			problems = append(problems, fmt.Sprintf("%s limit type is %q, want %q", name, p.LimitType, limitType))
		}
		if change.LimitmW > 0 && p.LimitmW != change.LimitmW {
			problems = append(problems, fmt.Sprintf("%s limit is %d mW, want %d", name, p.LimitmW, change.LimitmW))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("prosafe: write not confirmed: %s", strings.Join(problems, "; "))
	}
	return nil
}

func poeAdminCode(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case "enable", "enabled", "on":
		return "Enable", nil
	case "disable", "disabled", "off":
		return "Disable", nil
	}
	return "", fmt.Errorf("prosafe: PoE admin %q is not enable or disable", s)
}

func poePriorityCode(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case "high":
		return "High", nil
	case "medium", "med":
		return "Med", nil
	case "low":
		return "Low", nil
	}
	return "", fmt.Errorf("prosafe: PoE priority %q is not high, medium or low", s)
}

func poePriorityName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "High"
	case "medium", "med":
		return "Med"
	case "low":
		return "Low"
	}
	return s
}

// poeDetectionCode maps a friendly name to the option value the page posts.
func poeDetectionCode(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case "legacy", "legacy only":
		return "LegacyOnly", nil
	case "2point", "802.3af 2point only":
		return "IEEEOnly_2Point", nil
	case "4point", "802.3af 4point only":
		return "IEEEOnly_4Point", nil
	case "2point-legacy", "802.3af 2point and legacy":
		return "Both_2Point", nil
	case "4point-legacy", "802.3af 4point and legacy":
		return "Both_4Point", nil
	}
	return "", fmt.Errorf("prosafe: PoE detection %q is not legacy, 2point, 4point, 2point-legacy or 4point-legacy", s)
}

func poeDetectionName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "legacy only":
		return "LegacyOnly"
	case "802.3af 2point only":
		return "IEEEOnly_2Point"
	case "802.3af 4point only":
		return "IEEEOnly_4Point"
	case "802.3af 2point and legacy":
		return "Both_2Point"
	case "802.3af 4point and legacy":
		return "Both_4Point"
	}
	return s
}

func poeLimitTypeCode(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case "class":
		return "Class", nil
	case "user":
		return "User", nil
	case "none":
		return "None", nil
	}
	return "", fmt.Errorf("prosafe: PoE limit type %q is not class, user or none", s)
}
