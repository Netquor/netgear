// Package prosafe drives the ProSAFE family of NETGEAR smart switches through
// their web interface.
//
// The firmware has no API. Every page is server-rendered HTML and every change
// is the page's own form posted back with one extra field set: the Apply button
// writes 0x10 into `submt`. A post without it is accepted with HTTP 200 and
// changes nothing, which is the single most expensive thing to discover by
// trial, so the write helpers always set it.
//
// Two page sets exist in this family and they are not interchangeable:
//
//	5.4.x  /base/system/port/port_cfg.html, named form fields
//	6.3.x  /portsConfiguration.html, a generic grid form encoder
//
// This package implements the 5.4.x set. The 6.3.x set gets its own driver,
// because sharing one would mean guessing which half applies on which model.
package prosafe

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Netquor/netgear/go/internal/htmlx"
	"github.com/Netquor/netgear/go/internal/webui"
)

// Pages of the 5.4.x web UI, relative to the switch's root.
const (
	PageInfo            = "/base/system/management/sysInfo.html"
	PagePorts           = "/base/system/port/port_cfg.html"
	PagePVID            = "/switching/dot1q/qnp_port_cfg.html"
	PagePVIDWrite       = "/switching/dot1q/qnp_port_cfg_rw.html"
	PageVLANs           = "/switching/dot1q/vlan_cfg.html"
	PageMembership      = "/switching/dot1q/vlan_port_cfg.html"
	PageMembershipWrite = "/switching/dot1q/vlan_port_cfg_rw.html"
	PageSave            = "/base/system/save_changes.html"
)

// ApplyValue is what the Apply button puts in the `submt` field.
const ApplyValue = "16"

// ErrNoPorts is returned when a batch names no usable port.
var ErrNoPorts = errors.New("prosafe: no ports selected")

// Driver is a logged-in 5.4.x switch.
type Driver struct {
	Session *webui.Session
	// Verify rereads a page after a write and reports a mismatch instead of
	// trusting the HTTP 200. It is on by default: a successful POST does not
	// mean the device changed anything.
	Verify bool
}

// New wraps a session. The session must already be logged in.
func New(s *webui.Session) *Driver { return &Driver{Session: s, Verify: true} }

// Info is the read-only system identity.
type Info struct {
	Name        string `json:"name,omitempty"`
	Location    string `json:"location,omitempty"`
	Contact     string `json:"contact,omitempty"`
	Model       string `json:"model,omitempty"`
	Boot        string `json:"boot,omitempty"`
	Firmware    string `json:"firmware,omitempty"`
	Serial      string `json:"serial,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	MAC         string `json:"mac,omitempty"`
	DateTime    string `json:"date_time,omitempty"`
	Uptime      string `json:"uptime,omitempty"`
}

// Port is one row of the port configuration table.
type Port struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"type,omitempty"`
	Admin       string `json:"admin,omitempty"`
	Speed       string `json:"speed,omitempty"`
	Physical    string `json:"physical,omitempty"`
	Link        string `json:"link,omitempty"`
	Trap        string `json:"link_trap,omitempty"`
	FrameSize   string `json:"frame_size,omitempty"`
	MAC         string `json:"mac,omitempty"`
}

// PVID is one row of the port PVID table.
type PVID struct {
	Port       string `json:"port"`
	Configured int    `json:"configured"`
	Current    int    `json:"current"`
	Admit      string `json:"admit,omitempty"`
	Filtering  string `json:"filtering,omitempty"`
	Priority   int    `json:"priority"`
}

// VLAN is one configured VLAN.
type VLAN struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// Info reads the system information page.
func (d *Driver) Info(ctx context.Context) (*Info, error) {
	page, err := d.Session.Get(ctx, PageInfo)
	if err != nil {
		return nil, err
	}
	if err := webui.Quoted(PageInfo, page.Body); err != nil {
		return nil, err
	}
	return ParseInfo(page), nil
}

// ParseInfo reads the system information page. Both UI families draw it the
// same way, so the 6.3 driver reuses this rather than keeping a second copy.
func ParseInfo(page *webui.Page) *Info {
	info := &Info{}
	rows := htmlx.Rows(page.Body)
	kv := map[string]string{}
	for i, row := range rows {
		if len(row.Cells) == 2 {
			label := normLabel(row.Cells[0].Text)
			if label != "" {
				if _, ok := kv[label]; !ok {
					kv[label] = row.Cells[1].Text
				}
			}
		}
		// A header row of "Model Name | Boot Version | Software Version"
		// followed by the value row is how the version block is drawn.
		if len(row.Cells) >= 3 && normLabel(row.Cells[0].Text) == "modelname" && i+1 < len(rows) {
			next := rows[i+1]
			for j, cell := range row.Cells {
				if j >= len(next.Cells) {
					break
				}
				key := normLabel(cell.Text)
				val := next.Cells[j].Text
				if key != "" && val != "" {
					kv[key] = val
				}
			}
		}
	}
	info.Name = kv["systemname"]
	info.Location = kv["systemlocation"]
	info.Contact = kv["systemcontact"]
	info.Serial = kv["serialnumber"]
	info.SysObjectID = kv["systemobjectid"]
	info.MAC = kv["basemacaddress"]
	info.DateTime = kv["datetime"]
	info.Uptime = kv["systemuptime"]
	info.Model = strings.TrimSpace(kv["modelname"])
	info.Boot = kv["bootversion"]
	info.Firmware = kv["softwareversion"]
	if info.Model == "" {
		info.Model = kv["model"]
	}
	if info.Firmware == "" {
		info.Firmware = kv["firmwareversion"]
	}
	// The editable fields are inputs, and they are authoritative when the
	// table rendering has been stripped down by a firmware variant.
	for _, f := range page.Forms {
		if v := f.Named1("sysName"); v != nil {
			info.Name = v.Value
		}
		if v := f.Named1("sysLocation"); v != nil {
			info.Location = v.Value
		}
		if v := f.Named1("sysContact"); v != nil {
			info.Contact = v.Value
		}
	}
	// 6.3.x renders the model cell as "GS716Tv3 ProSafe 16-port Gigabit
	// Ethernet Smart Switch, 6.3.1.19, B1.0.0.4"; the model is the first word.
	if strings.Contains(info.Model, ",") {
		info.Model = strings.TrimSpace(strings.SplitN(info.Model, ",", 2)[0])
		if i := strings.IndexByte(info.Model, ' '); i > 0 {
			info.Model = info.Model[:i]
		}
	}
	return info
}

// Ports reads every port row.
func (d *Driver) Ports(ctx context.Context) ([]Port, error) {
	page, err := d.Session.Get(ctx, PagePorts)
	if err != nil {
		return nil, err
	}
	return parsePorts(page.Body)
}

// PVIDs reads every port's VLAN settings.
//
// Some firmware serves only the read/write page under this name: a GS108Tv2 on
// 5.4.2.30 answers 404 for qnp_port_cfg.html and 200 for qnp_port_cfg_rw.html,
// which carries the same table (the write form's template row is the editor).
func (d *Driver) PVIDs(ctx context.Context) ([]PVID, error) {
	page, err := d.Session.Get(ctx, PagePVID)
	if err != nil {
		if !webui.IsNotFound(err) {
			return nil, err
		}
		page, err = d.Session.Get(ctx, PagePVIDWrite)
		if err != nil {
			return nil, err
		}
	}
	return parsePVIDs(page.Body)
}

// VLANs reads the configured VLAN table.
func (d *Driver) VLANs(ctx context.Context) ([]VLAN, error) {
	page, err := d.Session.Get(ctx, PageVLANs)
	if err != nil {
		return nil, err
	}
	return parseVLANs(page.Body)
}

// PVIDChange is a batch change to the ports' VLAN settings. Zero values mean
// "leave as it is", which is what the page's blank template row does.
type PVIDChange struct {
	// Native sets the port VLAN ID (1..4093).
	Native int
	// Admit is "all" or "vlan"; empty leaves it alone.
	Admit string
	// Filtering is "Enable", "Disable" or empty.
	Filtering string
	// Priority is 0..7. Nil keeps each port's current priority, because the
	// firmware rejects a batch whose template row has no priority at all.
	Priority *int
}

// SetPVID applies one change to a batch of ports and, when Verify is set,
// reads the page back and confirms every port moved.
//
// The switch's own JavaScript builds the same payload: the checked rows become
// `selectedPorts=g1;g2;`, `multiple_ports` becomes the count, the edit row
// carries the new values, and Apply sets `submt=0x10`.
func (d *Driver) SetPVID(ctx context.Context, ports []string, change PVIDChange) error {
	ports, err := normalizePorts(ports)
	if err != nil {
		return err
	}
	if change.Native < 0 || change.Native > 4093 {
		return fmt.Errorf("prosafe: VLAN %d is outside 1..4093", change.Native)
	}
	if change.Admit != "" && change.Admit != "all" && change.Admit != "vlan" {
		return fmt.Errorf("prosafe: admit %q is not \"all\" or \"vlan\"", change.Admit)
	}
	if change.Priority != nil && (*change.Priority < 0 || *change.Priority > 7) {
		return fmt.Errorf("prosafe: priority %d is outside 0..7", *change.Priority)
	}

	page, err := d.Session.Get(ctx, PagePVIDWrite)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("selectedPorts") || !form.Has("pvid") {
		return fmt.Errorf("prosafe: %s does not look like a PVID form (session expired?)", PagePVIDWrite)
	}

	values := url.Values{}
	values.Set("unit_no", "1")
	values.Set("multiple_ports", strconv.Itoa(len(ports)))
	values.Set("java_port", "")
	values.Set("inputBox_interface1", ports[0])
	values.Set("inputBox_interface2", "")
	values.Set("selectedPorts", strings.Join(ports, ";")+";")
	// One checked row per port, exactly as the page's table would submit.
	for range ports {
		values.Add("CBox_1", "checkbox")
	}
	if change.Native > 0 {
		values.Set("pvid", strconv.Itoa(change.Native))
	}
	if change.Admit != "" {
		values.Set("ftype", change.Admit)
	}
	if change.Filtering != "" {
		values.Set("filter", change.Filtering)
	}
	priority := 0
	if change.Priority != nil {
		priority = *change.Priority
	} else {
		// Priority has no blank option: the page's template row always holds
		// a number, because checking a row copies that row's values into it.
		// Posting an empty value is rejected with "Port Priority format is
		// invalid" even though the rest of the batch is applied. Keep the
		// batch's current priority instead of inventing one.
		priority = currentPriority(page.Body, ports[0])
	}
	values.Set("priority", strconv.Itoa(priority))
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
	resp, err := d.Session.Submit(ctx, PagePVIDWrite, body)
	if err != nil {
		return err
	}
	quoted := webui.Quoted(PagePVIDWrite, resp.Body)
	if !d.Verify {
		return quoted
	}
	// The page's own complaint is not the last word: a batch that leaves a
	// column blank is applied and then rejected for that column, and a write
	// can land while the page still renders an old message. The read-back is
	// what settles whether the requested state was reached.
	verr := d.verifyPVIDs(ctx, ports, change)
	if verr != nil {
		if quoted != nil {
			return fmt.Errorf("%w; %v", quoted, verr)
		}
		return verr
	}
	return nil
}

// currentPriority returns a port's priority from a rendered PVID page, or 0
// when the page does not list it.
func currentPriority(body, port string) int {
	rows, err := parsePVIDs(body)
	if err != nil {
		return 0
	}
	for _, p := range rows {
		if strings.EqualFold(p.Port, port) {
			return p.Priority
		}
	}
	return 0
}

func (d *Driver) verifyPVIDs(ctx context.Context, ports []string, change PVIDChange) error {
	got, err := d.PVIDs(ctx)
	if err != nil {
		return fmt.Errorf("prosafe: write unconfirmed: %w", err)
	}
	byPort := map[string]PVID{}
	for _, p := range got {
		byPort[strings.ToLower(p.Port)] = p
	}
	var problems []string
	for _, name := range ports {
		p, ok := byPort[strings.ToLower(name)]
		if !ok {
			problems = append(problems, name+" missing after write")
			continue
		}
		if change.Native > 0 && p.Current != change.Native {
			problems = append(problems, fmt.Sprintf("%s current PVID is %d, want %d", name, p.Current, change.Native))
		}
		if change.Admit != "" && admitCode(p.Admit) != change.Admit {
			problems = append(problems, fmt.Sprintf("%s admit is %q, want %q", name, p.Admit, admitName(change.Admit)))
		}
		if change.Filtering != "" && !strings.EqualFold(p.Filtering, change.Filtering) {
			problems = append(problems, fmt.Sprintf("%s filtering is %q, want %q", name, p.Filtering, change.Filtering))
		}
		if change.Priority != nil && p.Priority != *change.Priority {
			problems = append(problems, fmt.Sprintf("%s priority is %d, want %d", name, p.Priority, *change.Priority))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("prosafe: write not confirmed: %s", strings.Join(problems, "; "))
	}
	return nil
}

// Save writes the running configuration to NVRAM. It is a separate step from
// every other change, exactly as it is in the UI.
func (d *Driver) Save(ctx context.Context) error {
	page, err := d.Session.Get(ctx, PageSave)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil {
		return fmt.Errorf("prosafe: %s has no form", PageSave)
	}
	values := url.Values{}
	values.Set("SaveChanges", "checkbox")
	values.Set("submt", ApplyValue)
	body := form.Values()
	for k := range values {
		body.Del(k)
	}
	for k, vs := range values {
		body.Del(k)
		for _, v := range vs {
			body.Add(k, v)
		}
	}
	resp, err := d.Session.Submit(ctx, PageSave, body)
	if err != nil {
		return err
	}
	return webui.Quoted(PageSave, resp.Body)
}

// --- parsing --------------------------------------------------------------

var portName = regexp.MustCompile(`^[a-zA-Z]{1,3}\d+$`)

// macAddr matches the colon-separated form the UI renders.
var macAddr = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)

func parsePorts(body string) ([]Port, error) {
	rows := htmlx.Rows(body)
	col, header := columns(rows, "port", "adminmode")
	if header < 0 {
		return nil, errors.New("prosafe: port table not found")
	}
	var out []Port
	for _, row := range rows[header+1:] {
		if len(row.Cells) <= col["port"] {
			continue
		}
		name := row.Cells[col["port"]].Text
		if !portName.MatchString(name) {
			continue
		}
		p := Port{Name: name}
		p.Description = at(row, col, "description")
		p.Kind = at(row, col, "porttype")
		p.Admin = at(row, col, "adminmode")
		p.Speed = at(row, col, "portspeed")
		p.Physical = at(row, col, "physicalstatus")
		p.Link = at(row, col, "linkstatus")
		p.Trap = at(row, col, "linktrap")
		// The firmware's header spans two rows: "Maximum" covers "Frame
		// Size", and the last columns (frame size, MAC, LACP, LAG) have no
		// header cell at all. Fall back to the offsets that follow Link Trap.
		p.FrameSize = at(row, col, "maximumframesize")
		if p.FrameSize == "" {
			p.FrameSize = at(row, col, "framesize")
		}
		p.MAC = at(row, col, "macaddress")
		if i, ok := lookup(col, "linktrap"); ok {
			if p.FrameSize == "" {
				p.FrameSize = cellAt(row, i+1)
			}
			if p.MAC == "" {
				p.MAC = cellAt(row, i+2)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func parsePVIDs(body string) ([]PVID, error) {
	rows := htmlx.Rows(body)
	col, header := columns(rows, "interface", "pvidconfigured")
	if header < 0 {
		col, header = columns(rows, "interface", "currentpvid")
	}
	if header < 0 {
		return nil, errors.New("prosafe: PVID table not found")
	}
	var out []PVID
	for _, row := range rows[header+1:] {
		if len(row.Cells) <= col["interface"] {
			continue
		}
		name := row.Cells[col["interface"]].Text
		if !portName.MatchString(name) {
			continue
		}
		out = append(out, PVID{
			Port:       name,
			Configured: atoi(at(row, col, "pvidconfigured")),
			Current:    atoi(at(row, col, "currentpvid")),
			Admit:      at(row, col, "acceptableframetypes"),
			Filtering:  at(row, col, "ingressfiltering"),
			Priority:   atoi(at(row, col, "portpriority")),
		})
	}
	return out, nil
}

// parseVLANs reads the grid form page. Its rows are inputs named
// "<unit>.<slot>.<page>.vlanId", so the identity lives in the field name, not
// in the cell text.
func parseVLANs(body string) ([]VLAN, error) {
	ids := map[string]int{}
	names := map[string]string{}
	types := map[string]string{}
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		name, _ := t.Attr("name")
		val, _ := t.Attr("value")
		dot := strings.LastIndexByte(name, '.')
		if dot < 0 {
			continue
		}
		prefix, field := name[:dot+1], name[dot+1:]
		switch field {
		case "vlanId":
			ids[prefix] = atoi(val)
		case "vlanName":
			names[prefix] = htmlx.Clean(val)
		case "vlanType":
			types[prefix] = htmlx.Clean(val)
		}
	}
	out := make([]VLAN, 0, len(ids))
	for prefix, id := range ids {
		out = append(out, VLAN{ID: id, Name: names[prefix], Type: types[prefix]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) == 0 {
		return nil, errors.New("prosafe: no VLAN rows found")
	}
	return out, nil
}

// columns finds the header row that contains every wanted label and returns
// wanted -> cell index, plus the row's position.
//
// Matching is by prefix because the firmware decorates its headers: the PVID
// column is labelled "PVID Configured  (1 to 4093)" and the priority column
// "Port Priority  (0 to 7)", and the decoration changes between releases.
func columns(rows []htmlx.Row, wanted ...string) (map[string]int, int) {
	for i, row := range rows {
		type label struct {
			text string
			idx  int
		}
		labels := make([]label, 0, len(row.Cells))
		for j, cell := range row.Cells {
			if text := normLabel(cell.Text); text != "" {
				labels = append(labels, label{text, j})
			}
		}
		col := map[string]int{}
		for _, l := range labels {
			if _, ok := col[l.text]; !ok {
				col[l.text] = l.idx
			}
		}
		// Add a short alias for every decorated header the caller asked for,
		// so the rest of the code can use plain names.
		for _, w := range wanted {
			if _, ok := col[w]; ok {
				continue
			}
			for _, l := range labels {
				if strings.HasPrefix(l.text, w) {
					col[w] = l.idx
					break
				}
			}
		}
		ok := true
		for _, w := range wanted {
			if _, found := col[w]; !found {
				ok = false
				break
			}
		}
		if ok {
			return col, i
		}
	}
	return nil, -1
}

func cellAt(row htmlx.Row, i int) string {
	if i < 0 || i >= len(row.Cells) {
		return ""
	}
	return row.Cells[i].Text
}

func at(row htmlx.Row, col map[string]int, label string) string {
	i, ok := lookup(col, label)
	if !ok || i >= len(row.Cells) {
		return ""
	}
	return row.Cells[i].Text
}

// lookup finds a column by name, accepting the firmware's decorated spelling
// ("Port Priority  (0 to 7)" for "portpriority"). When several headers share a
// prefix the leftmost wins, which keeps "port" from meaning "porttype".
func lookup(col map[string]int, label string) (int, bool) {
	if i, ok := col[label]; ok {
		return i, true
	}
	best := -1
	for name, i := range col {
		if strings.HasPrefix(name, label) && (best < 0 || i < best) {
			best = i
		}
	}
	return best, best >= 0
}

// normLabel lowercases a label and drops everything that is not a letter or
// digit, so "PVID Configured  (1 to 4093)" and "pvid_configured" meet.
func normLabel(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func admitName(code string) string {
	if code == "vlan" {
		return "VLAN Only"
	}
	return "Admit All"
}

func admitCode(text string) string {
	if strings.Contains(strings.ToLower(text), "vlan") {
		return "vlan"
	}
	return "all"
}

// normalizePorts validates a port batch and removes duplicates while keeping
// the order the user gave, because the switch echoes selectedPorts in order.
func normalizePorts(ports []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, p := range ports {
		name := strings.ToLower(strings.TrimSpace(p))
		if name == "" {
			continue
		}
		if !portName.MatchString(name) {
			return nil, fmt.Errorf("prosafe: %q is not a port name like g1", p)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, ErrNoPorts
	}
	return out, nil
}

// ParsePortList expands a command-line port argument: names, comma-separated
// runs, or inclusive ranges like g1-g4.
func ParsePortList(args []string) ([]string, error) {
	var out []string
	for _, arg := range args {
		for _, part := range strings.Split(arg, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if a, b, ok := strings.Cut(part, "-"); ok {
				lo, err := portNumber(a)
				if err != nil {
					return nil, err
				}
				hi, err := portNumber(b)
				if err != nil {
					return nil, err
				}
				if lo > hi {
					lo, hi = hi, lo
				}
				prefix := strings.TrimRight(a, "0123456789")
				for n := lo; n <= hi; n++ {
					out = append(out, prefix+strconv.Itoa(n))
				}
				continue
			}
			out = append(out, part)
		}
	}
	return normalizePorts(out)
}

func portNumber(s string) (int, error) {
	s = strings.TrimSpace(s)
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == len(s) || !portName.MatchString(s) {
		return 0, fmt.Errorf("prosafe: %q is not a port name like g1", s)
	}
	return atoi(s[i:]), nil
}
