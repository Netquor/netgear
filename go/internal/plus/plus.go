// Package plus drives the NETGEAR "Plus" family of unmanaged-plus switches
// through the small web UI they serve from their firmware.
//
// This is a third UI family, unrelated to the ProSAFE page sets:
//
//	ProSAFE 5.4  /base/system/port/port_cfg.html, named fields, submt=0x10
//	ProSAFE 6.3  /portsConfiguration.html, generic grid encoder
//	Plus         /status.htm and friends, *.cgi posts, per-session hash
//
// The details that cost time here:
//
//   - The session cookie (usually GS108SID) can contain characters RFC 6265
//     forbids, so the client replays Set-Cookie verbatim (webui.ManualCookies).
//   - The switch allows one logged-in session. Leaving without /logout.cgi
//     blocks the next client until the session times out.
//   - Every form carries a per-session `hash`; posting without the value the
//     page just rendered is accepted and ignored. Writes always re-read the
//     page for it.
//   - Write failures are HTTP 200 with the message in the hidden `err_msg`
//     field, so every post checks that field instead of the status code.
//   - Port edits are submitted through the template row: the checked rows are
//     named in the body and the new values go in the row's own fields.
package plus

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Netquor/netgear/go/internal/htmlx"
	"github.com/Netquor/netgear/go/internal/webui"
)

// Pages of the Plus web UI, relative to the root.
const (
	PageLogin      = "/login.cgi"
	PageLogout     = "/logout.cgi"
	PageInfo       = "/switch_info.htm"
	PagePorts      = "/status.htm"
	PagePVID       = "/portPVID.htm"
	PageVLANMode   = "/8021qCf.htm"
	PageMembership = "/8021qMembe.htm"
	PagePortBased  = "/portBasedAdvanced.htm"
	PageStats      = "/port_statistics.htm"
	PageCable      = "/cableTester.htm"
	PageMirror     = "/mirror.htm"
	PagePassword   = "/user.htm"
	PageReboot     = "/device_reboot.htm"
	PageBackup     = "/config_data.bin"
)

// CGI endpoints, relative to the root.
const (
	cgiInfo       = "/switch_info.cgi"
	cgiPorts      = "/status.cgi"
	cgiPVID       = "/portPVID.cgi"
	cgiVLANMode   = "/8021qCf.cgi"
	cgiMembership = "/8021qMembe.cgi"
	cgiStats      = "/portStatistics.cgi"
	cgiCable      = "/cableDiagnoses.cgi"
	cgiMirror     = "/mirror.cgi"
	cgiPassword   = "/user.cgi"
	cgiReboot     = "/device_reboot.cgi"
)

// Membership characters in hiddenMem.
const (
	memberNone     = '3'
	memberUntagged = '1'
	memberTagged   = '2'
)

// ErrVLANModeDisabled is returned when an operation needs Advanced 802.1Q
// VLAN mode but the switch is in port-based VLAN mode. The device answers the
// PVID form with "The VLAN type is invalid" in that state, so the driver
// refuses locally instead of posting a doomed form. Enabling 802.1Q erases the
// current VLAN configuration, so it is never done implicitly.
var ErrVLANModeDisabled = errors.New("plus: Advanced 802.1Q VLAN mode is disabled on this switch (enabling it erases the current VLAN configuration)")

// ErrSessionExpired is returned when a page that should carry a form hash does
// not, which is what an expired session renders.
var ErrSessionExpired = errors.New("plus: session expired or page did not carry a form hash")

// Driver is a logged-in Plus switch.
type Driver struct {
	Session *webui.Session
	// Verify rereads a page after a write and reports a mismatch instead of
	// trusting the HTTP 200. It is on by default: the firmware answers a
	// rejected form with 200 and paints the reason into err_msg.
	Verify bool
	// VerifyTimeout bounds the read-back. The switch replies to a write with a
	// "Please wait..." page and applies the change a moment later, so the
	// verification polls instead of reading once.
	VerifyTimeout time.Duration
	// VerifySettle is how long to wait after a write before reading back at
	// all. It is not politeness: the firmware stages the change and a page
	// render that arrives while the staging is still pending discards it, so
	// a read-back at 250ms silently cancels the write it is checking. Measured
	// on a GS108Ev3, a render earlier than about 0.6s loses the change.
	VerifySettle time.Duration
	// Logf, when set, receives one line per write with the encoded form.
	Logf func(string, ...any)
}

// New wraps a session. The session must already be logged in.
func New(s *webui.Session) *Driver {
	return &Driver{
		Session:       s,
		Verify:        true,
		VerifyTimeout: 10 * time.Second,
		VerifySettle:  1500 * time.Millisecond,
	}
}

// await polls check until it reports the change landed. The Plus firmware
// acknowledges a write with a placeholder page before applying it, and a page
// render that arrives too early cancels the pending write outright, so the
// first read-back waits out the settle window.
func (d *Driver) await(ctx context.Context, what string, check func() (bool, error)) error {
	if !d.Verify {
		return nil
	}
	timeout := d.VerifyTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	settle := d.VerifySettle
	if settle <= 0 {
		settle = 1500 * time.Millisecond
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(settle):
	}
	deadline := time.Now().Add(timeout)
	for {
		ok, err := check()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("plus: %s did not change after %s: the switch took the form but kept the old value. This firmware discards a write when another manager session is active, and it discards them all when its session table is full; log out other managers, or reboot the switch to clear the table, then retry",
				what, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// successMessages are the strings the firmware puts in err_msg when a write
// worked. That field carries news, not only failures, so a message is turned
// into an error only when it is not one of these.
var successMessages = []string{
	"password changed",
	"changed successfully",
	"saved successfully",
	"restored successfully",
	"rebooted successfully",
	"execution of command is success",
	"success!",
}

// result turns a CGI response into an error: the Plus firmware reports both
// rejections and confirmations in the same hidden err_msg field.
func result(path, body string) error {
	msg := strings.TrimSpace(hiddenValue(body, "err_msg"))
	if msg == "" {
		return nil
	}
	low := strings.ToLower(msg)
	for _, ok := range successMessages {
		if strings.Contains(low, ok) {
			return nil
		}
	}
	return &webui.Failure{Path: path, Message: msg}
}

// Info is the read-only system identity.
type Info struct {
	Name     string `json:"name,omitempty"`
	Model    string `json:"model,omitempty"`
	Serial   string `json:"serial,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Boot     string `json:"boot,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	DHCP     string `json:"dhcp,omitempty"`
	IP       string `json:"ip,omitempty"`
	Mask     string `json:"subnet_mask,omitempty"`
	Gateway  string `json:"gateway,omitempty"`
}

// Port is one row of the port status table.
type Port struct {
	Name    string `json:"name"`
	Status  string `json:"status,omitempty"`
	Speed   string `json:"speed,omitempty"`
	SpeedID int    `json:"speed_id"`
	Linked  string `json:"linked_speed,omitempty"`
	Flow    string `json:"flow_control,omitempty"`
	FlowID  int    `json:"flow_id"`
}

// Speed and flow control values accepted by status.cgi. They are the option
// values of the template row, not the labels the table shows.
var speedIDs = map[string]int{
	"": 0, "auto": 1, "disable": 2,
	"10m-half": 3, "10m half": 3,
	"10m-full": 4, "10m full": 4,
	"100m-half": 5, "100m half": 5,
	"100m-full": 6, "100m full": 6,
}

var speedNames = map[int]string{
	0: "", 1: "Auto", 2: "Disable", 3: "10M Half", 4: "10M Full",
	5: "100M Half", 6: "100M Full",
}

var flowIDs = map[string]int{"": 0, "enable": 1, "disable": 2}
var flowNames = map[int]string{0: "", 1: "Enable", 2: "Disable"}

// SpeedName and FlowName turn the ids a page carries into the labels it shows.
// The zero value is "not set", which means the form leaves that column alone.
func SpeedName(id int) string { return speedNames[id] }

// FlowName turns a flow control id into its label.
func FlowName(id int) string { return flowNames[id] }

// SpeedID and FlowID accept the words the commands take. They report false for
// an unknown word and for the blank setting, which cannot be posted.
func SpeedID(name string) (int, bool) {
	id, ok := speedIDs[strings.ToLower(strings.TrimSpace(name))]
	return id, ok && id != 0
}

// FlowID is the flow control counterpart to SpeedID.
func FlowID(name string) (int, bool) {
	id, ok := flowIDs[strings.ToLower(strings.TrimSpace(name))]
	return id, ok && id != 0
}

// PortName is the "g3" form of a port number, which is what the pages and the
// commands use everywhere.
func PortName(n int) string { return "g" + strconv.Itoa(n) }

// PVID is one row of the port PVID table.
type PVID struct {
	Port string `json:"port"`
	PVID int    `json:"pvid"`
}

// VLAN is one configured 802.1Q VLAN. The Plus UI has no VLAN names.
type VLAN struct {
	ID int `json:"id"`
}

// MemberState is one port's role in a VLAN.
type MemberState string

const (
	MemberUntagged MemberState = "untagged"
	MemberTagged   MemberState = "tagged"
	MemberNone     MemberState = "none"
)

// Member is one port of a VLAN's membership string.
type Member struct {
	Port  string      `json:"port"`
	State MemberState `json:"state"`
}

// PortStats is one row of the statistics page. The counters are 64-bit and
// rendered as hex in hidden fields.
type PortStats struct {
	Port       string `json:"port"`
	RxBytes    uint64 `json:"rx_bytes"`
	TxBytes    uint64 `json:"tx_bytes"`
	CRCPackets uint64 `json:"crc_error_packets"`
	RxHex      string `json:"rx_hex,omitempty"`
	TxHex      string `json:"tx_hex,omitempty"`
	CRCHex     string `json:"crc_hex,omitempty"`
}

// CableResult is one port of the cable tester result table.
type CableResult struct {
	Port     string `json:"port"`
	Status   string `json:"status,omitempty"`
	Distance string `json:"fault_distance,omitempty"`
}

// Mirror is the port mirroring configuration.
type Mirror struct {
	Enabled     bool     `json:"enabled"`
	Destination string   `json:"destination,omitempty"`
	Sources     []string `json:"sources,omitempty"`
}

// Info reads the switch information page.
func (d *Driver) Info(ctx context.Context) (*Info, error) {
	page, err := d.Session.Get(ctx, PageInfo)
	if err != nil {
		return nil, err
	}
	if err := result(PageInfo, page.Body); err != nil {
		return nil, err
	}
	return ParseInfo(page.Body)
}

// ParseInfo reads the system information page. Labels are matched after
// whitespace normalisation because the firmware is inconsistent about them.
func ParseInfo(body string) (*Info, error) {
	kv := map[string]string{}
	for _, row := range htmlx.Rows(body) {
		if len(row.Cells) != 2 {
			continue
		}
		label := strings.ToLower(strings.Join(strings.Fields(row.Cells[0].Text), " "))
		if label != "" && row.Cells[1].Text != "" {
			if _, seen := kv[label]; !seen {
				kv[label] = strings.TrimSpace(row.Cells[1].Text)
			}
		}
	}
	info := &Info{
		Model:    kv["product name"],
		Serial:   kv["serial number"],
		MAC:      kv["mac address"],
		Boot:     kv["bootloader version"],
		Firmware: kv["firmware version"],
		IP:       kv["ip address"],
		Mask:     kv["subnet mask"],
		Gateway:  kv["gateway address"],
	}
	for _, form := range htmlx.Forms(body) {
		if f := form.Named1("switch_name"); f != nil {
			info.Name = f.Value
		}
		if f := form.Named1("dhcp_mode"); f != nil {
			// The page keeps the real value in a hidden field and mirrors it
			// into the select with JavaScript, so the select alone is not
			// authoritative.
			switch f.Value {
			case "1":
				info.DHCP = "Enable"
			case "0":
				info.DHCP = "Disable"
			}
		} else if f := form.Named1("dhcpmode"); f != nil && info.DHCP == "" {
			info.DHCP = f.SelectedText()
		}
		if f := form.Named1("ip_address"); f != nil {
			info.IP = f.Value
		}
		if f := form.Named1("subnet_mask"); f != nil {
			info.Mask = f.Value
		}
		if f := form.Named1("gateway_address"); f != nil {
			info.Gateway = f.Value
		}
	}
	if info.Model == "" {
		// The login page titles the model, and some builds leave the table
		// cell's product name empty.
		if m := regexp.MustCompile(`(?i)<div class="switchInfo">([^<]+)</div>`).FindStringSubmatch(body); m != nil {
			info.Model = strings.TrimSpace(strings.SplitN(m[1], " - ", 2)[0])
		}
	}
	return info, nil
}

// Ports reads every port row of the status page.
func (d *Driver) Ports(ctx context.Context) ([]Port, error) {
	page, err := d.Session.Get(ctx, PagePorts)
	if err != nil {
		return nil, err
	}
	return parsePorts(page.Body)
}

func parsePorts(body string) ([]Port, error) {
	var out []Port
	for _, row := range htmlx.Rows(body) {
		if len(row.Cells) < 6 {
			continue
		}
		port, ok := rowPort(row)
		if !ok {
			continue
		}
		p := Port{
			Name:   fmt.Sprintf("g%d", port),
			Status: strings.TrimSpace(row.Cells[2].Text),
			Speed:  strings.TrimSpace(row.Cells[3].Text),
			Linked: strings.TrimSpace(row.Cells[4].Text),
			Flow:   strings.TrimSpace(row.Cells[5].Text),
		}
		p.SpeedID = speedID(p.Speed)
		p.FlowID = flowID(p.Flow)
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("plus: port status table not found")
	}
	sort.Slice(out, func(i, j int) bool { return portIndex(out[i].Name) < portIndex(out[j].Name) })
	return out, nil
}

// rowPort returns the port number from the row's checkbox (`port7`).
func rowPort(row htmlx.Row) (int, bool) {
	for _, f := range row.Cells[0].Fields {
		if name, ok := strings.CutPrefix(f.Name, "port"); ok {
			if n, err := strconv.Atoi(name); err == nil && n > 0 {
				return n, true
			}
		}
	}
	return 0, false
}

func speedID(label string) int {
	low := strings.ToLower(strings.TrimSpace(label))
	if id, ok := speedIDs[low]; ok {
		return id
	}
	switch low {
	case "10m half", "10m-half":
		return 3
	case "10m full", "10m-full":
		return 4
	case "100m half", "100m-half":
		return 5
	case "100m full", "100m-full":
		return 6
	}
	return 0
}

func flowID(label string) int {
	if id, ok := flowIDs[strings.ToLower(strings.TrimSpace(label))]; ok {
		return id
	}
	return 0
}

// PortChange is one speed/flow change. Empty fields leave the current value
// alone, and the current value is read from the first selected port, exactly
// as the page's template row does.
type PortChange struct {
	// Speed is "auto", "disable", "10m-half", "10m-full", "100m-half" or
	// "100m-full".
	Speed string
	// Flow is "enable" or "disable".
	Flow string
}

// SetPorts applies one change to a batch of ports and, when Verify is set,
// reads the status page back.
func (d *Driver) SetPorts(ctx context.Context, ports []string, change PortChange) error {
	nums, err := ParsePorts(ports)
	if err != nil {
		return err
	}
	if change.Speed == "" && change.Flow == "" {
		return errors.New("plus: port change names neither speed nor flow control")
	}
	current, err := d.Ports(ctx)
	if err != nil {
		return err
	}
	byNum := map[int]Port{}
	for _, p := range current {
		byNum[portIndex(p.Name)] = p
	}
	first, ok := byNum[nums[0]]
	if !ok {
		return fmt.Errorf("plus: port g%d not present on this switch", nums[0])
	}
	speed, flow := first.SpeedID, first.FlowID
	if change.Speed != "" {
		id, ok := speedIDs[strings.ToLower(strings.TrimSpace(change.Speed))]
		if !ok || id == 0 {
			return fmt.Errorf("plus: unknown speed %q", change.Speed)
		}
		speed = id
	}
	if change.Flow != "" {
		id, ok := flowIDs[strings.ToLower(strings.TrimSpace(change.Flow))]
		if !ok || id == 0 {
			return fmt.Errorf("plus: unknown flow control %q", change.Flow)
		}
		flow = id
	}
	values := url.Values{}
	for _, n := range nums {
		values.Set(fmt.Sprintf("port%d", n), "checked")
	}
	values.Set("SPEED", strconv.Itoa(speed))
	values.Set("FLOW_CONTROL", strconv.Itoa(flow))
	if _, err := d.write(ctx, PagePorts, cgiPorts, values); err != nil {
		return err
	}
	return d.await(ctx, "port settings", func() (bool, error) {
		after, err := d.Ports(ctx)
		if err != nil {
			return false, err
		}
		want := map[int]Port{}
		for _, n := range nums {
			want[n] = Port{SpeedID: speed, FlowID: flow}
		}
		seen := map[int]bool{}
		for _, p := range after {
			n := portIndex(p.Name)
			exp, ok := want[n]
			if !ok {
				continue
			}
			if change.Speed != "" && p.SpeedID != exp.SpeedID {
				return false, nil
			}
			if change.Flow != "" && p.FlowID != exp.FlowID {
				return false, nil
			}
			seen[n] = true
		}
		return len(seen) == len(want), nil
	})
}

// PVIDs reads the port PVID table.
func (d *Driver) PVIDs(ctx context.Context) ([]PVID, error) {
	page, err := d.Session.Get(ctx, PagePVID)
	if err != nil {
		return nil, err
	}
	return parsePVIDs(page.Body)
}

func parsePVIDs(body string) ([]PVID, error) {
	var out []PVID
	for _, row := range htmlx.Rows(body) {
		if len(row.Cells) < 3 {
			continue
		}
		n, ok := rowPort(row)
		if !ok {
			continue
		}
		vid, err := strconv.Atoi(strings.TrimSpace(row.Cells[2].Text))
		if err != nil {
			continue
		}
		out = append(out, PVID{Port: fmt.Sprintf("g%d", n), PVID: vid})
	}
	if len(out) == 0 {
		return nil, errors.New("plus: PVID table not found")
	}
	sort.Slice(out, func(i, j int) bool { return portIndex(out[i].Port) < portIndex(out[j].Port) })
	return out, nil
}

// SetPVID changes the PVID of a batch of ports. Advanced 802.1Q VLAN mode must
// be enabled; in port-based mode the firmware rejects the form with "The VLAN
// type is invalid", so the driver reports that up front.
func (d *Driver) SetPVID(ctx context.Context, ports []string, vid int) error {
	if vid < 1 || vid > 4094 {
		return fmt.Errorf("plus: PVID %d outside 1..4094", vid)
	}
	nums, err := ParsePorts(ports)
	if err != nil {
		return err
	}
	on, err := d.VLANMode(ctx)
	if err != nil {
		return err
	}
	if !on {
		return ErrVLANModeDisabled
	}
	values := url.Values{"pvid": {strconv.Itoa(vid)}}
	for _, n := range nums {
		values.Set(fmt.Sprintf("port%d", n), "checked")
	}
	if _, err := d.write(ctx, PagePVID, cgiPVID, values); err != nil {
		return err
	}
	return d.await(ctx, "port PVID", func() (bool, error) {
		after, err := d.PVIDs(ctx)
		if err != nil {
			return false, err
		}
		seen := map[int]bool{}
		for _, p := range after {
			for _, n := range nums {
				if portIndex(p.Port) == n {
					if p.PVID != vid {
						return false, nil
					}
					seen[n] = true
				}
			}
		}
		return len(seen) == len(nums), nil
	})
}

// VLANMode reports whether Advanced 802.1Q VLAN mode is enabled.
// VLANModeName reports how VLANs are configured. The mode page is a single
// Enable/Disable radio: disabled means port-based groups, which the switch
// keeps on a different page than the 802.1Q table.
func (d *Driver) VLANModeName(ctx context.Context) (string, error) {
	enabled, err := d.VLANMode(ctx)
	if err != nil {
		return "", err
	}
	if enabled {
		return "802.1Q", nil
	}
	return "port-based", nil
}

func (d *Driver) VLANMode(ctx context.Context) (bool, error) {
	page, err := d.Session.Get(ctx, PageVLANMode)
	if err != nil {
		return false, err
	}
	return ParseVLANMode(page.Body), nil
}

// ParseVLANMode reads the checked status radio of 8021qCf.htm.
func ParseVLANMode(body string) bool {
	for _, form := range htmlx.Forms(body) {
		for _, name := range []string{"status"} {
			for _, f := range form.Named(name) {
				if f.Type == "radio" && f.Checked {
					return strings.EqualFold(f.Value, "Enable")
				}
			}
		}
	}
	return false
}

// SetVLANMode enables or disables Advanced 802.1Q VLAN mode. Both directions
// erase the VLAN table on this firmware, so the caller is expected to have
// confirmed the change.
func (d *Driver) SetVLANMode(ctx context.Context, enable bool) error {
	want := "Disable"
	if enable {
		want = "Enable"
	}
	values := url.Values{"status": {want}}
	if _, err := d.write(ctx, PageVLANMode, cgiVLANMode, values); err != nil {
		return err
	}
	return d.await(ctx, "802.1Q VLAN mode", func() (bool, error) {
		got, err := d.VLANMode(ctx)
		if err != nil {
			return false, err
		}
		return got == enable, nil
	})
}

// VLANs lists the configured VLAN IDs. The membership page carries the VLAN
// selector and is readable in both VLAN modes; the advanced page only draws
// its table once 802.1Q is enabled.
func (d *Driver) VLANs(ctx context.Context) ([]VLAN, error) {
	page, err := d.Session.Get(ctx, PageMembership)
	if err != nil {
		return nil, err
	}
	return ParseVLANs(page.Body), nil
}

// ParseVLANs reads the VLAN_ID option list.
func ParseVLANs(body string) []VLAN {
	out := []VLAN{}
	for _, form := range htmlx.Forms(body) {
		f := form.Named1("VLAN_ID")
		if f == nil {
			continue
		}
		seen := map[int]bool{}
		for _, opt := range f.Options {
			id, err := strconv.Atoi(strings.TrimSpace(opt.Value))
			if err != nil || id < 1 || id > 4094 || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, VLAN{ID: id})
		}
		break
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PortBasedGroups reads the port-based VLAN groups.
//
// This is what a mode change destroys, so the shell names it before flipping
// the switch to 802.1Q. The page carries one digit per port in hiddenMem: the
// group number, with 0 meaning "no group".
func (d *Driver) PortBasedGroups(ctx context.Context) ([][]string, error) {
	page, err := d.Session.Get(ctx, PagePortBased)
	if err != nil {
		return nil, err
	}
	if err := result(PagePortBased, page.Body); err != nil {
		return nil, err
	}
	return ParsePortBasedGroups(page.Body), nil
}

// ParsePortBasedGroups splits hiddenMem into groups, in group-number order.
func ParsePortBasedGroups(body string) [][]string {
	mem := strings.TrimSpace(hiddenValue(body, "hiddenMem"))
	if mem == "" {
		return nil
	}
	byGroup := map[byte][]string{}
	for i := 0; i < len(mem); i++ {
		digit := mem[i]
		if digit < '1' || digit > '9' {
			continue
		}
		byGroup[digit] = append(byGroup[digit], PortName(i+1))
	}
	keys := make([]byte, 0, len(byGroup))
	for k := range byGroup {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([][]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, byGroup[k])
	}
	return out
}

// AddVLAN creates one 802.1Q VLAN. The switch must already be in Advanced
// 802.1Q mode.
func (d *Driver) AddVLAN(ctx context.Context, id int) error {
	if id < 2 || id > 4094 {
		return fmt.Errorf("plus: VLAN id %d outside 2..4094", id)
	}
	on, err := d.VLANMode(ctx)
	if err != nil {
		return err
	}
	if !on {
		return ErrVLANModeDisabled
	}
	values := url.Values{
		"status":     {"Enable"},
		"ADD_VLANID": {strconv.Itoa(id)},
		"ACTION":     {"Add"},
	}
	if _, err := d.write(ctx, PageVLANMode, cgiVLANMode, values); err != nil {
		return err
	}
	return d.await(ctx, fmt.Sprintf("VLAN %d", id), func() (bool, error) {
		after, err := d.VLANs(ctx)
		if err != nil {
			return false, err
		}
		for _, v := range after {
			if v.ID == id {
				return true, nil
			}
		}
		return false, nil
	})
}

// CreateVLAN adds a VLAN and sets its membership. The UI cannot do both in one
// form, so this is a create followed by one membership write; a caller that
// already has the membership gets the VLAN in its final shape without a second
// read where the ports are all "none".
func (d *Driver) CreateVLAN(ctx context.Context, id int, tagged, untagged []int) error {
	if err := d.AddVLAN(ctx, id); err != nil {
		return err
	}
	if len(tagged) == 0 && len(untagged) == 0 {
		return nil
	}
	changes := make([]MemberChange, 0, len(tagged)+len(untagged))
	for _, p := range untagged {
		changes = append(changes, MemberChange{Port: PortName(p), State: MemberUntagged})
	}
	for _, p := range tagged {
		changes = append(changes, MemberChange{Port: PortName(p), State: MemberTagged})
	}
	return d.SetMembers(ctx, id, changes)
}

// DeleteVLAN removes one 802.1Q VLAN.
func (d *Driver) DeleteVLAN(ctx context.Context, id int) error {
	page, err := d.Session.Get(ctx, PageVLANMode)
	if err != nil {
		return err
	}
	checkbox := vlanCheckbox(page.Body, id)
	if checkbox == "" {
		return fmt.Errorf("plus: VLAN %d is not configured", id)
	}
	values := url.Values{
		"status": {"Enable"},
		checkbox: {strconv.Itoa(id)},
		"ACTION": {"Delete"},
	}
	if _, err := d.write(ctx, PageVLANMode, cgiVLANMode, values); err != nil {
		return err
	}
	return d.await(ctx, fmt.Sprintf("removal of VLAN %d", id), func() (bool, error) {
		after, err := d.VLANs(ctx)
		if err != nil {
			return false, err
		}
		for _, v := range after {
			if v.ID == id {
				return false, nil
			}
		}
		return true, nil
	})
}

var vlanCheckRe = regexp.MustCompile(`(?i)name=["']?(vlanck\d+)["']?[^>]*value=["']?(\d+)`)

func vlanCheckbox(body string, id int) string {
	for _, m := range vlanCheckRe.FindAllStringSubmatch(body, -1) {
		if n, err := strconv.Atoi(m[2]); err == nil && n == id {
			return m[1]
		}
	}
	return ""
}

// Members reads one VLAN's membership string.
//
// The VLAN selector is a form post, not a query parameter: a plain GET always
// renders the first VLAN. Posting the VLAN_ID returns the page with that VLAN's
// hiddenMem, which is the read.
func (d *Driver) Members(ctx context.Context, vlan int) ([]Member, error) {
	body, _, err := d.selectVLAN(ctx, vlan)
	if err != nil {
		return nil, err
	}
	return parseMembership(body)
}

// selectVLAN posts the VLAN selector and returns the rendered page with that
// VLAN's membership string and the hash the selection response carried.
func (d *Driver) selectVLAN(ctx context.Context, vlan int) (body, hash string, err error) {
	page, err := d.Session.Get(ctx, PageMembership)
	if err != nil {
		return "", "", err
	}
	values := url.Values{
		"VLAN_ID":   {strconv.Itoa(vlan)},
		"hiddenMem": {hiddenValue(page.Body, "hiddenMem")},
	}
	if v := hiddenValue(page.Body, "VLAN_ID_HD"); v != "" {
		values.Set("VLAN_ID_HD", v)
	}
	h := hiddenValue(page.Body, "hash")
	if h == "" {
		return "", "", ErrSessionExpired
	}
	values.Set("hash", h)
	resp, err := d.Session.Submit(ctx, cgiMembership, values)
	if err != nil {
		return "", "", err
	}
	if err := result(cgiMembership, resp.Body); err != nil {
		return "", "", err
	}
	return resp.Body, hiddenValue(resp.Body, "hash"), nil
}

// postAndBody is write without the error-page check being lost, for callers
// that need the rendered page rather than a confirmation.
func (d *Driver) postAndBody(ctx context.Context, page, cgi string, values url.Values) (string, error) {
	pageObj, err := d.Session.Get(ctx, page)
	if err != nil {
		return "", err
	}
	hash := hiddenValue(pageObj.Body, "hash")
	if hash == "" {
		return "", ErrSessionExpired
	}
	values.Set("hash", hash)
	if d.Logf != nil {
		d.Logf("plus: POST %s %s", cgi, values.Encode())
	}
	resp, err := d.Session.Submit(ctx, cgi, values)
	if err != nil {
		return "", err
	}
	if err := result(cgi, resp.Body); err != nil {
		return "", err
	}
	return resp.Body, nil
}

func parseMembership(body string) ([]Member, error) {
	mem := hiddenValue(body, "hiddenMem")
	if mem == "" {
		return nil, errors.New("plus: VLAN membership string not found")
	}
	out := make([]Member, 0, len(mem))
	for i, c := range mem {
		state := MemberNone
		switch c {
		case memberUntagged:
			state = MemberUntagged
		case memberTagged:
			state = MemberTagged
		}
		out = append(out, Member{Port: fmt.Sprintf("g%d", i+1), State: state})
	}
	return out, nil
}

// MemberChange sets one port's role in one VLAN.
type MemberChange struct {
	Port  string
	State MemberState
}

// encodeMembership applies changes to the membership the page rendered.
// Starting from "none" for every port would silently remove ports the caller
// did not mention, which is not what the UI does.
func encodeMembership(current []Member, changes []MemberChange) (string, error) {
	if len(current) == 0 {
		return "", errors.New("plus: no ports on this switch")
	}
	mem := make([]byte, len(current))
	for i, m := range current {
		switch m.State {
		case MemberUntagged:
			mem[i] = memberUntagged
		case MemberTagged:
			mem[i] = memberTagged
		default:
			mem[i] = memberNone
		}
	}
	for _, ch := range changes {
		p := portIndex(ch.Port)
		if p < 1 || p > len(mem) {
			return "", fmt.Errorf("plus: port %q outside 1..%d", ch.Port, len(mem))
		}
		switch ch.State {
		case MemberUntagged:
			mem[p-1] = memberUntagged
		case MemberTagged:
			mem[p-1] = memberTagged
		case MemberNone:
			mem[p-1] = memberNone
		default:
			return "", fmt.Errorf("plus: unknown membership %q", ch.State)
		}
	}
	return string(mem), nil
}

// SetMembers changes port membership in one VLAN. The firmware needs two
// posts: selecting the VLAN (which returns its current membership) and then
// applying the new string. Skipping the selection makes the second post apply
// to whichever VLAN the page rendered first.
func (d *Driver) SetMembers(ctx context.Context, vlan int, changes []MemberChange) error {
	current, err := d.Members(ctx, vlan)
	if err != nil {
		return err
	}
	mem, err := encodeMembership(current, changes)
	if err != nil {
		return err
	}
	// Select the VLAN first, then apply with the hash that selection returned.
	_, hash, err := d.selectVLAN(ctx, vlan)
	if err != nil {
		return err
	}
	if hash == "" {
		return ErrSessionExpired
	}
	resp, err := d.Session.Submit(ctx, cgiMembership, url.Values{
		"VLAN_ID":   {strconv.Itoa(vlan)},
		"hiddenMem": {mem},
		"hash":      {hash},
	})
	if err != nil {
		return err
	}
	if err := result(cgiMembership, resp.Body); err != nil {
		return err
	}
	return d.await(ctx, "VLAN membership", func() (bool, error) {
		after, err := d.Members(ctx, vlan)
		if err != nil {
			return false, err
		}
		want := map[string]MemberState{}
		for _, ch := range changes {
			want[ch.Port] = ch.State
		}
		seen := map[string]bool{}
		for _, m := range after {
			if w, ok := want[m.Port]; ok {
				if m.State != w {
					return false, nil
				}
				seen[m.Port] = true
			}
		}
		return len(seen) == len(want), nil
	})
}

// Stats reads the counters of every port.
func (d *Driver) Stats(ctx context.Context) ([]PortStats, error) {
	page, err := d.Session.Get(ctx, PageStats)
	if err != nil {
		return nil, err
	}
	return ParseStats(page.Body)
}

var statsPortRe = regexp.MustCompile(`(?is)<td[^>]*>(\d+)</td>`)
var statsFieldRe = regexp.MustCompile(`(?i)name=['"]?(rxPkt|txpkt|crcPkt)['"]?[^>]*value=['"]?([0-9A-Fa-f]+)`)

// ParseStats reads the per-port counter rows. The values are 8-byte hex and
// the page's JavaScript converts them with parseInt('0x'+value). The rows are
// not closed with </tr>, so each block runs to the next row marker.
func ParseStats(body string) ([]PortStats, error) {
	var out []PortStats
	parts := strings.Split(body, `<tr class="portID"`)
	for _, part := range parts[1:] {
		if i := strings.Index(part, `<tr class="portID"`); i >= 0 {
			part = part[:i]
		}
		if i := strings.Index(part, `</table>`); i >= 0 {
			part = part[:i]
		}
		pm := statsPortRe.FindStringSubmatch(part)
		if pm == nil {
			continue
		}
		n, err := strconv.Atoi(pm[1])
		if err != nil || n <= 0 {
			continue
		}
		ps := PortStats{Port: fmt.Sprintf("g%d", n)}
		for _, fm := range statsFieldRe.FindAllStringSubmatch(part, -1) {
			v, err := strconv.ParseUint(fm[2], 16, 64)
			if err != nil {
				continue
			}
			switch strings.ToLower(fm[1]) {
			case "rxpkt":
				ps.RxBytes, ps.RxHex = v, fm[2]
			case "txpkt":
				ps.TxBytes, ps.TxHex = v, fm[2]
			case "crcpkt":
				ps.CRCPackets, ps.CRCHex = v, fm[2]
			}
		}
		out = append(out, ps)
	}
	if len(out) == 0 {
		return nil, errors.New("plus: statistics table not found")
	}
	sort.Slice(out, func(i, j int) bool { return portIndex(out[i].Port) < portIndex(out[j].Port) })
	return out, nil
}

// ClearStats zeroes the counters.
func (d *Driver) ClearStats(ctx context.Context) error {
	_, err := d.write(ctx, PageStats, cgiStats, url.Values{"clearCounters": {"1"}})
	return err
}

// CableTest runs the cable diagnostic on the given ports. The firmware
// answers with the same page carrying the results; an empty list tests every
// port, which is what the UI's Test Selected Port button does when all rows
// are checked.
func (d *Driver) CableTest(ctx context.Context, ports []string) ([]CableResult, error) {
	nums, err := ParsePorts(ports)
	if err != nil {
		return nil, err
	}
	if len(nums) == 0 {
		all, err := d.Ports(ctx)
		if err != nil {
			return nil, err
		}
		for i := range all {
			nums = append(nums, i+1)
		}
	}
	values := url.Values{}
	for _, n := range nums {
		values.Set(fmt.Sprintf("port%d", n), "checked")
	}
	page, err := d.postAndBody(ctx, PageCable, cgiCable, values)
	if err != nil {
		return nil, err
	}
	return ParseCable(page)
}

// ParseCable reads the cable tester result rows. The page is the form plus a
// table of Port / Test Results / Cable Fault Distance.
func ParseCable(body string) ([]CableResult, error) {
	var out []CableResult
	for _, row := range htmlx.Rows(body) {
		if len(row.Cells) < 4 {
			continue
		}
		n, ok := rowPort(row)
		if !ok {
			continue
		}
		out = append(out, CableResult{
			Port:     fmt.Sprintf("g%d", n),
			Status:   strings.TrimSpace(row.Cells[2].Text),
			Distance: strings.TrimSpace(row.Cells[3].Text),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("plus: cable test table not found")
	}
	sort.Slice(out, func(i, j int) bool { return portIndex(out[i].Port) < portIndex(out[j].Port) })
	return out, nil
}

// MirrorConfig reads the port mirroring page.
func (d *Driver) MirrorConfig(ctx context.Context) (*Mirror, error) {
	page, err := d.Session.Get(ctx, PageMirror)
	if err != nil {
		return nil, err
	}
	return ParseMirror(page.Body)
}

// ParseMirror reads mirroring, the destination port and the source string.
func ParseMirror(body string) (*Mirror, error) {
	m := &Mirror{}
	mem := hiddenValue(body, "hiddenMem")
	for i, c := range mem {
		if c == '1' {
			m.Sources = append(m.Sources, fmt.Sprintf("g%d", i+1))
		}
	}
	for _, form := range htmlx.Forms(body) {
		if f := form.Named1("mirroring"); f != nil {
			// 0 = Enable, 1 = Disable.
			m.Enabled = f.SelectedValue() == "0"
		}
		if f := form.Named1("select"); f != nil {
			if v := f.SelectedValue(); v != "0" && v != "" {
				m.Destination = "g" + v
			}
		}
	}
	return m, nil
}

// SetMirror writes the mirroring configuration. Sources replace the current
// set rather than being added to it.
func (d *Driver) SetMirror(ctx context.Context, m Mirror) error {
	ports, err := d.Ports(ctx)
	if err != nil {
		return err
	}
	mem := []byte(strings.Repeat("0", len(ports)))
	for _, name := range m.Sources {
		n := portIndex(name)
		if n < 1 || n > len(mem) {
			return fmt.Errorf("plus: source %q outside 1..%d", name, len(mem))
		}
		mem[n-1] = '1'
	}
	// Mirroring can be turned off without naming a destination; the page then
	// keeps the select at 0.
	destN := 0
	if strings.TrimSpace(m.Destination) != "" {
		dest := strings.TrimPrefix(strings.TrimSpace(m.Destination), "g")
		n, err := strconv.Atoi(dest)
		if err != nil || n < 1 || n > len(mem) {
			return fmt.Errorf("plus: destination %q outside 1..%d", m.Destination, len(mem))
		}
		destN = n
	}
	status := "1"
	if m.Enabled {
		status = "0"
	}
	values := url.Values{
		"mirroring": {status},
		"select":    {strconv.Itoa(destN)},
		"hiddenMem": {string(mem)},
	}
	if _, err := d.write(ctx, PageMirror, cgiMirror, values); err != nil {
		return err
	}
	return d.await(ctx, "port mirroring", func() (bool, error) {
		after, err := d.MirrorConfig(ctx)
		if err != nil {
			return false, err
		}
		if after.Enabled != m.Enabled {
			return false, nil
		}
		if destN != 0 && strings.TrimPrefix(after.Destination, "g") != strconv.Itoa(destN) {
			return false, nil
		}
		return true, nil
	})
}

// ChangePassword sets a new admin password. The caller is responsible for
// proving the new credential works and for rolling it back.
func (d *Driver) ChangePassword(ctx context.Context, old, new string) error {
	if new == "" || len(new) > 20 {
		return errors.New("plus: password must be 1..20 characters")
	}
	values := url.Values{
		"oldPassword":   {old},
		"newPassword":   {new},
		"reNewPassword": {new},
	}
	_, err := d.write(ctx, PagePassword, cgiPassword, values)
	return err
}

// Reboot restarts the switch. The connection usually drops before a reply
// arrives, which is success rather than a failure.
func (d *Driver) Reboot(ctx context.Context) error {
	page, err := d.Session.Get(ctx, PageReboot)
	if err != nil {
		return err
	}
	hash := hiddenValue(page.Body, "hash")
	if hash == "" {
		return ErrSessionExpired
	}
	_, err = d.Session.Submit(ctx, cgiReboot, url.Values{"CBox": {"on"}, "hash": {hash}})
	if err != nil && ctx.Err() == nil && !isConnDrop(err) {
		return err
	}
	return nil
}

// WaitReady polls the login page until the switch answers again.
func (d *Driver) WaitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := d.Session.Get(ctx, PageLogin); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("plus: switch did not answer within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// KeepAlive makes one cheap request, which resets the switch's idle timer.
// Several builds have no getstatus.cgi at all and answer an unknown path by
// closing the connection, so the root page is the reliable choice.
func (d *Driver) KeepAlive(ctx context.Context) error {
	if _, err := d.Session.Get(ctx, "/"); err == nil {
		return nil
	}
	_, err := d.Session.Get(ctx, PageInfo)
	return err
}

// Logout ends the session. The switch permits one, so this matters.
func (d *Driver) Logout(ctx context.Context) error {
	return d.Session.Logout(ctx, PageLogout)
}

// write fetches a page for its hash and posts the form, then turns a rendered
// err_msg into an error. It returns the response page.
//
// Every hidden input on the page is copied into the post, because this firmware
// checks for them: `ADD_VLANID` alone is ignored, but the same post with the
// page's empty `hiddVlan` field creates the VLAN. A browser submits the whole
// form, so the driver does the same and lets the caller's values win.
func (d *Driver) write(ctx context.Context, page, cgi string, values url.Values) (*webui.Page, error) {
	pageObj, err := d.Session.Get(ctx, page)
	if err != nil {
		return nil, err
	}
	form := hiddenFields(pageObj.Body)
	if form.Get("hash") == "" {
		return nil, ErrSessionExpired
	}
	for k, vals := range values {
		form.Del(k)
		for _, v := range vals {
			form.Add(k, v)
		}
	}
	if d.Logf != nil {
		d.Logf("plus: POST %s %s", cgi, form.Encode())
	}
	resp, err := d.Session.Submit(ctx, cgi, form)
	if err != nil {
		return nil, err
	}
	if err := result(cgi, resp.Body); err != nil {
		return nil, err
	}
	return resp, nil
}

// hiddenFields collects the hidden inputs of a page in submission order. A
// later input of the same name wins, which matches what a form does.
func hiddenFields(body string) url.Values {
	out := url.Values{}
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		kind, _ := t.Attr("type")
		if !strings.EqualFold(kind, "hidden") {
			continue
		}
		name, _ := t.Attr("name")
		if name == "" {
			continue
		}
		value, _ := t.Attr("value")
		out.Set(name, htmlx.Clean(value))
	}
	return out
}

// hiddenValue returns the value of the first named hidden input.
func hiddenValue(body, name string) string {
	for _, form := range htmlx.Forms(body) {
		if f := form.Named1(name); f != nil {
			return f.Value
		}
	}
	// Some pages put the hidden fields outside the form element.
	for _, t := range htmlx.Tokens(body) {
		if t.Kind != htmlx.StartTag || t.Name != "input" {
			continue
		}
		if n, _ := t.Attr("name"); strings.EqualFold(n, name) {
			v, _ := t.Attr("value")
			return htmlx.Clean(v)
		}
	}
	return ""
}

// ParsePorts turns "g1", "1", "1-4" and "g1-g4" into port numbers.
func ParsePorts(args []string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	add := func(n int) error {
		if n < 1 || n > 4094 {
			return fmt.Errorf("plus: port %d outside 1..4094", n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
		return nil
	}
	for _, arg := range args {
		spec := strings.TrimSpace(arg)
		if spec == "" {
			continue
		}
		if strings.Contains(spec, "-") {
			lo, hi, ok := strings.Cut(spec, "-")
			a, err1 := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(lo), "g"))
			b, err2 := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(hi), "g"))
			if !ok || err1 != nil || err2 != nil || a > b {
				return nil, fmt.Errorf("plus: bad port range %q", arg)
			}
			for n := a; n <= b; n++ {
				if err := add(n); err != nil {
					return nil, err
				}
			}
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(spec, "g"))
		if err != nil {
			return nil, fmt.Errorf("plus: bad port %q", arg)
		}
		if err := add(n); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, errors.New("plus: no ports selected")
	}
	return out, nil
}

// portIndex turns "g7" or "7" into 7.
func portIndex(name string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(name), "g"))
	return n
}

func isConnDrop(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "eof") ||
		strings.Contains(msg, "connection refused")
}
