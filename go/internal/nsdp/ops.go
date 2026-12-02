package nsdp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
)

// VLAN modes reported by TypeVLANSupport.
const (
	VLANNone      = 0 // no VLAN support
	VLANPortBased = 1 // port-based, no 802.1Q
	VLANIDBased   = 2
	VLAN8021Q     = 3
	VLAN8021QExt  = 4
)

// VLANModeName turns a TypeVLANSupport value into the words the web UI uses.
func VLANModeName(mode uint8) string {
	switch mode {
	case VLANPortBased:
		return "Port-based"
	case VLANIDBased:
		return "ID-based"
	case VLAN8021Q:
		return "802.1Q"
	case VLAN8021QExt:
		return "802.1Q extended"
	case VLANNone:
		return "None"
	}
	return fmt.Sprintf("unknown (%d)", mode)
}

// Info is the identity and IP configuration of a switch.
type Info struct {
	Model     string `json:"model,omitempty"`
	Name      string `json:"name,omitempty"`
	Location  string `json:"location,omitempty"`
	Serial    string `json:"serial,omitempty"`
	MAC       string `json:"mac,omitempty"`
	Firmware  string `json:"firmware,omitempty"`
	Firmware2 string `json:"firmware_slot2,omitempty"`
	IP        string `json:"ip,omitempty"`
	Mask      string `json:"subnet_mask,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	DHCP      string `json:"dhcp,omitempty"`
	Ports     int    `json:"ports,omitempty"`
	VLANMode  string `json:"vlan_mode,omitempty"`
}

// Port is one row of the link-status table.
type Port struct {
	Number    int    `json:"number"`
	Link      bool   `json:"link"`
	SpeedCode int    `json:"speed_code"`
	Speed     string `json:"speed,omitempty"`
	Duplex    string `json:"duplex,omitempty"`
}

// Stats is one port's traffic counters. NSDP sends six 64-bit counters per
// port; the fifth and sixth are broadcast/multicast packet counts and CRC
// errors, which is why the middle counter is named Packets here.
type Stats struct {
	Port      int    `json:"port"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	Packets   uint64 `json:"packets"`
	Broadcast uint64 `json:"broadcast_packets"`
	Multicast uint64 `json:"multicast_packets"`
	CRCErrors uint64 `json:"crc_error_packets"`
}

// VLAN is one 802.1Q VLAN row. Untagged and Tagged list port numbers.
type VLAN struct {
	ID       int   `json:"id"`
	Tagged   []int `json:"tagged,omitempty"`
	Untagged []int `json:"untagged,omitempty"`
}

// PVID is one port's untagged VLAN id.
type PVID struct {
	Port int `json:"port"`
	PVID int `json:"pvid"`
}

// Mirror is the port mirroring configuration.
type Mirror struct {
	Enabled     bool  `json:"enabled"`
	Destination int   `json:"destination,omitempty"`
	Sources     []int `json:"sources,omitempty"`
}

// read asks for several types at once. A firmware that rejects the batch
// because one type is unknown (result 3) gets asked type by type instead, so
// that one missing field cannot hide the rest.
func (c *Client) read(ctx context.Context, types ...uint16) (*Message, error) {
	msg, err := c.Read(ctx, types...)
	if err == nil {
		return msg, nil
	}
	var f *Failure
	if !errors.As(err, &f) || f.Code != 3 || len(types) == 1 {
		return nil, err
	}
	merged := &Message{Operation: opReadReply}
	for _, t := range types {
		one, oneErr := c.Read(ctx, t)
		if oneErr != nil {
			continue
		}
		merged.TLVs = append(merged.TLVs, one.TLVs...)
	}
	if len(merged.TLVs) == 0 {
		return nil, err
	}
	return merged, nil
}

// Info reads the identity, IP configuration, port count and VLAN mode.
func (c *Client) Info(ctx context.Context) (*Info, error) {
	msg, err := c.read(ctx,
		TypeDeviceModel, TypeDeviceName, TypeDeviceLocation, TypeDeviceMAC,
		TypeDeviceIP, TypeDeviceNetmask, TypeRouterIP, TypeDHCPMode,
		TypeFWVersionSlot1, TypeFWVersionSlot2, TypeNextFWSlot,
		TypePortCount, TypeVLANSupport, TypeSerialNumber,
	)
	if err != nil {
		return nil, err
	}
	info := &Info{
		Model:    msg.String(TypeDeviceModel),
		Name:     msg.String(TypeDeviceName),
		Location: msg.String(TypeDeviceLocation),
		Serial:   msg.String(TypeSerialNumber),
		Firmware: msg.ActiveFirmware(),
		IP:       msg.IP(TypeDeviceIP).String(),
		Mask:     msg.IP(TypeDeviceNetmask).String(),
		Gateway:  msg.IP(TypeRouterIP).String(),
		VLANMode: "",
	}
	if mac := msg.MAC(TypeDeviceMAC); mac != nil {
		info.MAC = mac.String()
	}
	if v := msg.String(TypeFWVersionSlot1); v != "" && v != info.Firmware {
		info.Firmware2 = v
	}
	if v := msg.String(TypeFWVersionSlot2); v != "" && v != info.Firmware {
		info.Firmware2 = v
	}
	if slot1, slot2 := msg.String(TypeFWVersionSlot1), msg.String(TypeFWVersionSlot2); info.Firmware == slot1 && slot2 != "" {
		info.Firmware2 = slot2
	}
	switch v, ok := msg.Raw(TypeDHCPMode); {
	case ok && len(v) == 1:
		if v[0] == 1 {
			info.DHCP = "Enable"
		} else {
			info.DHCP = "Disable"
		}
	case ok && len(v) >= 2 && binary.BigEndian.Uint16(v) == 1:
		info.DHCP = "Enable"
	case ok && len(v) >= 2:
		info.DHCP = "Disable"
	}
	if v, ok := msg.Raw(TypePortCount); ok && len(v) > 0 {
		info.Ports = int(uint16(v[0]))
		if len(v) >= 2 {
			info.Ports = int(binary.BigEndian.Uint16(v))
		}
	}
	if v, ok := msg.Uint8(TypeVLANSupport); ok {
		info.VLANMode = VLANModeName(v)
	}
	if info.IP == "<nil>" {
		info.IP = ""
	}
	if info.Mask == "<nil>" {
		info.Mask = ""
	}
	if info.Gateway == "<nil>" {
		info.Gateway = ""
	}
	return info, nil
}

// PortCount returns the number of front-panel ports the switch reports.
func (c *Client) PortCount(ctx context.Context) (int, error) {
	msg, err := c.Read(ctx, TypePortCount)
	if err != nil {
		return 0, err
	}
	v, ok := msg.Raw(TypePortCount)
	if !ok || len(v) == 0 {
		return 0, errors.New("nsdp: switch did not report a port count")
	}
	if len(v) >= 2 {
		return int(binary.BigEndian.Uint16(v)), nil
	}
	return int(v[0]), nil
}

// Link status codes. The switch sends one of these per port.
var portSpeeds = map[int]struct {
	speed  string
	duplex string
}{
	1: {"10M", "half"},
	2: {"10M", "full"},
	3: {"100M", "half"},
	4: {"100M", "full"},
	5: {"1G", "full"},
	6: {"2.5G", "full"},
	7: {"5G", "full"},
	8: {"10G", "full"},
}

// Ports reads the link table.
func (c *Client) Ports(ctx context.Context) ([]Port, error) {
	msg, err := c.Read(ctx, TypePortStatus)
	if err != nil {
		return nil, err
	}
	var out []Port
	for _, v := range msg.All(TypePortStatus) {
		if len(v) < 2 {
			continue
		}
		p := Port{Number: int(v[0]), SpeedCode: int(v[1])}
		if s, ok := portSpeeds[p.SpeedCode]; ok {
			p.Link = true
			p.Speed = s.speed
			p.Duplex = s.duplex
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("nsdp: switch returned no port status rows")
	}
	return out, nil
}

// Stats reads the traffic counters.
func (c *Client) Stats(ctx context.Context) ([]Stats, error) {
	msg, err := c.Read(ctx, TypePortStatistic)
	if err != nil {
		return nil, err
	}
	var out []Stats
	for _, v := range msg.All(TypePortStatistic) {
		if len(v) < 9 {
			continue
		}
		// One selector byte plus six big-endian uint64 counters.
		s := Stats{Port: int(v[0])}
		counters := make([]uint64, 0, 6)
		for i := 1; i+8 <= len(v) && len(counters) < 6; i += 8 {
			counters = append(counters, binary.BigEndian.Uint64(v[i:i+8]))
		}
		for len(counters) < 6 {
			counters = append(counters, 0)
		}
		s.RxBytes, s.TxBytes, s.Packets = counters[0], counters[1], counters[2]
		s.Broadcast, s.Multicast, s.CRCErrors = counters[3], counters[4], counters[5]
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("nsdp: switch returned no statistics rows")
	}
	return out, nil
}

// ResetStats clears the traffic counters.
func (c *Client) ResetStats(ctx context.Context) error {
	_, err := c.Write(ctx, TLVUint8(TypeResetStats, 1))
	return err
}

// portsFromMask reads a big-endian port bitmask: port 1 is the high bit of the
// first byte, so 8 ports fit in one byte and 16 in two.
func portsFromMask(mask []byte, count int) []int {
	var out []int
	for i := range mask {
		for bit := 0; bit < 8; bit++ {
			port := i*8 + bit + 1
			if count > 0 && port > count {
				break
			}
			if mask[i]&(0x80>>uint(bit)) != 0 {
				out = append(out, port)
			}
		}
	}
	return out
}

// maskFromPorts is the inverse of portsFromMask.
func maskFromPorts(ports []int, size int) []byte {
	if size < 1 {
		size = 1
	}
	mask := make([]byte, size)
	for _, p := range ports {
		if p < 1 {
			continue
		}
		i := (p - 1) / 8
		for i >= len(mask) {
			mask = append(mask, 0)
		}
		mask[i] |= 0x80 >> uint((p-1)%8)
	}
	return mask
}

// VLANs reads the VLAN table. In port-based mode it reads TypePortVLAN; in
// 802.1Q mode it reads TypeGetVLANInfo, which carries tagged and untagged
// memberships per VLAN.
func (c *Client) VLANs(ctx context.Context) ([]VLAN, error) {
	mode, err := c.vlanMode(ctx)
	if err != nil {
		return nil, err
	}
	if mode == VLANPortBased {
		msg, err := c.Read(ctx, TypePortVLAN)
		if err != nil {
			return nil, err
		}
		var out []VLAN
		for _, v := range msg.All(TypePortVLAN) {
			if len(v) < 3 {
				continue
			}
			out = append(out, VLAN{
				ID:       int(binary.BigEndian.Uint16(v)),
				Untagged: portsFromMask(v[2:], 0),
			})
		}
		return out, nil
	}
	msg, err := c.Read(ctx, TypeGetVLANInfo)
	if err != nil {
		return nil, err
	}
	var out []VLAN
	for _, v := range msg.All(TypeGetVLANInfo) {
		if len(v) < 4 {
			continue
		}
		row := VLAN{ID: int(binary.BigEndian.Uint16(v))}
		rest := v[2:]
		half := len(rest) / 2
		if half == 0 {
			continue
		}
		row.Tagged = portsFromMask(rest[:half], 0)
		row.Untagged = portsFromMask(rest[half:], 0)
		out = append(out, row)
	}
	return out, nil
}

// VLANMode reports how the switch is configured to group ports: none,
// port-based, or 802.1Q. The values are the VLAN* constants.
func (c *Client) VLANMode(ctx context.Context) (uint8, error) { return c.vlanMode(ctx) }

func (c *Client) vlanMode(ctx context.Context) (uint8, error) {
	msg, err := c.Read(ctx, TypeVLANSupport)
	if err != nil {
		return 0, err
	}
	v, ok := msg.Uint8(TypeVLANSupport)
	if !ok {
		return 0, errors.New("nsdp: switch did not report a VLAN mode")
	}
	return v, nil
}

// PVIDs reads the per-port untagged VLAN ids.
func (c *Client) PVIDs(ctx context.Context) ([]PVID, error) {
	msg, err := c.Read(ctx, TypePVID)
	if err != nil {
		return nil, err
	}
	var out []PVID
	for _, v := range msg.All(TypePVID) {
		if len(v) < 3 {
			continue
		}
		out = append(out, PVID{Port: int(v[0]), PVID: int(binary.BigEndian.Uint16(v[1:]))})
	}
	if len(out) == 0 {
		return nil, errors.New("nsdp: switch returned no PVID rows")
	}
	return out, nil
}

// Mirror reads the port mirroring configuration.
func (c *Client) Mirror(ctx context.Context) (*Mirror, error) {
	msg, err := c.Read(ctx, TypeMirror)
	if err != nil {
		return nil, err
	}
	v, ok := msg.Raw(TypeMirror)
	if !ok || len(v) < 3 {
		return nil, errors.New("nsdp: switch returned no mirroring row")
	}
	m := &Mirror{Destination: int(v[0])}
	if m.Destination != 0 {
		m.Enabled = true
		m.Sources = portsFromMask(v[2:], 0)
	}
	return m, nil
}

// AddVLAN writes one 802.1Q VLAN. Writing an existing id replaces its
// membership, which is how the switch's own UI edits a VLAN.
func (c *Client) AddVLAN(ctx context.Context, id int, tagged, untagged []int) error {
	if id < 1 || id > 4094 {
		return fmt.Errorf("nsdp: VLAN id %d outside 1..4094", id)
	}
	ports, err := c.portCountOr(ctx, len(untagged), len(tagged))
	if err != nil {
		return err
	}
	size := (ports + 7) / 8
	v := make([]byte, 2, 2+2*size)
	binary.BigEndian.PutUint16(v, uint16(id))
	v = append(v, maskFromPorts(tagged, size)...)
	v = append(v, maskFromPorts(untagged, size)...)
	if _, err := c.Write(ctx, TLVRaw(TypeGetVLANInfo, v)); err != nil {
		return err
	}
	if !c.Verify {
		return nil
	}
	vlan, err := c.findVLAN(ctx, id)
	if err != nil {
		return err
	}
	if vlan == nil {
		return fmt.Errorf("nsdp: VLAN %d not present after write", id)
	}
	return nil
}

// DeleteVLAN removes one VLAN. VLAN 1 is refused: it carries the management
// address on these switches and the firmware will not delete it.
func (c *Client) DeleteVLAN(ctx context.Context, id int) error {
	if id == 1 {
		return errors.New("nsdp: VLAN 1 cannot be deleted")
	}
	if _, err := c.Write(ctx, TLVUint16(TypeDeleteVLAN, uint16(id))); err != nil {
		return err
	}
	if !c.Verify {
		return nil
	}
	vlan, err := c.findVLAN(ctx, id)
	if err != nil {
		return err
	}
	if vlan != nil {
		return fmt.Errorf("nsdp: VLAN %d still present after delete", id)
	}
	return nil
}

func (c *Client) findVLAN(ctx context.Context, id int) (*VLAN, error) {
	all, err := c.VLANs(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			return &all[i], nil
		}
	}
	return nil, nil
}

// SetPVID makes vid the untagged VLAN of one port.
func (c *Client) SetPVID(ctx context.Context, port, vid int) error {
	if port < 1 {
		return fmt.Errorf("nsdp: port %d outside 1..", port)
	}
	if vid < 1 || vid > 4094 {
		return fmt.Errorf("nsdp: VLAN id %d outside 1..4094", vid)
	}
	if _, err := c.Write(ctx, TLVPrefixedUint16(TypePVID, uint8(port), uint16(vid))); err != nil {
		return err
	}
	if !c.Verify {
		return nil
	}
	rows, err := c.PVIDs(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.Port == port {
			if r.PVID != vid {
				return fmt.Errorf("nsdp: port %d reports PVID %d", port, r.PVID)
			}
			return nil
		}
	}
	return fmt.Errorf("nsdp: switch did not answer for port %d", port)
}

// SetMirror writes the mirroring configuration. Like the web UI, this replaces
// the source set; disabling needs no destination.
func (c *Client) SetMirror(ctx context.Context, m Mirror) error {
	ports, err := c.portCountOr(ctx, 0)
	if err != nil {
		return err
	}
	size := (ports + 7) / 8
	v := make([]byte, 2)
	if m.Enabled {
		if m.Destination < 1 || m.Destination > ports {
			return fmt.Errorf("nsdp: destination %d outside 1..%d", m.Destination, ports)
		}
		v[0] = byte(m.Destination)
	}
	v = append(v, maskFromPorts(m.Sources, size)...)
	if _, err := c.Write(ctx, TLVRaw(TypeMirror, v)); err != nil {
		return err
	}
	if !c.Verify {
		return nil
	}
	after, err := c.Mirror(ctx)
	if err != nil {
		return err
	}
	if after.Enabled != m.Enabled {
		return errors.New("nsdp: mirroring state did not change")
	}
	if m.Enabled && after.Destination != m.Destination {
		return fmt.Errorf("nsdp: mirroring destination is %d, want %d", after.Destination, m.Destination)
	}
	return nil
}

// ChangePassword sets a new administrator password. The client keeps using the
// new value afterwards, so a second change needs no reconnection.
func (c *Client) ChangePassword(ctx context.Context, newPassword string) error {
	if len(newPassword) < 4 || len(newPassword) > 20 {
		return errors.New("nsdp: a password must be 4 to 20 characters")
	}
	for _, r := range newPassword {
		if r < 33 || r > 126 {
			return errors.New("nsdp: a password may only use printable ASCII")
		}
	}
	_, err := c.Write(ctx, TLV{Type: TypeNewPassword, Value: ObfuscatePassword(newPassword)})
	if err != nil {
		return err
	}
	c.Password = newPassword
	return nil
}

// Reboot restarts the switch. The reply may never arrive because the device
// stops answering before it can send one; that is not an error.
func (c *Client) Reboot(ctx context.Context) error {
	msg, err := c.Write(ctx, TLVUint8(TypeReboot, 1))
	if err != nil {
		if errors.Is(err, ErrNoResponse) {
			return nil
		}
		return err
	}
	if msg.Result != 0 {
		return &Failure{Code: msg.Result, TLVType: msg.FailedTLV}
	}
	return nil
}

// portCountOr returns the switch's port count, falling back to the largest port
// number the caller has seen when the firmware does not answer the query.
func (c *Client) portCountOr(ctx context.Context, seen ...int) (int, error) {
	n, err := c.PortCount(ctx)
	if err == nil && n > 0 {
		return n, nil
	}
	best := 0
	for _, v := range seen {
		if v > best {
			best = v
		}
	}
	if best > 0 {
		return best, nil
	}
	return 0, err
}

// PortName formats a port number the way the web driver names them.
func PortName(n int) string { return "g" + strconv.Itoa(n) }
