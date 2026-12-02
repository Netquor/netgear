package nsdp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// fakeSwitch is a small NSDP device on the loopback interface. It answers the
// read types the driver asks for, enforces the password on writes, and applies
// the writes it understands so that the driver's own read-back verification
// runs against something that behaves like a switch.
type fakeSwitch struct {
	conn *net.UDPConn
	mac  net.HardwareAddr

	model    string
	name     string
	location string
	serial   string
	password string
	dhcp     bool
	firmware string
	ip       string
	mask     string
	gateway  string

	ports    int
	speed    []byte // one code per port, 0 is down
	stats    [][6]uint64
	vlanMode uint8
	vlans    []VLAN
	pvids    []int
	mirror   Mirror

	// reject is a set of read types this firmware refuses to batch. A request
	// carrying one of them is answered with result 3, which is what the
	// driver's per-type fallback exists for.
	reject map[uint16]bool
	// mute stops replies, standing in for a device that has gone away.
	mute bool

	writes int
}

func newFakeSwitch(t *testing.T) *fakeSwitch {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	sw := &fakeSwitch{
		conn:     conn,
		mac:      net.HardwareAddr{0xc0, 0xff, 0xd4, 0xba, 0x61, 0xfc},
		model:    "GS108Ev3",
		name:     "lab-switch",
		location: "rack 1",
		serial:   "0000000000000",
		password: "password",
		dhcp:     true,
		firmware: "V2.06.03EN",
		ip:       "192.0.2.10",
		mask:     "255.255.255.0",
		gateway:  "192.0.2.1",
		ports:    8,
		speed:    []byte{5, 3, 0, 4, 0, 0, 0, 0},
		vlanMode: VLAN8021Q,
		pvids:    []int{1, 1, 1, 1, 1, 1, 1, 1},
	}
	sw.stats = make([][6]uint64, sw.ports)
	for i := range sw.stats {
		sw.stats[i] = [6]uint64{uint64(1000 * (i + 1)), uint64(2000 * (i + 1)), 10, 1, 2, 3}
	}
	sw.vlans = []VLAN{
		{ID: 1, Untagged: []int{1, 2, 3, 4, 5, 6, 7, 8}},
		{ID: 10, Tagged: []int{1, 2}, Untagged: []int{3}},
	}
	go sw.serve()
	return sw
}

func (s *fakeSwitch) addr() net.IP { return net.IPv4(127, 0, 0, 1) }
func (s *fakeSwitch) port() int    { return s.conn.LocalAddr().(*net.UDPAddr).Port }

func (s *fakeSwitch) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := Parse(buf[:n])
		if err != nil || msg.Operation != opRead && msg.Operation != opWrite {
			continue
		}
		reply, ok := s.handle(msg)
		if !ok || s.mute {
			continue
		}
		_, _ = s.conn.WriteToUDP(reply, from)
	}
}

func (s *fakeSwitch) handle(msg *Message) ([]byte, bool) {
	var values []TLV
	result := uint16(0)
	if msg.Operation == opRead {
		for _, t := range msg.TLVs {
			if s.reject[t.Type] {
				result = 3
				values = nil
				break
			}
			if vs, ok := s.values(t.Type); ok {
				values = append(values, vs...)
			}
		}
		pkt := buildRequest(opReadReply, s.mac, msg.HostMAC, msg.Sequence, values)
		binary.BigEndian.PutUint16(pkt[2:], result)
		return pkt, true
	}

	// Write: the first password TLV authenticates, everything after applies.
	result = s.apply(msg)
	pkt := buildRequest(opWriteReply, s.mac, msg.HostMAC, msg.Sequence, nil)
	binary.BigEndian.PutUint16(pkt[2:], result)
	return pkt, true
}

func (s *fakeSwitch) apply(msg *Message) uint16 {
	rest := msg.TLVs
	authOK := false
	for i, t := range rest {
		if t.Type == TypePassword {
			authOK = DeobfuscatePassword(t.Value) == s.password
			rest = append(append([]TLV(nil), rest[:i]...), rest[i+1:]...)
			break
		}
	}
	if !authOK {
		return 7
	}
	s.writes++
	for _, t := range rest {
		switch t.Type {
		case TypeNewPassword:
			s.password = DeobfuscatePassword(t.Value)
		case TypePVID:
			if len(t.Value) < 3 || int(t.Value[0]) < 1 || int(t.Value[0]) > s.ports {
				return 1056
			}
			s.pvids[int(t.Value[0])-1] = int(binary.BigEndian.Uint16(t.Value[1:]))
		case TypeGetVLANInfo:
			if len(t.Value) < 4 {
				return 4
			}
			id := int(binary.BigEndian.Uint16(t.Value))
			rest := t.Value[2:]
			half := len(rest) / 2
			row := VLAN{ID: id, Tagged: portsFromMask(rest[:half], 0), Untagged: portsFromMask(rest[half:], 0)}
			replaced := false
			for i := range s.vlans {
				if s.vlans[i].ID == id {
					s.vlans[i] = row
					replaced = true
				}
			}
			if !replaced {
				s.vlans = append(s.vlans, row)
			}
		case TypeDeleteVLAN:
			if len(t.Value) < 2 {
				return 4
			}
			id := int(binary.BigEndian.Uint16(t.Value))
			out := s.vlans[:0]
			for _, v := range s.vlans {
				if v.ID != id {
					out = append(out, v)
				}
			}
			s.vlans = out
		case TypeMirror:
			if len(t.Value) < 3 {
				return 4
			}
			s.mirror = Mirror{Destination: int(t.Value[0]), Sources: portsFromMask(t.Value[2:], 0)}
			s.mirror.Enabled = s.mirror.Destination != 0
		case TypeResetStats:
			for i := range s.stats {
				s.stats[i] = [6]uint64{}
			}
		}
	}
	return 0
}

func (s *fakeSwitch) values(typ uint16) ([]TLV, bool) {
	switch typ {
	case TypeDeviceModel:
		return []TLV{TLVString(typ, s.model)}, true
	case TypeDeviceName:
		return []TLV{TLVString(typ, s.name)}, true
	case TypeDeviceLocation:
		return []TLV{TLVString(typ, s.location)}, true
	case TypeDeviceMAC:
		return []TLV{TLVRaw(typ, s.mac)}, true
	case TypeDeviceIP:
		return []TLV{TLVRaw(typ, net.ParseIP(s.ip).To4())}, true
	case TypeDeviceNetmask:
		return []TLV{TLVRaw(typ, net.ParseIP(s.mask).To4())}, true
	case TypeRouterIP:
		return []TLV{TLVRaw(typ, net.ParseIP(s.gateway).To4())}, true
	case TypeDHCPMode:
		if s.dhcp {
			return []TLV{TLVUint8(typ, 1)}, true
		}
		return []TLV{TLVUint8(typ, 0)}, true
	case TypeFWVersionSlot1:
		return []TLV{TLVString(typ, s.firmware)}, true
	case TypeFWVersionSlot2:
		return []TLV{TLVString(typ, "V2.05.01EN")}, true
	case TypeNextFWSlot:
		return []TLV{TLVUint8(typ, 1)}, true
	case TypePortCount:
		return []TLV{TLVUint8(typ, uint8(s.ports))}, true
	case TypeVLANSupport:
		return []TLV{TLVUint8(typ, s.vlanMode)}, true
	case TypeSerialNumber:
		return []TLV{TLVString(typ, s.serial)}, true
	case TypePortStatus:
		var out []TLV
		for i, code := range s.speed {
			out = append(out, TLVRaw(typ, []byte{byte(i + 1), code}))
		}
		return out, true
	case TypePortStatistic:
		var out []TLV
		for i, c := range s.stats {
			v := []byte{byte(i + 1)}
			for _, n := range c {
				v = binary.BigEndian.AppendUint64(v, n)
			}
			out = append(out, TLVRaw(typ, v))
		}
		return out, true
	case TypePortVLAN:
		var out []TLV
		for _, v := range s.vlans {
			row := binary.BigEndian.AppendUint16(nil, uint16(v.ID))
			row = append(row, maskFromPorts(v.Untagged, 1)...)
			out = append(out, TLVRaw(typ, row))
		}
		return out, true
	case TypeGetVLANInfo:
		var out []TLV
		for _, v := range s.vlans {
			row := binary.BigEndian.AppendUint16(nil, uint16(v.ID))
			row = append(row, maskFromPorts(v.Tagged, 1)...)
			row = append(row, maskFromPorts(v.Untagged, 1)...)
			out = append(out, TLVRaw(typ, row))
		}
		return out, true
	case TypePVID:
		var out []TLV
		for i, p := range s.pvids {
			out = append(out, TLVPrefixedUint16(typ, uint8(i+1), uint16(p)))
		}
		return out, true
	case TypeMirror:
		row := []byte{byte(s.mirror.Destination), 0}
		row = append(row, maskFromPorts(s.mirror.Sources, 1)...)
		return []TLV{TLVRaw(typ, row)}, true
	}
	return nil, false
}

func newTestClient(t *testing.T, sw *fakeSwitch, password string) *Client {
	t.Helper()
	c := New(sw.mac, sw.addr(), password)
	c.Port = sw.port()
	c.Timeout = 300 * time.Millisecond
	c.Attempts = 1
	return c
}

func TestInfoRead(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := c.Info(ctx)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	if info.Model != "GS108Ev3" || info.Name != "lab-switch" || info.Serial != "0000000000000" {
		t.Fatalf("identity = %+v", info)
	}
	if info.MAC != sw.mac.String() {
		t.Fatalf("mac = %q", info.MAC)
	}
	if info.IP != "192.0.2.10" || info.Mask != "255.255.255.0" || info.Gateway != "192.0.2.1" {
		t.Fatalf("ip config = %+v", info)
	}
	if info.DHCP != "Enable" {
		t.Fatalf("dhcp = %q", info.DHCP)
	}
	if info.Firmware != "V2.06.03EN" {
		t.Fatalf("firmware = %q", info.Firmware)
	}
	if info.Ports != 8 {
		t.Fatalf("ports = %d", info.Ports)
	}
	if info.VLANMode != "802.1Q" {
		t.Fatalf("vlan mode = %q", info.VLANMode)
	}
}

func TestPortsRead(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ports, err := c.Ports(ctx)
	if err != nil {
		t.Fatalf("ports: %v", err)
	}
	if len(ports) != 8 {
		t.Fatalf("got %d rows", len(ports))
	}
	if !ports[0].Link || ports[0].Speed != "1G" || ports[0].Duplex != "full" {
		t.Fatalf("port 1 = %+v", ports[0])
	}
	if ports[1].Speed != "100M" {
		t.Fatalf("port 2 = %+v", ports[1])
	}
	if ports[2].Link {
		t.Fatalf("port 3 should be down: %+v", ports[2])
	}
}

func TestStatsRead(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "password")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stats, err := c.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if len(stats) != 8 {
		t.Fatalf("got %d rows", len(stats))
	}
	if stats[3].Port != 4 || stats[3].RxBytes != 4000 || stats[3].TxBytes != 8000 {
		t.Fatalf("row 4 = %+v", stats[3])
	}
	if stats[0].CRCErrors != 3 {
		t.Fatalf("crc = %d", stats[0].CRCErrors)
	}

	if err := c.ResetStats(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	after, err := c.Stats(ctx)
	if err != nil {
		t.Fatalf("stats after reset: %v", err)
	}
	if after[0].RxBytes != 0 {
		t.Fatalf("counters not cleared: %+v", after[0])
	}
}

func TestVLANRoundTrip(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "password")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	vlans, err := c.VLANs(ctx)
	if err != nil {
		t.Fatalf("vlans: %v", err)
	}
	if len(vlans) != 2 || vlans[1].ID != 10 {
		t.Fatalf("initial vlans = %+v", vlans)
	}
	if got := vlans[1].Tagged; len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("tagged = %v", got)
	}

	if err := c.AddVLAN(ctx, 20, []int{4, 5}, []int{6}); err != nil {
		t.Fatalf("add: %v", err)
	}
	vlans, err = c.VLANs(ctx)
	if err != nil {
		t.Fatalf("vlans: %v", err)
	}
	var found *VLAN
	for i := range vlans {
		if vlans[i].ID == 20 {
			found = &vlans[i]
		}
	}
	if found == nil {
		t.Fatalf("VLAN 20 missing: %+v", vlans)
	}
	if len(found.Tagged) != 2 || found.Tagged[0] != 4 || len(found.Untagged) != 1 || found.Untagged[0] != 6 {
		t.Fatalf("VLAN 20 = %+v", found)
	}

	if err := c.DeleteVLAN(ctx, 20); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if vlans, _ = c.VLANs(ctx); len(vlans) != 2 {
		t.Fatalf("VLAN 20 still present: %+v", vlans)
	}
	if err := c.DeleteVLAN(ctx, 1); err == nil {
		t.Fatal("deleting VLAN 1 should be refused locally")
	}
}

func TestSetPVID(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "password")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := c.SetPVID(ctx, 3, 10); err != nil {
		t.Fatalf("set: %v", err)
	}
	if sw.pvids[2] != 10 {
		t.Fatalf("device state = %v", sw.pvids)
	}
	if err := c.SetPVID(ctx, 9, 10); err == nil {
		t.Fatal("port 9 should be refused by the device")
	}
}

func TestMirrorRoundTrip(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "password")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := c.SetMirror(ctx, Mirror{Enabled: true, Destination: 8, Sources: []int{1, 2}}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	got, err := c.Mirror(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !got.Enabled || got.Destination != 8 || len(got.Sources) != 2 {
		t.Fatalf("mirror = %+v", got)
	}

	// Disabling carries no destination; the driver must accept that.
	if err := c.SetMirror(ctx, Mirror{Enabled: false}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if got, _ = c.Mirror(ctx); got.Enabled {
		t.Fatalf("still enabled: %+v", got)
	}
}

func TestWrongPasswordIsReported(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "not-the-password")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := c.SetPVID(ctx, 1, 2)
	var f *Failure
	if !errors.As(err, &f) || f.Code != 7 {
		t.Fatalf("err = %v, want failure code 7", err)
	}
	if !bytes.Contains([]byte(err.Error()), []byte("password")) {
		t.Fatalf("message = %q", err.Error())
	}
}

func TestPasswordChange(t *testing.T) {
	sw := newFakeSwitch(t)
	c := newTestClient(t, sw, "password")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := c.ChangePassword(ctx, "new-s3cret"); err != nil {
		t.Fatalf("change: %v", err)
	}
	if sw.password != "new-s3cret" {
		t.Fatalf("device password = %q", sw.password)
	}
	if c.Password != "new-s3cret" {
		t.Fatalf("client password = %q", c.Password)
	}
	// The client now authenticates with the new value.
	if err := c.SetPVID(ctx, 2, 10); err != nil {
		t.Fatalf("write after change: %v", err)
	}
	if sw.pvids[1] != 10 {
		t.Fatalf("write did not apply: %v", sw.pvids)
	}

	if err := c.ChangePassword(ctx, "x"); err == nil {
		t.Fatal("short password should be refused locally")
	}
}

func TestReadFallsBackWhenATypeIsRejected(t *testing.T) {
	sw := newFakeSwitch(t)
	sw.reject = map[uint16]bool{TypeQoS: true}
	c := newTestClient(t, sw, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	msg, err := c.read(ctx, TypeDeviceModel, TypeQoS, TypePortCount)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if msg.String(TypeDeviceModel) != "GS108Ev3" {
		t.Fatalf("model = %q", msg.String(TypeDeviceModel))
	}
	if v, ok := msg.Raw(TypePortCount); !ok || v[0] != 8 {
		t.Fatalf("port count = %v", v)
	}
}

func TestRebootWithoutReply(t *testing.T) {
	sw := newFakeSwitch(t)
	sw.mute = true
	c := newTestClient(t, sw, "password")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A switch stops answering before it can acknowledge the reboot, which is
	// not a failure.
	if err := c.Reboot(ctx); err != nil {
		t.Fatalf("reboot: %v", err)
	}
}

func TestWriteLayout(t *testing.T) {
	host := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	dev := net.HardwareAddr{0xc0, 0xff, 0xd4, 0xba, 0x61, 0xfc}
	pkt := WriteRequest(dev, host, 7, []TLV{
		TLVAuth("test"),
		TLVUint16(TypePVID, 10),
	})
	if pkt[1] != opWrite {
		t.Fatalf("operation = %d", pkt[1])
	}
	if got := binary.BigEndian.Uint32(pkt[24:]); got != signature {
		t.Fatalf("signature = %#x", got)
	}
	// Header, then password TLV with the 4-byte obfuscated value, then PVID.
	if binary.BigEndian.Uint16(pkt[32:]) != TypePassword {
		t.Fatalf("first TLV type = %#x", binary.BigEndian.Uint16(pkt[32:]))
	}
	if binary.BigEndian.Uint16(pkt[34:]) != 4 {
		t.Fatalf("password length = %d", binary.BigEndian.Uint16(pkt[34:]))
	}
	if !bytes.Equal(pkt[36:40], []byte{0x3a, 0x11, 0x14, 0x06}) {
		t.Fatalf("password bytes = % x", pkt[36:40])
	}
	if binary.BigEndian.Uint16(pkt[40:]) != TypePVID {
		t.Fatalf("second TLV type = %#x", binary.BigEndian.Uint16(pkt[40:]))
	}
	if got := binary.BigEndian.Uint32(pkt[len(pkt)-4:]); got != endMarker {
		t.Fatalf("end marker = %#x", got)
	}
}

func TestObfuscatePasswordVector(t *testing.T) {
	// The published GS105Ev2 example: "test" travels as 3a 11 14 06.
	if got := ObfuscatePassword("test"); !bytes.Equal(got, []byte{0x3a, 0x11, 0x14, 0x06}) {
		t.Fatalf("obfuscated = % x", got)
	}
	// Longer than the key: the key repeats.
	long := "0123456789abcdefghij"
	if got := DeobfuscatePassword(ObfuscatePassword(long)); got != long {
		t.Fatalf("round trip = %q", got)
	}
}

func TestMasks(t *testing.T) {
	if got := portsFromMask([]byte{0x81}, 0); len(got) != 2 || got[0] != 1 || got[1] != 8 {
		t.Fatalf("0x81 = %v", got)
	}
	if got := maskFromPorts([]int{1, 8}, 1); !bytes.Equal(got, []byte{0x81}) {
		t.Fatalf("mask = % x", got)
	}
	if got := portsFromMask([]byte{0x00, 0x01}, 0); len(got) != 1 || got[0] != 16 {
		t.Fatalf("two-byte mask = %v", got)
	}
}
