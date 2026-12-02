package nsdp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestReadRequestLayout(t *testing.T) {
	host := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	pkt := ReadRequest(host, 0x0102)
	if len(pkt) < headerSize+8 {
		t.Fatalf("short packet: %d bytes", len(pkt))
	}
	if pkt[0] != 1 || pkt[1] != opRead {
		t.Fatalf("header = % x, want version 1 op 1", pkt[:2])
	}
	if !bytes.Equal(pkt[8:14], host) {
		t.Fatalf("host MAC = % x", pkt[8:14])
	}
	if got := binary.BigEndian.Uint16(pkt[22:]); got != 0x0102 {
		t.Fatalf("sequence = %#x", got)
	}
	if got := binary.BigEndian.Uint32(pkt[24:]); got != signature {
		t.Fatalf("signature = %#x", got)
	}
	if got := binary.BigEndian.Uint32(pkt[len(pkt)-4:]); got != endMarker {
		t.Fatalf("end marker = %#x", got)
	}
	// Every TLV in the body must be a zero-length request.
	for i := headerSize; i+4 <= len(pkt)-4; i += 4 {
		if n := binary.BigEndian.Uint16(pkt[i+2:]); n != 0 {
			t.Fatalf("request TLV %#x has length %d", binary.BigEndian.Uint16(pkt[i:]), n)
		}
	}
	if body := (len(pkt) - headerSize - 4) / 4; body != len(DiscoveryTags) {
		t.Fatalf("requested %d tags, want %d", body, len(DiscoveryTags))
	}
}

func TestParseDiscoveryResponse(t *testing.T) {
	mac := net.HardwareAddr{0x8c, 0x3b, 0xad, 0x00, 0x00, 0x01}
	pkt := fakeResponse(0x0102, mac, true, 1)
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if m.Operation != opReadReply {
		t.Errorf("operation = %d", m.Operation)
	}
	if m.Sequence != 0x0102 {
		t.Errorf("sequence = %#x", m.Sequence)
	}
	if got := m.String(TypeDeviceModel); got != "GS108Tv2" {
		t.Errorf("model = %q", got)
	}
	if got := m.String(TypeDeviceName); got != "lab-switch" {
		t.Errorf("name = %q", got)
	}
	if got := m.MAC(TypeDeviceMAC); got.String() != mac.String() {
		t.Errorf("mac = %v", got)
	}
	if got := m.IP(TypeDeviceIP).String(); got != "192.0.2.10" {
		t.Errorf("ip = %q", got)
	}
	if got := m.IP(TypeDeviceNetmask).String(); got != "255.255.255.0" {
		t.Errorf("netmask = %q", got)
	}
	if got := m.IP(TypeRouterIP).String(); got != "192.0.2.1" {
		t.Errorf("gateway = %q", got)
	}
	if got, ok := m.Uint8(TypeDHCPMode); !ok || got != 1 {
		t.Errorf("dhcp = %d, %v", got, ok)
	}
	if got := m.String(TypeSerialNumber); got != "SN000001" {
		t.Errorf("serial = %q", got)
	}
	if got := m.ActiveFirmware(); got != "5.4.2.30" {
		t.Errorf("firmware = %q", got)
	}
}

func TestParseActiveSlotTwo(t *testing.T) {
	mac := net.HardwareAddr{0x8c, 0x3b, 0xad, 0, 0, 2}
	m, err := Parse(fakeResponse(1, mac, true, 2))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ActiveFirmware(); got != "5.4.2.20" {
		t.Fatalf("firmware = %q, want slot 2", got)
	}
}

func TestParseToleratesMissingEndMarker(t *testing.T) {
	mac := net.HardwareAddr{0x8c, 0x3b, 0xad, 0, 0, 3}
	pkt := fakeResponse(1, mac, false, 1)
	if _, err := Parse(pkt); err != nil {
		t.Fatalf("missing end marker rejected: %v", err)
	}
}

func TestParseRejectsJunk(t *testing.T) {
	if _, err := Parse([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Fatal("accepted a non-NSDP packet")
	}
	if _, err := Parse(make([]byte, 40)); err == nil {
		t.Fatal("accepted a packet without the NSDP signature")
	}
}

// fakeResponse builds a plausible read reply. The optional extra mutators run
// before the end marker so tests can add or override TLVs.
func fakeResponse(seq uint16, mac net.HardwareAddr, eom bool, slot byte, extra ...func([]byte) []byte) []byte {
	b := make([]byte, headerSize)
	b[0] = version
	b[1] = opReadReply
	binary.BigEndian.PutUint16(b[22:], seq)
	binary.BigEndian.PutUint32(b[24:], signature)
	copy(b[14:20], mac)
	add := func(t uint16, v []byte) { b = appendTLV(b, t, v) }
	add(TypeDeviceModel, []byte("GS108Tv2"))
	add(TypeDeviceName, []byte("lab-switch"))
	add(TypeDeviceMAC, mac)
	add(TypeDeviceIP, net.IPv4(192, 0, 2, 10).To4())
	add(TypeDeviceNetmask, net.IPv4(255, 255, 255, 0).To4())
	add(TypeRouterIP, net.IPv4(192, 0, 2, 1).To4())
	add(TypeDHCPMode, []byte{1})
	add(TypeFWVersionSlot1, []byte("5.4.2.30"))
	add(TypeFWVersionSlot2, []byte("5.4.2.20"))
	add(TypeNextFWSlot, []byte{slot})
	add(TypeSerialNumber, []byte("SN000001"))
	add(0x0014, []byte{0, 0, 0, 0})
	for _, f := range extra {
		b = f(b)
	}
	if eom {
		b = binary.BigEndian.AppendUint32(b, endMarker)
	}
	return b
}

func appendTLV(b []byte, t uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, t)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

// TestVendorPacketLayout pins the request to the byte sequence NETGEAR's own
// discovery tool sends on its second channel (source 63323, destination
// 63324). Matching it exactly keeps us from guessing which TLVs a firmware
// expects before it fills in the serial number.
func TestVendorPacketLayout(t *testing.T) {
	tags := []uint16{0x0001, 0x0003, 0x0004, 0x0006, 0x0007, 0x0008,
		0x000b, 0x000c, 0x000d, 0x000e, 0x000f, 0x0014, 0x7800, 0x7400}
	got := ReadRequestFor(nil, make(net.HardwareAddr, 6), 0x010d, tags)
	want := "" +
		"0101000000000000" + "000000000000" + "000000000000" +
		"0000010d" + "4e534450" + "00000000" +
		"00010000" + "00030000" + "00040000" + "00060000" +
		"00070000" + "00080000" + "000b0000" + "000c0000" +
		"000d0000" + "000e0000" + "000f0000" + "00140000" +
		"78000000" + "74000000" + "ffff0000"
	gotHex := ""
	for _, b := range got {
		gotHex += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&0xf])
	}
	if gotHex != want {
		t.Fatalf("packet mismatch\n got %s\nwant %s", gotHex, want)
	}
}
