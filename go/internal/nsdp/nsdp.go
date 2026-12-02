// Package nsdp implements the NETGEAR Switch Discovery Protocol.
//
// NSDP is a small binary protocol carried over UDP. A read request is sent to
// port 63322 (or 63324 on some firmware) and every switch on the segment
// answers with a TLV list carrying its model, name, MAC, IP, firmware and
// serial number. No credentials are involved and the switches answer before
// they have an IP address, which is why discovery works on a flat segment.
//
// Layout, all integers big-endian:
//
//	offset size field
//	0      1    version (1)
//	1      1    operation (1 read request, 2 read response, 3/4 write)
//	2      2    result
//	4      4    reserved / failure TLV
//	8      6    host MAC (sender; may be zero)
//	14     6    device MAC (zero targets every device)
//	20     2    reserved
//	22     2    sequence
//	24     4    signature "NSDP"
//	28     4    reserved
//	32     ...  TLVs: type uint16, length uint16, value
//	end    4    end marker 0xffff0000
//
// A read request carries each wanted type with a zero length; the response
// repeats the type with the value filled in.
package nsdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// TLV types. The names follow the message catalogue of the ProSAFE Plus
// Utility and the field table of its Wireshark reference dissector.
//
// A request carries a type with a zero length to read it. A write request
// carries the same types with values, after the password TLV.
//
// One type is deliberately not defined here: 0x9400, which the 2016 GS105Ev2
// disclosure showed acts as "no authentication performed". Sending it would
// bypass the switch's password, so this package never puts it on the wire.
const (
	TypeDeviceModel    uint16 = 0x0001
	TypeDeviceName     uint16 = 0x0003
	TypeDeviceMAC      uint16 = 0x0004
	TypeDeviceLocation uint16 = 0x0005
	TypeDeviceIP       uint16 = 0x0006
	TypeDeviceNetmask  uint16 = 0x0007
	TypeRouterIP       uint16 = 0x0008

	// TypeNewPassword sets the password; TypePassword authenticates a write.
	TypeNewPassword uint16 = 0x0009
	TypePassword    uint16 = 0x000a

	TypeDHCPMode       uint16 = 0x000b
	TypeFWVersionSlot1 uint16 = 0x000d
	TypeFWVersionSlot2 uint16 = 0x000e
	TypeNextFWSlot     uint16 = 0x000f
	TypeReboot         uint16 = 0x0013

	TypeFactoryReset uint16 = 0x0400

	TypePortStatus    uint16 = 0x0c00
	TypePortStatistic uint16 = 0x1000
	TypeResetStats    uint16 = 0x1400
	TypeCableTest     uint16 = 0x1800
	TypeCableResult   uint16 = 0x1c00

	TypeVLANSupport    uint16 = 0x2000
	TypePortVLAN       uint16 = 0x2400
	TypeGetVLANInfo    uint16 = 0x2800
	TypeDeleteVLAN     uint16 = 0x2c00
	TypePVID           uint16 = 0x3000
	TypeQoS            uint16 = 0x3400
	TypePortQoS        uint16 = 0x3800
	TypeIngressLimit   uint16 = 0x4c00
	TypeEgressLimit    uint16 = 0x5000
	TypeBroadcastRate  uint16 = 0x5800
	TypeMirror         uint16 = 0x5c00
	TypePortCount      uint16 = 0x6000
	TypeIGMPSnooping   uint16 = 0x6800
	TypeBlockMulticast uint16 = 0x6c00
	TypeIGMPValidation uint16 = 0x7000

	TypeSerialNumber uint16 = 0x7800
)

const (
	version     = 1
	opRead      = 1
	opReadReply = 2
	signature   = 0x4e534450 // "NSDP"
	endMarker   = 0xffff0000
	headerSize  = 32
)

// TLV is one typed value in a message.
type TLV struct {
	Type  uint16
	Value []byte
}

// Message is a decoded NSDP packet.
type Message struct {
	Operation byte
	Result    uint16
	// FailedTLV is the type of the TLV a write result rejected, when the
	// firmware names one. Zero means the reply did not say.
	FailedTLV uint16
	Sequence  uint16
	HostMAC   net.HardwareAddr
	DeviceMAC net.HardwareAddr
	TLVs      []TLV
}

// Raw returns the value of the first TLV of this type.
func (m *Message) Raw(typ uint16) ([]byte, bool) {
	for _, t := range m.TLVs {
		if t.Type == typ {
			return t.Value, true
		}
	}
	return nil, false
}

// All returns every value of this type. Tables (port status, statistics,
// VLANs, PVIDs) are sent as one TLV per row, all sharing the type.
func (m *Message) All(typ uint16) [][]byte {
	var out [][]byte
	for _, t := range m.TLVs {
		if t.Type == typ {
			out = append(out, t.Value)
		}
	}
	return out
}

// String returns the value of a string TLV.
func (m *Message) String(typ uint16) string {
	b, ok := m.Raw(typ)
	if !ok {
		return ""
	}
	return strings.TrimRight(string(b), "\x00 ")
}

// MAC returns the value of a 6-byte MAC TLV.
func (m *Message) MAC(typ uint16) net.HardwareAddr {
	b, ok := m.Raw(typ)
	if !ok || len(b) != 6 {
		return nil
	}
	mac := make(net.HardwareAddr, 6)
	copy(mac, b)
	return mac
}

// IP returns the value of a 4- or 16-byte address TLV.
func (m *Message) IP(typ uint16) net.IP {
	b, ok := m.Raw(typ)
	if !ok || (len(b) != 4 && len(b) != 16) {
		return nil
	}
	ip := make(net.IP, len(b))
	copy(ip, b)
	return ip
}

// Uint8 returns the value of a one-byte TLV.
func (m *Message) Uint8(typ uint16) (uint8, bool) {
	b, ok := m.Raw(typ)
	if !ok || len(b) < 1 {
		return 0, false
	}
	return b[0], true
}

// DiscoveryTags are the types requested by NETGEAR's own discovery tool. The
// two trailing private types appear in its requests and some firmware only
// fills the serial number when they are present.
var DiscoveryTags = []uint16{
	TypeDeviceModel,
	TypeDeviceName,
	TypeDeviceMAC,
	TypeDeviceLocation,
	TypeDeviceIP,
	TypeDeviceNetmask,
	TypeRouterIP,
	0x000c,
	TypeFWVersionSlot1,
	TypeFWVersionSlot2,
	TypeNextFWSlot,
	0x0014,
	TypeSerialNumber,
	0x7400,
}

// ReadRequest builds a request that asks every device for DiscoveryTags.
func ReadRequest(hostMAC net.HardwareAddr, sequence uint16) []byte {
	return ReadRequestFor(nil, hostMAC, sequence, DiscoveryTags)
}

// ReadRequestFor builds a request aimed at one device MAC (nil broadcasts).
func ReadRequestFor(deviceMAC, hostMAC net.HardwareAddr, sequence uint16, tags []uint16) []byte {
	want := make([]TLV, len(tags))
	for i, t := range tags {
		want[i] = TLV{Type: t}
	}
	return buildRequest(opRead, deviceMAC, hostMAC, sequence, want)
}

// buildRequest lays out one NSDP packet: the 32-byte header, the TLVs, and the
// end marker.
func buildRequest(op byte, deviceMAC, hostMAC net.HardwareAddr, sequence uint16, tlvs []TLV) []byte {
	size := headerSize + 4
	for _, t := range tlvs {
		size += 4 + len(t.Value)
	}
	b := make([]byte, headerSize, size)
	b[0] = version
	b[1] = op
	if len(hostMAC) == 6 {
		copy(b[8:14], hostMAC)
	}
	if len(deviceMAC) == 6 {
		copy(b[14:20], deviceMAC)
	}
	binary.BigEndian.PutUint16(b[22:], sequence)
	binary.BigEndian.PutUint32(b[24:], signature)
	for _, t := range tlvs {
		b = binary.BigEndian.AppendUint16(b, t.Type)
		b = binary.BigEndian.AppendUint16(b, uint16(len(t.Value)))
		b = append(b, t.Value...)
	}
	return binary.BigEndian.AppendUint32(b, endMarker)
}

// Parse decodes a response. It accepts messages whose end marker is missing
// because a few firmware revisions truncate the last four bytes.
func Parse(b []byte) (*Message, error) {
	if len(b) < headerSize+4 {
		return nil, fmt.Errorf("nsdp: packet too short (%d bytes)", len(b))
	}
	if b[0] != version {
		return nil, fmt.Errorf("nsdp: unsupported version %d", b[0])
	}
	if binary.BigEndian.Uint32(b[24:]) != signature {
		return nil, errors.New("nsdp: missing NSDP signature")
	}
	m := &Message{
		Operation: b[1],
		Result:    binary.BigEndian.Uint16(b[2:]),
		FailedTLV: binary.BigEndian.Uint16(b[4:6]),
		Sequence:  binary.BigEndian.Uint16(b[22:]),
		HostMAC:   append(net.HardwareAddr(nil), b[8:14]...),
		DeviceMAC: append(net.HardwareAddr(nil), b[14:20]...),
	}
	for i := headerSize; i+4 <= len(b); {
		typ := binary.BigEndian.Uint16(b[i:])
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		i += 4
		if typ == 0xffff {
			break
		}
		if n < 0 || i+n > len(b) {
			// Truncated TLV: keep what is there rather than reject a packet
			// that already told us the model and MAC.
			if i < len(b) {
				m.TLVs = append(m.TLVs, TLV{typ, append([]byte(nil), b[i:]...)})
			}
			break
		}
		m.TLVs = append(m.TLVs, TLV{typ, append([]byte(nil), b[i:i+n]...)})
		i += n
	}
	// A write acknowledgement carries no TLVs: the result code is the whole
	// answer. An empty body is therefore valid here; callers that need data
	// check for it themselves.
	return m, nil
}

// ActiveFirmware picks the version of the slot the switch will boot, falling
// back to slot 1 when the image field is absent or unexpected.
func (m *Message) ActiveFirmware() string {
	slot, ok := m.Uint8(TypeNextFWSlot)
	if ok && slot == 2 {
		if v := m.String(TypeFWVersionSlot2); v != "" {
			return v
		}
	}
	if v := m.String(TypeFWVersionSlot1); v != "" {
		return v
	}
	return m.String(TypeFWVersionSlot2)
}
