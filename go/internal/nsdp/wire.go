package nsdp

import (
	"encoding/binary"
	"fmt"
	"net"
)

// Operations beyond the two discovery uses.
const (
	opWrite      = 3
	opWriteReply = 4
)

// passwordKey obfuscates the password TLV. It is not encryption: the switch
// XORs the password with this fixed string, repeating it when the password is
// longer, and the same string is used by NETGEAR's own utility. It is a
// constant of the protocol, not a secret, and is recorded here so that the
// driver can authenticate without asking the device for anything.
const passwordKey = "NtgrSmartSwitchRock"

// WriteRequest builds a write request aimed at one device. The caller supplies
// the value TLVs; the password TLV is added by Client.Write.
func WriteRequest(deviceMAC, hostMAC net.HardwareAddr, sequence uint16, tlvs []TLV) []byte {
	return buildRequest(opWrite, deviceMAC, hostMAC, sequence, tlvs)
}

// TLVString encodes a string value, which is sent without a terminator.
func TLVString(typ uint16, s string) TLV { return TLV{Type: typ, Value: []byte(s)} }

// TLVUint8 encodes a one-byte integer.
func TLVUint8(typ uint16, v uint8) TLV { return TLV{Type: typ, Value: []byte{v}} }

// TLVUint16 encodes a big-endian two-byte integer.
func TLVUint16(typ uint16, v uint16) TLV {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return TLV{Type: typ, Value: b}
}

// TLVPrefixedUint16 encodes a one-byte selector followed by a two-byte integer,
// the layout used by the PVID table.
func TLVPrefixedUint16(typ uint16, first uint8, v uint16) TLV {
	b := make([]byte, 3)
	b[0] = first
	binary.BigEndian.PutUint16(b[1:], v)
	return TLV{Type: typ, Value: b}
}

// TLVRaw copies arbitrary bytes into a TLV.
func TLVRaw(typ uint16, v []byte) TLV { return TLV{Type: typ, Value: append([]byte(nil), v...)} }

// TLVAuth encodes the password TLV that authenticates a write request.
func TLVAuth(password string) TLV {
	return TLV{Type: TypePassword, Value: ObfuscatePassword(password)}
}

// ObfuscatePassword XORs a password with passwordKey, repeating the key when
// the password is longer than it. The result has the same length as the input,
// which is what the switch expects in the TLV length field.
func ObfuscatePassword(password string) []byte {
	out := []byte(password)
	for i := range out {
		out[i] ^= passwordKey[i%len(passwordKey)]
	}
	return out
}

// DeobfuscatePassword reverses ObfuscatePassword. It exists so that tests and
// packet captures can be read, not because the protocol ever sends one.
func DeobfuscatePassword(obfuscated []byte) string {
	out := make([]byte, len(obfuscated))
	for i := range obfuscated {
		out[i] = obfuscated[i] ^ passwordKey[i%len(passwordKey)]
	}
	return string(out)
}

// Result texts come from ErrorCodeDesc.xml shipped with the ProSAFE Plus
// Utility. Codes below 0x0100 are returned by the switch itself; the 1000+
// range is raised by the utility's local agent before a packet is sent.
var resultText = map[uint16]string{
	0:    "success",
	1:    "protocol version is not supported by the firmware",
	2:    "command is not supported by the agent",
	3:    "TLV type is not supported by the agent",
	4:    "TLV length error",
	5:    "TLV value error",
	6:    "ACL is enabled and this manager is not allowed",
	7:    "incorrect password",
	8:    "response from boot code requesting a firmware download",
	129:  "TFTP call error",
	130:  "TFTP no memory",
	131:  "TFTP read error",
	132:  "TFTP timeout",
	240:  "command on schedule",
	241:  "command in process",
	242:  "TFTP in process",
	248:  "command error in manager internal handling",
	255:  "timeout, no response from agent",
	1001: "network error: link is down",
	1003: "selected switch is not supported",
	1005: "port in use cannot change advertised speed or flow control",
	1006: "invalid port id",
	1007: "operation not allowed: VLAN entries exceed the limit",
	1008: "duplicated VLAN id",
	1009: "the VLAN does not exist",
	1028: "ports speed and duplex mode are not the same",
	1041: "incorrect password",
	1042: "the new passwords do not match",
	1043: "the password is too short (fewer than 4 characters)",
	1044: "password changed successfully",
	1045: "old password is incorrect",
	1051: "the parameter of VLAN type is invalid",
	1052: "the parameter of VLAN id is invalid",
	1054: "the parameter of VLAN group is invalid",
	1055: "the parameter of VLAN tag status is invalid",
	1056: "the parameter of port number is invalid",
	1058: "fail to login the switch",
	1091: "the switch and manager IP addresses are not in the same subnet",
}

// Failure is an error result returned by the switch or its agent.
type Failure struct {
	Code    uint16
	TLVType uint16 // the TLV the switch rejected, when it names one
	Text    string
}

func (f *Failure) Error() string {
	text := f.Text
	if text == "" {
		text = resultText[f.Code]
	}
	if text == "" {
		text = fmt.Sprintf("error code %d", f.Code)
	}
	if f.TLVType != 0 {
		return fmt.Sprintf("nsdp: %s (code %d, TLV %#04x)", text, f.Code, f.TLVType)
	}
	return fmt.Sprintf("nsdp: %s (code %d)", text, f.Code)
}
