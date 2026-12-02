package discover

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/Netquor/netgear/go/internal/nsdp"
)

func TestBroadcastAddr(t *testing.T) {
	for _, tc := range []struct{ cidr, want string }{
		{"10.0.0.5/24", "10.0.0.255"},
		{"192.168.2.2/30", "192.168.2.3"},
		{"172.16.5.4/16", "172.16.255.255"},
		{"10.1.2.3/32", "10.1.2.3"},
	} {
		_, n, err := net.ParseCIDR(tc.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if got := broadcastAddr(n).String(); got != tc.want {
			t.Errorf("broadcastAddr(%s) = %s, want %s", tc.cidr, got, tc.want)
		}
	}
}

func TestProbeUnicast(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("cannot listen on loopback: %v", err)
	}
	defer srv.Close()
	port := srv.LocalAddr().(*net.UDPAddr).Port

	mac := net.HardwareAddr{0x8c, 0x3b, 0xad, 0x00, 0x00, 0x01}
	go func() {
		buf := make([]byte, 2048)
		n, from, err := srv.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req, err := nsdp.Parse(buf[:n])
		if err != nil {
			return
		}
		srv.WriteToUDP(fakeReply(req.Sequence, mac), from)
	}()

	done := make(chan []Device, 1)
	go func() {
		done <- probe(context.Background(), target{
			iface:   "test0",
			srcIP:   net.IPv4(127, 0, 0, 1),
			srcMAC:  net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99},
			dst:     net.IPv4(127, 0, 0, 1),
			dstPort: port,
			srcPort: 0,
		}, time.Now().Add(1500*time.Millisecond), t.Logf)
	}()

	select {
	case got := <-done:
		if len(got) == 0 {
			t.Fatal("no device parsed")
		}
		d := got[0]
		if d.Model != "GS108Tv2" || d.Name != "lab-switch" {
			t.Errorf("model/name = %q/%q", d.Model, d.Name)
		}
		if d.MAC != mac.String() {
			t.Errorf("mac = %q, want %q", d.MAC, mac)
		}
		if d.IP != "192.0.2.10" {
			t.Errorf("ip = %q", d.IP)
		}
		if d.Firmware != "5.4.2.30" {
			t.Errorf("firmware = %q", d.Firmware)
		}
		if d.Serial != "SN000001" {
			t.Errorf("serial = %q", d.Serial)
		}
		if d.DHCP != "dhcp" {
			t.Errorf("dhcp = %q", d.DHCP)
		}
		if d.Protocol != "nsdp" || d.Interface != "test0" {
			t.Errorf("protocol/interface = %q/%q", d.Protocol, d.Interface)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("probe did not return")
	}
}

func TestSelectInterfacesUnknown(t *testing.T) {
	if _, err := selectInterfaces([]string{"definitely-not-an-interface"}); err == nil {
		t.Fatal("unknown interface accepted")
	}
}

func TestMergeKeepsFirstValue(t *testing.T) {
	d := Device{Model: "GS108Tv2", Protocol: "nsdp"}
	merge(&d, Device{Model: "other", Name: "sw1", Protocol: "ssdp"})
	if d.Model != "GS108Tv2" || d.Name != "sw1" || d.Protocol != "nsdp+ssdp" {
		t.Fatalf("merge = %+v", d)
	}
}

func fakeReply(seq uint16, mac net.HardwareAddr) []byte {
	b := make([]byte, 32)
	b[0], b[1] = 1, 2
	binary.BigEndian.PutUint16(b[22:], seq)
	binary.BigEndian.PutUint32(b[24:], 0x4e534450)
	copy(b[14:20], mac)
	add := func(t uint16, v []byte) {
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	add(0x0001, []byte("GS108Tv2"))
	add(0x0003, []byte("lab-switch"))
	add(0x0004, mac)
	add(0x0006, net.IPv4(192, 0, 2, 10).To4())
	add(0x0007, net.IPv4(255, 255, 255, 0).To4())
	add(0x0008, net.IPv4(192, 0, 2, 1).To4())
	add(0x000b, []byte{1})
	add(0x000d, []byte("5.4.2.30"))
	add(0x000e, []byte("5.4.2.20"))
	add(0x000f, []byte{1})
	add(0x7800, []byte("SN000001"))
	return binary.BigEndian.AppendUint32(b, 0xffff0000)
}
