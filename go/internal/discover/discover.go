// Package discover finds NETGEAR devices on the local network.
//
// The primary probe is NSDP, the same protocol NETGEAR's own discovery tool
// uses: a UDP read request broadcast to 63322 (and 63324 on newer firmware)
// with answers collected from every switch on the segment. An optional SSDP
// probe covers access points, routers and ReadyNAS boxes that do not speak
// NSDP.
package discover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"syscall"
	"time"

	"github.com/Netquor/netgear/go/internal/nsdp"
)

// Options controls a discovery run.
type Options struct {
	// Interfaces limits the probe to these interface names. Empty means every
	// up, non-loopback interface with an IPv4 address.
	Interfaces []string
	// Unicast adds directed probes to these addresses, for a switch on a
	// routed segment that does not see broadcasts.
	Unicast []string
	// Timeout is how long to listen after the first request. Default 8s.
	Timeout time.Duration
	// SourcePorts are the local UDP ports to probe from. Default 63321, 63323.
	SourcePorts []int
	// DestPorts are the switch UDP ports to probe. Default 63322, 63324.
	DestPorts []int
	// SSDP also sends an SSDP M-SEARCH for access points and ReadyNAS.
	SSDP bool
	// Logf receives progress messages; nil discards them.
	Logf func(format string, args ...any)
}

func (o *Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

func (o *Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 8 * time.Second
}

func (o *Options) ports() (src, dst []int) {
	src = o.SourcePorts
	if len(src) == 0 {
		src = []int{63321, 63323}
	}
	dst = o.DestPorts
	if len(dst) == 0 {
		dst = []int{63322, 63324}
	}
	if len(dst) < len(src) {
		for len(dst) < len(src) {
			dst = append(dst, dst[len(dst)-1])
		}
	}
	return src, dst
}

// Device is one discovered device.
type Device struct {
	Protocol  string `json:"protocol"`
	Model     string `json:"model,omitempty"`
	Name      string `json:"name,omitempty"`
	IP        string `json:"ip,omitempty"`
	MAC       string `json:"mac,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Firmware  string `json:"firmware,omitempty"`
	FWSlot1   string `json:"firmware_slot1,omitempty"`
	FWSlot2   string `json:"firmware_slot2,omitempty"`
	DHCP      string `json:"dhcp,omitempty"`
	Netmask   string `json:"netmask,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	Interface string `json:"interface,omitempty"`
	// ResponseIP is the address the answer came from, which is the device
	// itself unless a relay answered.
	ResponseIP string `json:"response_ip,omitempty"`
}

type target struct {
	iface   string
	srcIP   net.IP
	srcMAC  net.HardwareAddr
	dst     net.IP
	dstPort int
	srcPort int
}

// Run probes the selected interfaces and returns deduplicated devices.
func Run(ctx context.Context, opt Options) ([]Device, error) {
	ifs, err := selectInterfaces(opt.Interfaces)
	if err != nil {
		return nil, err
	}
	srcPorts, dstPorts := opt.ports()

	var targets []target
	for _, ifi := range ifs {
		for _, ipnet := range ipv4Nets(ifi) {
			bcast := broadcastAddr(ipnet)
			for i, sp := range srcPorts {
				dp := dstPorts[min(i, len(dstPorts)-1)]
				targets = append(targets, target{
					iface: ifi.Name, srcIP: ipnet.IP.To4(), srcMAC: ifi.HardwareAddr,
					dst: bcast, dstPort: dp, srcPort: sp,
				})
				for _, host := range opt.Unicast {
					ip := net.ParseIP(host).To4()
					if ip == nil {
						return nil, fmt.Errorf("discover: %q is not an IPv4 address", host)
					}
					targets = append(targets, target{
						iface: ifi.Name, srcIP: ipnet.IP.To4(), srcMAC: ifi.HardwareAddr,
						dst: ip, dstPort: dp, srcPort: sp,
					})
				}
			}
		}
	}
	if len(targets) == 0 && len(opt.Unicast) > 0 {
		// No usable interface: still try the directed probes from the default
		// route, so discovery works in a container with an odd interface list.
		for i, sp := range srcPorts {
			dp := dstPorts[min(i, len(dstPorts)-1)]
			for _, host := range opt.Unicast {
				ip := net.ParseIP(host).To4()
				if ip == nil {
					return nil, fmt.Errorf("discover: %q is not an IPv4 address", host)
				}
				targets = append(targets, target{dst: ip, dstPort: dp, srcPort: sp})
			}
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("discover: no IPv4 interface to probe (use --interface or --unicast)")
	}

	deadline := time.Now().Add(opt.timeout())
	results := make(chan []Device, len(targets))
	for _, t := range targets {
		t := t
		go func() { results <- probe(ctx, t, deadline, opt.logf) }()
	}

	seen := map[string]*Device{}
	for range targets {
		for _, d := range <-results {
			key := d.MAC
			if key == "" {
				key = d.Model + "|" + d.IP
			}
			if prev, ok := seen[key]; ok {
				merge(prev, d)
				continue
			}
			cp := d
			seen[key] = &cp
		}
	}

	out := make([]Device, 0, len(seen))
	for _, d := range seen {
		out = append(out, *d)
	}
	if opt.SSDP {
		ssdp, err := scanSSDP(ctx, ifs, opt.timeout(), opt.logf)
		if err != nil {
			opt.logf("ssdp: %v", err)
		}
		for _, d := range ssdp {
			key := d.MAC
			if key == "" {
				key = d.Model + "|" + d.IP
			}
			if prev, ok := seen[key]; ok {
				merge(prev, d)
				continue
			}
			cp := d
			seen[key] = &cp
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := net.ParseIP(out[i].IP), net.ParseIP(out[j].IP)
		if a != nil && b != nil && !a.Equal(b) {
			return bytesLess(a.To4(), b.To4())
		}
		return out[i].MAC < out[j].MAC
	})
	return out, nil
}

func merge(dst *Device, src Device) {
	if dst.Model == "" {
		dst.Model = src.Model
	}
	if dst.Name == "" {
		dst.Name = src.Name
	}
	if dst.IP == "" {
		dst.IP = src.IP
	}
	if dst.Serial == "" {
		dst.Serial = src.Serial
	}
	if dst.Firmware == "" {
		dst.Firmware = src.Firmware
	}
	if dst.DHCP == "" {
		dst.DHCP = src.DHCP
	}
	if dst.Netmask == "" {
		dst.Netmask = src.Netmask
	}
	if dst.Gateway == "" {
		dst.Gateway = src.Gateway
	}
	if dst.Protocol != src.Protocol && src.Protocol != "" {
		dst.Protocol += "+" + src.Protocol
	}
}

func probe(ctx context.Context, t target, deadline time.Time, logf func(string, ...any)) []Device {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = setBroadcast(fd)
		}); err != nil {
			return err
		}
		return serr
	}}

	local := ":0"
	if t.srcIP != nil {
		local = net.JoinHostPort(t.srcIP.String(), strconv.Itoa(t.srcPort))
	}
	pc, err := lc.ListenPacket(ctx, "udp4", local)
	if err != nil && t.srcPort != 0 {
		// The vendor port may be taken by another discovery tool; the switch
		// answers the sender, so an ephemeral port is fine.
		pc, err = lc.ListenPacket(ctx, "udp4", net.JoinHostPort(ipOrZero(t.srcIP), "0"))
	}
	if err != nil {
		logf("discover: %s: %v", t.iface, err)
		return nil
	}
	defer pc.Close()
	conn := pc.(*net.UDPConn)

	dst := &net.UDPAddr{IP: t.dst, Port: t.dstPort}
	send := func() {
		pkt := nsdp.ReadRequest(t.srcMAC, uint16(time.Now().UnixNano()))
		if _, err := conn.WriteToUDP(pkt, dst); err != nil {
			logf("discover: send %s: %v", dst, err)
		}
	}
	// Retransmit like NETGEAR's tool: immediately, then twice more, so a
	// switch that is still booting is not missed.
	send()
	go func() {
		for _, d := range []time.Duration{time.Second, 2 * time.Second, 2 * time.Second} {
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
			if time.Now().After(deadline) {
				return
			}
			send()
		}
	}()

	var out []Device
	buf := make([]byte, 2048)
	for {
		select {
		case <-ctx.Done():
			return out
		default:
		}
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		if err := conn.SetReadDeadline(time.Now().Add(minDuration(left, time.Second))); err != nil {
			break
		}
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			break
		}
		msg, err := nsdp.Parse(buf[:n])
		if err != nil {
			continue
		}
		if d, ok := deviceFrom(msg, from, t.iface); ok {
			out = append(out, d)
		}
	}
	return out
}

func deviceFrom(msg *nsdp.Message, from *net.UDPAddr, iface string) (Device, bool) {
	d := Device{
		Protocol:   "nsdp",
		Model:      msg.String(nsdp.TypeDeviceModel),
		Name:       msg.String(nsdp.TypeDeviceName),
		Serial:     msg.String(nsdp.TypeSerialNumber),
		FWSlot1:    msg.String(nsdp.TypeFWVersionSlot1),
		FWSlot2:    msg.String(nsdp.TypeFWVersionSlot2),
		Firmware:   msg.ActiveFirmware(),
		Interface:  iface,
		ResponseIP: from.IP.String(),
	}
	if mac := msg.MAC(nsdp.TypeDeviceMAC); mac != nil {
		d.MAC = mac.String()
	} else if len(msg.DeviceMAC) == 6 && msg.DeviceMAC.String() != "00:00:00:00:00:00" {
		d.MAC = msg.DeviceMAC.String()
	}
	if ip := msg.IP(nsdp.TypeDeviceIP); ip != nil {
		d.IP = ip.String()
	}
	if d.IP == "" {
		d.IP = from.IP.String()
	}
	if ip := msg.IP(nsdp.TypeDeviceNetmask); ip != nil {
		d.Netmask = ip.String()
	}
	if ip := msg.IP(nsdp.TypeRouterIP); ip != nil {
		d.Gateway = ip.String()
	}
	if v, ok := msg.Uint8(nsdp.TypeDHCPMode); ok {
		if v == 1 {
			d.DHCP = "dhcp"
		} else {
			d.DHCP = "static"
		}
	}
	if d.MAC == "" && d.Model == "" && d.Serial == "" {
		return Device{}, false
	}
	return d, true
}

func selectInterfaces(names []string) ([]net.Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []net.Interface
	for _, ifi := range all {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if len(want) > 0 {
			if !want[ifi.Name] {
				continue
			}
		} else {
			if ifi.Flags&net.FlagLoopback != 0 {
				continue
			}
			if ifi.Flags&net.FlagBroadcast == 0 && len(ifi.HardwareAddr) == 0 {
				continue
			}
		}
		if len(ipv4Nets(ifi)) > 0 {
			out = append(out, ifi)
		}
	}
	if len(want) > 0 {
		seen := map[string]bool{}
		for _, i := range out {
			seen[i.Name] = true
		}
		for n := range want {
			if !seen[n] {
				return nil, fmt.Errorf("discover: interface %q has no IPv4 address or does not exist", n)
			}
		}
	}
	return out, nil
}

func ipv4Nets(ifi net.Interface) []*net.IPNet {
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var out []*net.IPNet
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out = append(out, n)
		}
	}
	return out
}

func broadcastAddr(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	mask := n.Mask
	if len(mask) == 16 {
		mask = mask[12:]
	}
	if ip == nil || len(mask) != 4 {
		return net.IPv4bcast
	}
	b := make(net.IP, 4)
	for i := range b {
		b[i] = ip[i] | ^mask[i]
	}
	return b
}

func ipOrZero(ip net.IP) string {
	if ip == nil {
		return "0.0.0.0"
	}
	return ip.String()
}

func bytesLess(a, b net.IP) bool {
	if a == nil || b == nil {
		return len(a) < len(b)
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
