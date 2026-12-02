package discover

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ssdpTargets are the device classes NETGEAR's own tool asks for. Switches
// answer NSDP, not SSDP, so this probe mostly finds access points, routers and
// ReadyNAS boxes.
var ssdpTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:WLANAccessPointDevice:1",
	"urn:schemas-upnp-org:device:networkstoragedevice:1",
}

var netgearPrefixes = []string{
	"FS", "GS", "JGS", "MS", "S8", "XS", // switches
	"GC",                   // Insight cloud switches
	"M430", "M435", "M425", // managed switches
	"BR", "PR", // routers
	"WAC", "WAX", "WBE", // access points
	"ReadyNAS",
}

type upnpDevice struct {
	DeviceType      string `xml:"deviceType"`
	FriendlyName    string `xml:"friendlyName"`
	Manufacturer    string `xml:"manufacturer"`
	ModelName       string `xml:"modelName"`
	ModelNumber     string `xml:"modelNumber"`
	ModelDesc       string `xml:"modelDescription"`
	Firmware        string `xml:"firmwareVersion"`
	SerialNumber    string `xml:"serialNumber"`
	PresentationURL string `xml:"presentationURL"`
}

type upnpRoot struct {
	Device upnpDevice `xml:"device"`
}

func scanSSDP(ctx context.Context, ifs []net.Interface, timeout time.Duration, logf func(string, ...any)) ([]Device, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if timeout > 6*time.Second {
		timeout = 6 * time.Second
	}
	type hit struct {
		location string
		from     net.IP
	}
	hits := make(chan hit, 64)
	conns := map[*net.UDPConn]bool{}
	defer func() {
		for c := range conns {
			c.Close()
		}
	}()

	for _, ifi := range ifs {
		for _, ipnet := range ipv4Nets(ifi) {
			ip := ipnet.IP.To4()
			lc := net.ListenConfig{Control: multicastControl(ip)}
			pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(ip.String(), "0"))
			if err != nil {
				logf("ssdp: %s: %v", ifi.Name, err)
				continue
			}
			conn := pc.(*net.UDPConn)
			conns[conn] = true
			go func(conn *net.UDPConn, iface string) {
				buf := make([]byte, 4096)
				for {
					conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					n, from, err := conn.ReadFromUDP(buf)
					if err != nil {
						select {
						case <-ctx.Done():
							return
						default:
						}
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							continue
						}
						return
					}
					loc := ssdpLocation(string(buf[:n]))
					if loc == "" {
						continue
					}
					select {
					case hits <- hit{loc, from.IP}:
					case <-ctx.Done():
						return
					}
				}
			}(conn, ifi.Name)
		}
	}
	if len(conns) == 0 {
		return nil, nil
	}

	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	connList := make([]*net.UDPConn, 0, len(conns))
	for c := range conns {
		connList = append(connList, c)
	}
	for round := 0; round < 3; round++ {
		for _, c := range connList {
			for _, st := range ssdpTargets {
				msg := fmt.Sprintf("M-SEARCH * HTTP/1.1\r\n"+
					"HOST: 239.255.255.250:1900\r\n"+
					"MAN: \"ssdp:discover\"\r\n"+
					"MX: 2\r\n"+
					"ST: %s\r\n\r\n", st)
				c.WriteToUDP([]byte(msg), dst)
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(900 * time.Millisecond):
		}
	}

	deadline := time.Now().Add(timeout / 2)
	locations := map[string]net.IP{}
	for time.Now().Before(deadline) {
		select {
		case h := <-hits:
			if _, ok := locations[h.location]; !ok {
				locations[h.location] = h.from
			}
		case <-time.After(100 * time.Millisecond):
		}
		if len(locations) > 0 && time.Now().After(deadline.Add(-timeout/4)) {
			break
		}
	}

	client := &http.Client{Timeout: 3 * time.Second}
	var out []Device
	for loc, from := range locations {
		d, ok := fetchUPnP(ctx, client, loc, from)
		if ok {
			out = append(out, d)
		}
	}
	return out, nil
}

func ssdpLocation(resp string) string {
	sc := bufio.NewScanner(strings.NewReader(resp))
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:i]), "LOCATION") {
			return strings.TrimSpace(line[i+1:])
		}
	}
	return ""
}

func fetchUPnP(ctx context.Context, client *http.Client, location string, from net.IP) (Device, bool) {
	u, err := url.Parse(location)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return Device{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return Device{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return Device{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Device{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return Device{}, false
	}
	var root upnpRoot
	if err := xml.Unmarshal(body, &root); err != nil {
		return Device{}, false
	}
	d := root.Device
	if !strings.HasPrefix(strings.ToUpper(d.Manufacturer), "NETGEAR") {
		return Device{}, false
	}
	model := d.ModelName
	if model == "" {
		model = d.ModelNumber
	}
	if model == "" || !hasModelPrefix(model) {
		return Device{}, false
	}
	ip := from.String()
	if host := u.Hostname(); host != "" {
		ip = host
	}
	dev := Device{
		Protocol: "ssdp",
		Model:    model,
		Name:     d.FriendlyName,
		IP:       ip,
		Serial:   d.SerialNumber,
		Firmware: d.Firmware,
	}
	if strings.Contains(strings.ToLower(d.ModelDesc), "readynas") {
		dev.Model = strings.Split(d.FriendlyName, " [")[0]
		if i := strings.Index(d.FriendlyName, "["); i >= 0 {
			dev.Name = strings.TrimSuffix(d.FriendlyName[i+1:], "]")
		}
	}
	return dev, true
}

func hasModelPrefix(model string) bool {
	for _, p := range netgearPrefixes {
		if strings.HasPrefix(model, p) {
			return true
		}
	}
	return false
}
