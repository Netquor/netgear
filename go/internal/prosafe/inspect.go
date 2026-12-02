package prosafe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Netquor/netgear/go/internal/htmlx"
	"github.com/Netquor/netgear/go/internal/webui"
)

// Pages with diagnostic tables that are rendered on GET.
const (
	PageNeighbors = "/switching/lldp/lldp_neighbors.html"
	PageMACs      = "/base/system/fwd_db.html"
	PageARP       = "/base/system/arp_cache.html"
	PageCableTest = "/base/system/port/cableTest.html"
	PageStats     = "/base/system/stats/stats_port.html"
)

// Neighbor is one LLDP remote entry.
type Neighbor struct {
	LocalPort   string `json:"local_port"`
	ChassisType string `json:"chassis_id_type,omitempty"`
	ChassisID   string `json:"chassis_id"`
	PortType    string `json:"port_id_type,omitempty"`
	PortID      string `json:"port_id"`
	SystemName  string `json:"system_name,omitempty"`
}

// Neighbors reads the LLDP remote table.
func (d *Driver) Neighbors(ctx context.Context) ([]Neighbor, error) {
	page, err := d.Session.Get(ctx, PageNeighbors)
	if err != nil {
		return nil, err
	}
	return parseNeighbors(page.Body)
}

func parseNeighbors(body string) ([]Neighbor, error) {
	rows := htmlx.Rows(body)
	_, header := columns(rows, "localport", "chassisid")
	if header < 0 {
		return nil, errors.New("prosafe: LLDP neighbor table not found")
	}
	var out []Neighbor
	for _, row := range rows[header+1:] {
		if len(row.Cells) < 7 {
			continue
		}
		port := row.Cells[1].Text
		if !portName.MatchString(port) {
			continue
		}
		out = append(out, Neighbor{
			LocalPort:   port,
			ChassisType: row.Cells[2].Text,
			ChassisID:   row.Cells[3].Text,
			PortType:    row.Cells[4].Text,
			PortID:      row.Cells[5].Text,
			SystemName:  row.Cells[6].Text,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LocalPort != out[j].LocalPort {
			return out[i].LocalPort < out[j].LocalPort
		}
		return out[i].ChassisID < out[j].ChassisID
	})
	return out, nil
}

// MACEntry is one forwarding-database row.
type MACEntry struct {
	VLAN   int    `json:"vlan"`
	MAC    string `json:"mac"`
	Port   string `json:"port"`
	Status string `json:"status,omitempty"`
}

// MACs reads the address table.
func (d *Driver) MACs(ctx context.Context) ([]MACEntry, error) {
	page, err := d.Session.Get(ctx, PageMACs)
	if err != nil {
		return nil, err
	}
	return parseMACs(page.Body)
}

func parseMACs(body string) ([]MACEntry, error) {
	rows := htmlx.Rows(body)
	col, header := columns(rows, "vlanid", "macaddress")
	if header < 0 {
		return nil, errors.New("prosafe: address table not found")
	}
	var out []MACEntry
	for _, row := range rows[header+1:] {
		if len(row.Cells) <= col["interface"] {
			continue
		}
		mac := row.Cells[col["macaddress"]].Text
		if !macAddr.MatchString(mac) {
			continue
		}
		out = append(out, MACEntry{
			VLAN:   atoi(row.Cells[col["vlanid"]].Text),
			MAC:    mac,
			Port:   row.Cells[col["interface"]].Text,
			Status: at(row, col, "status"),
		})
	}
	return out, nil
}

// ARPEntry is one ARP cache row.
type ARPEntry struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Port string `json:"port,omitempty"`
	Type string `json:"type,omitempty"`
	Age  string `json:"age,omitempty"`
}

// ARP reads the ARP cache.
func (d *Driver) ARP(ctx context.Context) ([]ARPEntry, error) {
	page, err := d.Session.Get(ctx, PageARP)
	if err != nil {
		return nil, err
	}
	return parseARP(page.Body)
}

func parseARP(body string) ([]ARPEntry, error) {
	rows := htmlx.Rows(body)
	col, header := columns(rows, "ipaddress")
	if header < 0 {
		return nil, errors.New("prosafe: ARP table not found")
	}
	// The page has two tables with different columns. The first has
	// MAC/IP/Interface; the second adds Type and Age. Accept both and let the
	// missing columns stay empty.
	var out []ARPEntry
	for _, row := range rows[header+1:] {
		if len(row.Cells) <= col["ipaddress"] {
			continue
		}
		ip := row.Cells[col["ipaddress"]].Text
		if net.ParseIP(ip) == nil {
			continue
		}
		out = append(out, ARPEntry{
			IP:   ip,
			MAC:  at(row, col, "macaddress"),
			Port: at(row, col, "interface"),
			Type: at(row, col, "type"),
			Age:  at(row, col, "age"),
		})
	}
	return out, nil
}

// CableResult is one port's cable diagnostic.
type CableResult struct {
	Port    string `json:"port"`
	Status  string `json:"status"`
	Length  string `json:"length,omitempty"`
	Failure string `json:"failure_location,omitempty"`
}

// CableTest asks for the page that runs the test and returns its result. The
// firmware runs the diagnostic while rendering the page, so this is a read.
func (d *Driver) CableTest(ctx context.Context) ([]CableResult, error) {
	page, err := d.Session.Get(ctx, PageCableTest)
	if err != nil {
		return nil, err
	}
	return parseCableTest(page.Body)
}

func parseCableTest(body string) ([]CableResult, error) {
	rows := htmlx.Rows(body)
	col, header := columns(rows, "port", "cablestatus")
	if header < 0 {
		return nil, errors.New("prosafe: cable test table not found")
	}
	var out []CableResult
	for _, row := range rows[header+1:] {
		if len(row.Cells) <= col["cablestatus"] {
			continue
		}
		port := row.Cells[col["port"]].Text
		if !portName.MatchString(port) {
			continue
		}
		out = append(out, CableResult{
			Port:    port,
			Status:  row.Cells[col["cablestatus"]].Text,
			Length:  at(row, col, "cablelength"),
			Failure: at(row, col, "failurelocation"),
		})
	}
	return out, nil
}

// Counter is one named statistic in page order.
type Counter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// PortStats is the detailed counter page for one interface.
type PortStats struct {
	Port     string    `json:"port"`
	Cleared  string    `json:"counters_cleared,omitempty"`
	Counters []Counter `json:"counters"`
}

// Stats reads the detailed counters for one port. The page renders one
// interface at a time; port selects it and an empty port asks for the
// interface the page picks by default.
func (d *Driver) Stats(ctx context.Context, port string) (*PortStats, error) {
	if port != "" {
		ports, err := ParsePortList([]string{port})
		if err != nil {
			return nil, err
		}
		port = ports[0]
	}
	page, err := d.Session.Get(ctx, PageStats)
	if err != nil {
		return nil, err
	}
	if port != "" {
		form := page.Form(0)
		if form == nil {
			return nil, fmt.Errorf("prosafe: %s has no form", PageStats)
		}
		sel := form.Named1("stats_intf")
		if sel == nil {
			return nil, fmt.Errorf("prosafe: %s has no interface selector", PageStats)
		}
		value := ""
		for _, o := range sel.Options {
			if strings.EqualFold(strings.TrimSpace(o.Text), port) {
				value = o.Value
				break
			}
		}
		if value == "" {
			return nil, fmt.Errorf("prosafe: interface %q is not on the stats page", port)
		}
		values := form.Values()
		values.Set("stats_intf", value)
		page, err = postPage(ctx, d, PageStats, values)
		if err != nil {
			return nil, err
		}
	}
	return parseStats(page.Body)
}

func parseStats(body string) (*PortStats, error) {
	rows := htmlx.Rows(body)
	out := &PortStats{}
	for _, row := range rows {
		if len(row.Cells) != 2 {
			continue
		}
		name := row.Cells[0].Text
		label := normLabel(name)
		if name == "" {
			continue
		}
		value := strings.TrimSpace(row.Cells[1].Text)
		if value == "" {
			if f := row.Cells[1].Fields; len(f) > 0 {
				value = strings.TrimSpace(f[0].Value)
			}
		}
		switch label {
		case "interface":
			// The selector renders the port name as the cell's first option.
			if value == "" {
				if f := row.Cells[1].Named("stats_intf"); f != nil {
					value = strings.TrimSpace(f.Options[0].Text)
				}
			}
			out.Port = value
		case "timesincecntrclear", "timeelapsedsincecounterscleared", "timesincecounterslastcleared":
			out.Cleared = value
		default:
			if value == "" || value == " " {
				continue
			}
			out.Counters = append(out.Counters, Counter{Name: strings.TrimSpace(name), Value: value})
		}
	}
	if out.Port == "" && len(out.Counters) == 0 {
		return nil, errors.New("prosafe: port statistics table not found")
	}
	return out, nil
}

// postPage submits the page's own form and parses the reply.
func postPage(ctx context.Context, d *Driver, path string, values url.Values) (*webui.Page, error) {
	resp, err := d.Session.Submit(ctx, path, values)
	if err != nil {
		return nil, err
	}
	if err := webui.Quoted(path, resp.Body); err != nil {
		return nil, err
	}
	return &webui.Page{Path: path, Status: resp.Status, Body: resp.Body, Forms: htmlx.Forms(resp.Body)}, nil
}

// Counter returns one counter's rendered value by its label.
func (p *PortStats) Counter(name string) (string, bool) {
	want := normLabel(name)
	for _, c := range p.Counters {
		if normLabel(c.Name) == want {
			return c.Value, true
		}
	}
	return "", false
}

// counterValue returns one counter as a number, for callers that want a
// single counter without walking the list.
func (p *PortStats) counterValue(name string) (int64, bool) {
	v, ok := p.Counter(name)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
