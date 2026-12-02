package prosafe

import (
	"strings"
	"testing"
)

func TestParseNeighbors(t *testing.T) {
	got, err := parseNeighbors(fixture(t, "lldp_neighbors.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("neighbors = %d: %+v", len(got), got)
	}
	n := got[0]
	if n.LocalPort != "g7" || n.SystemName != "peer-switch" ||
		!strings.EqualFold(n.ChassisType, "MAC Address") || !macAddr.MatchString(n.ChassisID) {
		t.Fatalf("neighbor = %+v", n)
	}
}

func TestParseMACs(t *testing.T) {
	got, err := parseMACs(fixture(t, "fwd_db.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 5 {
		t.Fatalf("entries = %d", len(got))
	}
	for _, e := range got {
		if e.VLAN == 0 || !macAddr.MatchString(e.MAC) || e.Port == "" {
			t.Fatalf("bad entry %+v", e)
		}
	}
	var management bool
	for _, e := range got {
		if e.Port == "c1" && e.Status == "Management" {
			management = true
		}
	}
	if !management {
		t.Fatalf("management row missing: %+v", got)
	}
}

func TestParseARP(t *testing.T) {
	got, err := parseARP(fixture(t, "arp_cache.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("entries = %d: %+v", len(got), got)
	}
	if got[0].IP != "192.0.2.1" || got[0].Port != "g1" || !macAddr.MatchString(got[0].MAC) {
		t.Fatalf("entry = %+v", got[0])
	}
}

func TestParseCableTest(t *testing.T) {
	got, err := parseCableTest(fixture(t, "cable_test.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8 {
		t.Fatalf("rows = %d", len(got))
	}
	if got[0].Port != "g1" || got[0].Status != "Normal" || got[0].Length == "" {
		t.Fatalf("g1 = %+v", got[0])
	}
	if got[3].Port != "g4" || got[3].Status != "Open" || got[3].Failure != "7m" {
		t.Fatalf("g4 = %+v", got[3])
	}
}

func TestParseStats(t *testing.T) {
	got, err := parseStats(fixture(t, "stats_port.html"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Port != "g1" {
		t.Fatalf("port = %q", got.Port)
	}
	if got.Cleared == "" {
		t.Fatalf("no counter age")
	}
	for _, name := range []string{"Octets Received", "Unicast Packets Received"} {
		if _, ok := got.counterValue(name); !ok {
			t.Fatalf("%q missing from %d counters", name, len(got.Counters))
		}
	}
	if v, ok := got.Counter("Link Status"); !ok || v == "" {
		t.Fatalf("link status = %q, %v", v, ok)
	}
	if n, _ := got.counterValue("Octets Received"); n == 0 {
		t.Fatalf("octets = %d", n)
	}
}

func TestParseTablesRejectWrongPage(t *testing.T) {
	wrong := "<html><body><table><tr><td>nothing</td></tr></table></body></html>"
	if _, err := parseNeighbors(wrong); err == nil {
		t.Fatal("neighbors accepted a page without a table")
	}
	if _, err := parseMACs(wrong); err == nil {
		t.Fatal("macs accepted a page without a table")
	}
	if _, err := parseARP(wrong); err == nil {
		t.Fatal("arp accepted a page without a table")
	}
	if _, err := parseCableTest(wrong); err == nil {
		t.Fatal("cabletest accepted a page without a table")
	}
	if _, err := parseStats(wrong); err == nil {
		t.Fatal("stats accepted a page without a table")
	}
}
