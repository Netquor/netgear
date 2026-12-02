package prosafe

import "testing"

func TestParsePoEStatus(t *testing.T) {
	page := fixture(t, "poe_cfg.html")
	st := ParsePoEStatus(page)
	if st.Power != "On" {
		t.Errorf("Power = %q, want On", st.Power)
	}
	if st.NominalW != 46 {
		t.Errorf("NominalW = %v, want 46", st.NominalW)
	}
	if st.ThresholdW != 39 {
		t.Errorf("ThresholdW = %v, want 39", st.ThresholdW)
	}
	if st.ConsumedW != 0 {
		t.Errorf("ConsumedW = %v, want 0", st.ConsumedW)
	}
	if st.Traps != "Disable" {
		t.Errorf("Traps = %q, want Disable", st.Traps)
	}
}

func TestParsePoEPorts(t *testing.T) {
	page := fixture(t, "poe_port_cfg.html")
	ports, err := ParsePoEPorts(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 8 {
		t.Fatalf("got %d ports, want 8", len(ports))
	}
	p := ports[0]
	want := PoEPort{
		Port:      "g1",
		Admin:     "Enable",
		MaxPowerW: 16.2,
		Priority:  "Low",
		Detection: "802.3af 4point Only",
		Class:     "0",
		Timer:     "None",
		VoltageV:  0,
		CurrentmA: 0,
		PowerW:    0,
		LimitType: "Class",
		LimitmW:   15400,
		Status:    "Searching",
	}
	if p != want {
		t.Errorf("g1 = %+v\nwant %+v", p, want)
	}
	last := ports[len(ports)-1]
	if last.Port != "g8" {
		t.Errorf("last port = %q, want g8", last.Port)
	}
}

func TestLeadingFloat(t *testing.T) {
	for in, want := range map[string]float64{
		"46 Watt": 46,
		"39 Watt": 39,
		"0.000":   0,
		"16.2":    16.2,
		"15400":   15400,
		"":        0,
		"Watt":    0,
		"n/a":     0,
		"Watt 46": 0, // units first is not a shape the firmware uses
	} {
		if got := leadingFloat(in); got != want {
			t.Errorf("leadingFloat(%q) = %v, want %v", in, got, want)
		}
	}
}
