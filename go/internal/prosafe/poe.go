package prosafe

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/Netquor/netgear/go/internal/htmlx"
)

// PoE pages of the 5.4.x web UI. Only models with PoE ports serve them; the
// GS108Tv2 answers nothing at all for these names, so callers should gate the
// read on the model's capability rather than probe for it.
const (
	PagePoEStatus = "/base/poe/poe_cfg.html"
	PagePoEPorts  = "/base/poe/poe_port_cfg.html"
)

// PoE is the switch's power-over-ethernet state.
type PoE struct {
	// Power is the chassis-level switch state, "On" or "Off".
	Power string `json:"power,omitempty"`
	// NominalW is the budget the hardware can deliver.
	NominalW float64 `json:"nominal_watts"`
	// ThresholdW is where the switch starts shedding ports.
	ThresholdW float64 `json:"threshold_watts"`
	// ConsumedW is what the powered ports draw now.
	ConsumedW float64 `json:"consumed_watts"`
	// Traps is "Enable" or "Disable".
	Traps string    `json:"traps,omitempty"`
	Ports []PoEPort `json:"ports"`
}

// PoEPort is one row of the PoE port table. The status column is the PSE
// state as the firmware reports it: Delivering Power, Searching, Disabled,
// Fault, and so on.
type PoEPort struct {
	Port      string  `json:"port"`
	Admin     string  `json:"admin,omitempty"`
	MaxPowerW float64 `json:"max_power_watts"`
	Priority  string  `json:"priority,omitempty"`
	Detection string  `json:"detection,omitempty"`
	Class     string  `json:"class,omitempty"`
	Timer     string  `json:"timer_schedule,omitempty"`
	VoltageV  float64 `json:"voltage_volts"`
	CurrentmA float64 `json:"current_ma"`
	PowerW    float64 `json:"power_watts"`
	LimitType string  `json:"limit_type,omitempty"`
	LimitmW   int     `json:"limit_mw"`
	Status    string  `json:"status,omitempty"`
}

// PoE reads the chassis state and every port row.
func (d *Driver) PoE(ctx context.Context) (*PoE, error) {
	status, err := d.Session.Get(ctx, PagePoEStatus)
	if err != nil {
		return nil, err
	}
	out := ParsePoEStatus(status.Body)
	ports, err := d.Session.Get(ctx, PagePoEPorts)
	if err != nil {
		return nil, err
	}
	out.Ports, err = ParsePoEPorts(ports.Body)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ParsePoEStatus reads the small label/value table on the global PoE page.
func ParsePoEStatus(body string) PoE {
	var out PoE
	for _, row := range htmlx.Rows(body) {
		if len(row.Cells) < 2 {
			continue
		}
		label := normLabel(row.Cells[0].Text)
		value := row.Cells[1].Text
		switch label {
		case "powerstatus":
			out.Power = value
		case "nominalpower":
			out.NominalW = leadingFloat(value)
		case "thresholdpower":
			out.ThresholdW = leadingFloat(value)
		case "consumedpower":
			out.ConsumedW = leadingFloat(value)
		}
	}
	// The traps row holds a nested radio group, so the row parser splits it.
	// Read the checked control from the form instead.
	for _, form := range htmlx.Forms(body) {
		for _, f := range form.Named("poeTraps") {
			if f.Checked {
				out.Traps = f.Value
			}
		}
	}
	return out
}

// ParsePoEPorts reads the per-port table.
func ParsePoEPorts(body string) ([]PoEPort, error) {
	rows := htmlx.Rows(body)
	col, header := columns(rows, "port", "adminmode", "maxpower", "outputpowerwatt", "status")
	if header < 0 {
		return nil, errors.New("prosafe: no PoE port table; this model may have no PoE ports")
	}
	var out []PoEPort
	for _, row := range rows[header+1:] {
		if len(row.Cells) <= col["port"] {
			continue
		}
		name := row.Cells[col["port"]].Text
		if !portName.MatchString(name) {
			continue
		}
		out = append(out, PoEPort{
			Port:      name,
			Admin:     at(row, col, "adminmode"),
			MaxPowerW: leadingFloat(at(row, col, "maxpower")),
			Priority:  at(row, col, "prioritylevel"),
			Detection: at(row, col, "detectionmode"),
			Class:     at(row, col, "class"),
			Timer:     at(row, col, "timerschedule"),
			VoltageV:  leadingFloat(at(row, col, "outputvoltagevolt")),
			CurrentmA: leadingFloat(at(row, col, "outputcurrentma")),
			PowerW:    leadingFloat(at(row, col, "outputpowerwatt")),
			LimitType: at(row, col, "powerlimittype"),
			LimitmW:   atoi(at(row, col, "powerlimitmwatt")),
			Status:    at(row, col, "status"),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("prosafe: no PoE port rows found")
	}
	return out, nil
}

// leadingFloat reads the number at the start of a cell such as "46 Watt" or
// "0.000". Firmware appends units inconsistently, so the suffix is ignored.
func leadingFloat(s string) float64 {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] == '.' || s[end] == '-' || (s[end] >= '0' && s[end] <= '9')) {
		end++
	}
	if end == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(s[:end], 64)
	return v
}
