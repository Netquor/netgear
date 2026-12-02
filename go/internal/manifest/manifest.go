// Package manifest describes switches: which driver talks to them, which
// pages that driver uses, and which operations the model supports.
//
// The manifest is data, not code. A new model that shares an existing UI only
// needs an entry here; a new UI needs a driver in Go. The CLI builds its
// command set from the capabilities of the model it detected, so it never
// offers an operation the switch cannot do.
package manifest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	StatusSupported  = "supported"  // driver implemented and exercised
	StatusCompatible = "compatible" // same UI, not verified on hardware
	StatusPlanned    = "planned"    // documented, no driver yet
)

const (
	CapSystemInfo = "system.info"
	CapPortsShow  = "ports.show"
	CapPortsSet   = "ports.set"
	CapVLANShow   = "vlan.show"
	CapVLANCreate = "vlan.create"
	CapVLANDelete = "vlan.delete"
	CapVLANMember = "vlan.membership"
	CapPVIDShow   = "pvid.show"
	CapPVIDSet    = "pvid.set"
	CapPoEShow    = "poe.show"
	CapStatsShow  = "stats.show"
	CapSave       = "save"
	CapReboot     = "reboot"
)

// AllCapabilities is the order used for help and completion.
var AllCapabilities = []string{
	CapSystemInfo, CapPortsShow, CapPortsSet, CapPVIDShow, CapPVIDSet,
	CapVLANShow, CapVLANCreate, CapVLANDelete, CapVLANMember, CapPoEShow,
	CapStatsShow, CapSave, CapReboot,
}

type Manifest struct {
	Schema   int                `json:"schema"`
	Version  string             `json:"version"`
	Updated  string             `json:"updated"`
	Notes    string             `json:"notes,omitempty"`
	Profiles map[string]Profile `json:"profiles"`
	Models   []Model            `json:"models"`
}

type Profile struct {
	Driver    string            `json:"driver"`
	Notes     string            `json:"notes,omitempty"`
	Login     Login             `json:"login"`
	Pages     map[string]string `json:"pages"`
	Apply     Flag              `json:"apply"`
	Selection Selection         `json:"selection"`
	Member    MemberSpec        `json:"membership"`
}

type Login struct {
	Path          string `json:"path"`
	PasswordField string `json:"password_field"`
}

// Flag is the hidden field the UI fills in when Apply is pressed. Without it
// the device takes the POST and changes nothing.
type Flag struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// Selection is how a page names the ports a form applies to.
type Selection struct {
	Field string `json:"field"`
	Count string `json:"count"`
	Sep   string `json:"sep"`
	Trail string `json:"trail"`
}

type MemberSpec struct {
	Field         string `json:"field"`
	Tagged        string `json:"tagged"`
	Untagged      string `json:"untagged"`
	None          string `json:"none"`
	TaggedField   string `json:"tagged_field,omitempty"`
	UntaggedField string `json:"untagged_field,omitempty"`
}

type Match struct {
	ModelName   []string `json:"model_name,omitempty"`
	SysObjectID []string `json:"sys_objectid,omitempty"`
}

type SNMP struct {
	Versions    []string `json:"versions,omitempty"`
	SysObjectID []string `json:"sys_objectid,omitempty"`
}

type Model struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Aliases      []string       `json:"aliases,omitempty"`
	Profile      string         `json:"profile,omitempty"`
	UIFamily     string         `json:"ui_family"`
	Ports        int            `json:"ports"`
	PoEPorts     int            `json:"poe_ports"`
	SFP          int            `json:"sfp"`
	PoEBudgetW   int            `json:"poe_budget_w,omitempty"`
	Status       string         `json:"status"`
	Verified     bool           `json:"verified"`
	Match        Match          `json:"match"`
	Firmware     []string       `json:"firmware,omitempty"`
	Capabilities []string       `json:"capabilities"`
	Limits       map[string]int `json:"limits,omitempty"`
	Notes        string         `json:"notes,omitempty"`
	Sources      []string       `json:"sources,omitempty"`
	SNMP         SNMP           `json:"snmp,omitempty"`
}

func (m *Model) Supports(cap string) bool {
	for _, c := range m.Capabilities {
		if c == cap {
			return true
		}
	}
	return false
}

// Usable reports whether this build can talk to the model at all.
func (m *Model) Usable() bool {
	return m.Status == StatusSupported || m.Status == StatusCompatible
}

func (m *Manifest) ProfileFor(model *Model) (Profile, error) {
	if !model.Usable() {
		return Profile{}, fmt.Errorf("%s: support is planned, not implemented (%s UI)",
			model.Name, model.UIFamily)
	}
	p, ok := m.Profiles[model.Profile]
	if !ok {
		return Profile{}, fmt.Errorf("%s: manifest references unknown profile %q",
			model.Name, model.Profile)
	}
	return p, nil
}

// Match finds a model by the strings a device reports. Model name wins over
// sysObjectID because vendors reuse OIDs across minor variants.
func (m *Manifest) Match(name, sysoid string) *Model {
	want := norm(name)
	for i := range m.Models {
		md := &m.Models[i]
		for _, n := range append([]string{md.Name}, md.Aliases...) {
			if norm(n) == want {
				return md
			}
		}
	}
	if sysoid != "" {
		for i := range m.Models {
			md := &m.Models[i]
			for _, o := range append(md.Match.SysObjectID, md.SNMP.SysObjectID...) {
				if o == sysoid {
					return md
				}
			}
		}
	}
	return nil
}

func (m *Manifest) ByID(id string) *Model {
	for i := range m.Models {
		if strings.EqualFold(m.Models[i].ID, id) {
			return &m.Models[i]
		}
	}
	return nil
}

// Suggest returns model names close to an unknown one, for error messages.
func (m *Manifest) Suggest(name string, n int) []string {
	want := norm(name)
	type scored struct {
		name  string
		score int
	}
	var all []scored
	for _, md := range m.Models {
		all = append(all, scored{md.Name, editDistance(want, norm(md.Name))})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].score < all[j].score })
	var out []string
	for i := 0; i < len(all) && i < n; i++ {
		if all[i].score > 6 {
			break
		}
		out = append(out, all[i].name)
	}
	return out
}

func norm(s string) string {
	r := strings.NewReplacer(" ", "", "-", "", "_", "")
	return strings.ToLower(strings.TrimSpace(r.Replace(s)))
}

func editDistance(a, b string) int {
	if len(a) > len(b) {
		a, b = b, a
	}
	prev := make([]int, len(a)+1)
	cur := make([]int, len(a)+1)
	for i := range prev {
		prev[i] = i
	}
	for j := 1; j <= len(b); j++ {
		cur[0] = j
		for i := 1; i <= len(a); i++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[i] = min3(prev[i]+1, cur[i-1]+1, prev[i-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(a)]
}

func min3(a, b, c int) int {
	if b < a {
		a = b
	}
	if c < a {
		a = c
	}
	return a
}

// Validate catches manifest mistakes before they reach a device.
func (m *Manifest) Validate() error {
	if m.Schema != 1 {
		return fmt.Errorf("manifest schema %d is not supported (want 1)", m.Schema)
	}
	if len(m.Models) == 0 {
		return errors.New("manifest has no models")
	}
	seen := map[string]bool{}
	for i := range m.Models {
		md := &m.Models[i]
		if md.ID == "" || md.Name == "" {
			return fmt.Errorf("model %d has no id or name", i)
		}
		if seen[strings.ToLower(md.ID)] {
			return fmt.Errorf("duplicate model id %q", md.ID)
		}
		seen[strings.ToLower(md.ID)] = true
		if md.Ports < 1 {
			return fmt.Errorf("%s: ports must be positive", md.Name)
		}
		switch md.Status {
		case StatusSupported, StatusCompatible, StatusPlanned:
		default:
			return fmt.Errorf("%s: unknown status %q", md.Name, md.Status)
		}
		if md.UIFamily == "" {
			return fmt.Errorf("%s: ui_family is required", md.Name)
		}
		if !md.Usable() {
			continue
		}
		p, ok := m.Profiles[md.Profile]
		if !ok {
			return fmt.Errorf("%s: unknown profile %q", md.Name, md.Profile)
		}
		if md.Status == StatusSupported && !md.Verified {
			return fmt.Errorf("%s: supported models must set verified", md.Name)
		}
		if p.Driver == "" {
			return fmt.Errorf("profile %q: driver is required", md.Profile)
		}
		if p.Login.Path == "" || p.Login.PasswordField == "" {
			return fmt.Errorf("profile %q: login path and password field are required", md.Profile)
		}
		for _, need := range []string{"system", "ports", "ports_rw", "pvid", "vlans", "membership", "save"} {
			if p.Pages[need] == "" {
				return fmt.Errorf("profile %q: page %q is missing", md.Profile, need)
			}
		}
		if p.Apply.Field == "" {
			return fmt.Errorf("profile %q: apply flag is missing", md.Profile)
		}
		for _, c := range md.Capabilities {
			if !knownCapability(c) {
				return fmt.Errorf("%s: unknown capability %q", md.Name, c)
			}
		}
	}
	return nil
}

func knownCapability(c string) bool {
	for _, k := range AllCapabilities {
		if k == c {
			return true
		}
	}
	return false
}

// LoadBytes parses and validates a manifest.
func LoadBytes(b []byte) (*Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Source resolves where a manifest comes from: builtin, a local path, or an
// HTTP(S) URL. "auto" prefers a fresh cache over the builtin copy but never
// touches the network.
func Source(spec, cacheDir string) ([]byte, string, error) {
	switch {
	case spec == "" || spec == "builtin":
		return Builtin(), "builtin", nil
	case spec == "auto":
		if b, err := os.ReadFile(filepath.Join(cacheDir, "manifest.json")); err == nil {
			return b, filepath.Join(cacheDir, "manifest.json"), nil
		}
		return Builtin(), "builtin", nil
	case strings.HasPrefix(spec, "http://"), strings.HasPrefix(spec, "https://"):
		return nil, spec, fmt.Errorf("network manifest %s needs `manifest update` or `--manifest <file>`", spec)
	default:
		b, err := os.ReadFile(spec)
		if err != nil {
			return nil, spec, err
		}
		return b, spec, nil
	}
}

// DefaultURL is where this repository publishes its manifest, so a release and
// this checkout can be compared. The CLI reads the embedded copy (Builtin) and
// never fetches at run time; Fetch and DefaultURL are for tooling that mirrors
// the file elsewhere.
const DefaultURL = "https://raw.githubusercontent.com/Netquor/netgear/main/go/internal/manifest/manifest.json"

// Fetch downloads and validates a manifest. It refuses to replace the cache
// with something that does not parse.
func Fetch(ctx context.Context, url string, client *http.Client) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "netgear-cli manifest")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if _, err := LoadBytes(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Store writes the manifest and its metadata atomically.
func Store(cacheDir, url string, b []byte) (string, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(cacheDir, "manifest.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	meta := fmt.Sprintf("url=%s\ntime=%s\nsha256=%s\n", url,
		time.Now().UTC().Format(time.RFC3339), hex.EncodeToString(sum[:]))
	_ = os.WriteFile(filepath.Join(cacheDir, "manifest.meta"), []byte(meta), 0o644)
	return path, nil
}

// CacheDir is the per-user cache location.
func CacheDir() string {
	if v := os.Getenv("NETGEAR_CLI_CACHE"); v != "" {
		return v
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "netgear-cli")
}
